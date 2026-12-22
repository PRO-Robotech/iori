// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/principalwire"
	corevalidate "github.com/PRO-Robotech/corelib/validate"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

var (
	// ErrInteractiveClientExists is the native duplicate-name refusal.
	ErrInteractiveClientExists = errors.New("Kaname interactive client name already exists")
	// ErrInteractiveClientMissing means the exact administrative ID was absent.
	ErrInteractiveClientMissing = errors.New("Kaname interactive client was not found")
	// ErrInteractiveClientOutcomeUnknown means Create was attempted without a
	// confirmed, usable result. The caller must retain its pending enrollment.
	ErrInteractiveClientOutcomeUnknown = errors.New("Kaname interactive client create outcome requires readback")
	// ErrInteractiveClientNotCreated confirms that this attempt created no OAuth
	// client and its enrollment claim can be released.
	ErrInteractiveClientNotCreated = errors.New("Kaname interactive client creation did not occur")

	errInteractiveClientSpec = errors.New("invalid Kaname interactive client enrollment profile")
	errInteractiveClientRead = errors.New("Kaname interactive client readback did not match the enrollment profile")
	errInteractiveCreateUsed = errors.New("prepared Kaname interactive client creation was already used")
	errInteractiveClosed     = errors.New("Kaname interactive client provisioner is closed")
	interactiveID            = regexp.MustCompile(`^ic-[0-9abcdefghjkmnpqrstvwxyz]{17}$`)
	interactiveOAuthID       = regexp.MustCompile(`^oic-[0-9abcdefghjkmnpqrstvwxyz]{17}$`)
)

const (
	interactiveCreateTimeout   = 20 * time.Second
	interactiveReadbackTimeout = 20 * time.Second

	EnrollmentPurposeLabel   = "iori-enrollment-purpose"
	BrowserEnrollmentPurpose = "browser"
)

type interactiveClientFailureStage string

const (
	interactiveFailureMint            interactiveClientFailureStage = "Mint"
	interactiveFailureBootstrapClaims interactiveClientFailureStage = "bootstrap claims"
	interactiveFailureWhoAmI          interactiveClientFailureStage = "WhoAmI"
	interactiveFailureOperation       interactiveClientFailureStage = "Create operation"
	interactiveFailureMismatch        interactiveClientFailureStage = "profile mismatch"
	interactiveFailureReadback        interactiveClientFailureStage = "Get readback"
)

func (stage interactiveClientFailureStage) Error() string {
	return "Kaname interactive client enrollment failed at " + string(stage)
}

// InteractiveClientFailureStage returns a fixed diagnostic label for an
// enrollment failure when available, or an empty string.
func InteractiveClientFailureStage(err error) string {
	var stage interactiveClientFailureStage
	if errors.As(err, &stage) {
		switch stage {
		case interactiveFailureMint, interactiveFailureBootstrapClaims, interactiveFailureWhoAmI,
			interactiveFailureOperation, interactiveFailureMismatch, interactiveFailureReadback:
			return string(stage)
		}
	}
	return ""
}

type interactiveClientCreateError struct {
	outcome error
	code    codes.Code
}

func (e *interactiveClientCreateError) Error() string {
	return fmt.Sprintf("%s (Create RPC %s)", e.outcome, e.code)
}

func (e *interactiveClientCreateError) Unwrap() error { return e.outcome }

// InteractiveClientCreateStatus returns the code from the pinned Create RPC.
// It does not expose upstream messages or details.
func InteractiveClientCreateStatus(err error) (codes.Code, bool) {
	var refusal *interactiveClientCreateError
	if errors.As(err, &refusal) {
		return refusal.code, true
	}
	return codes.OK, false
}

// InteractiveClientConfig is the installation operator's trust profile. Mint
// and Edge pin the same internal Kaname endpoint and use separate client keys.
// IdentityURL is the native public HTTPS WhoAmI endpoint for Issuer, with
// IdentityTLS supplying server roots. Each connection verifies its hostname.
type InteractiveClientConfig struct {
	Mint, Edge        Peer
	EdgeNamespace     string
	IdentityURL       string
	IdentityTLS       *tls.Config
	Issuer            string
	BootstrapAudience string
	SelectAudience    bool
}

// InteractiveClientSpec binds one named confidential portal client to its exact
// callback, expected token audience and operator-owned enrollment labels.
type InteractiveClientSpec struct {
	Name, RedirectURI, Audience string
	Labels                      map[string]string
}

// InteractiveClientCredentials contains a newly created client's two different
// IDs and its one-time secret. The recipient must clear ClientSecret after
// durable delivery.
type InteractiveClientCredentials struct {
	ID, ClientID string
	ClientSecret []byte `json:"-"`
}

// PreparedInteractiveCreate creates and verifies one client using the actor
// confirmed by PrepareCreate. It can be called only once.
type PreparedInteractiveCreate func() (InteractiveClientCredentials, error)

func (InteractiveClientCredentials) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[Kaname interactive client credentials]")
}

// InteractiveClientProvisioner performs one-shot native client administration
// with authenticated Kaname caller metadata. Bootstrap credentials stay in memory.
type InteractiveClientProvisioner struct {
	mint, edge        *grpc.ClientConn
	identity          *http.Client
	identityURL       string
	issuer            string
	bootstrapAudience string
	selectAudience    bool
	closed            atomic.Bool
}

// OpenInteractiveClient validates trusted installation inputs without dialing.
func OpenInteractiveClient(config InteractiveClientConfig) (*InteractiveClientProvisioner, error) {
	if grpcPayloadLoggingEnabled() {
		return nil, errLogging
	}
	if config.Mint.Address != config.Edge.Address || config.Mint.PeerURI != config.Edge.PeerURI {
		return nil, errPeer
	}
	mintTLS, mintExpiry, err := pinnedTLS(config.Mint)
	if err != nil {
		return nil, err
	}
	edgeTLS, edgeExpiry, err := pinnedTLS(config.Edge)
	if err != nil {
		return nil, err
	}
	mintLeaf, edgeLeaf := mintTLS.Certificates[0].Leaf, edgeTLS.Certificates[0].Leaf
	identity, _ := url.Parse(config.Mint.PeerURI) // checked by pinnedTLS
	parts := strings.Split(identity.Path, "/")
	if len(parts) != 5 || parts[1] != "ns" || parts[3] != "sa" {
		return nil, errPeer
	}
	prefix := "spiffe://" + identity.Host + "/ns/" + parts[2] + "/sa/"
	edgeNamespace := config.EdgeNamespace
	if edgeNamespace == "" {
		edgeNamespace = parts[2]
	}
	edgeURI := "spiffe://" + identity.Host + "/ns/" + edgeNamespace + "/sa/kacho-api-gateway"
	if !ownerhttp.MatchesPeerURI(mintLeaf, prefix+"kacho-bootstrap-seeder") ||
		!ownerhttp.ValidPeerURI(edgeURI) || !ownerhttp.MatchesPeerURI(edgeLeaf, edgeURI) ||
		bytes.Equal(mintLeaf.RawSubjectPublicKeyInfo, edgeLeaf.RawSubjectPublicKeyInfo) {
		return nil, errIdentities
	}
	httpClient, err := newBootstrapIdentityClient(config)
	if err != nil {
		return nil, err
	}
	mint, err := ownerConn(config.Mint.Address, newMutualTLS(mintTLS, mintExpiry))
	if err != nil {
		return nil, errPeer
	}
	edge, err := ownerConn(config.Edge.Address, newMutualTLS(edgeTLS, edgeExpiry))
	if err != nil {
		_ = mint.Close()
		return nil, errPeer
	}
	return &InteractiveClientProvisioner{
		mint: mint, edge: edge, identity: httpClient, identityURL: config.IdentityURL,
		issuer: config.Issuer, bootstrapAudience: config.BootstrapAudience, selectAudience: config.SelectAudience,
	}, nil
}

// Close releases both administrative connections and the HTTPS transport.
func (c *InteractiveClientProvisioner) Close() error {
	c.closed.Store(true)
	c.identity.CloseIdleConnections()
	return errors.Join(c.mint.Close(), c.edge.Close())
}

// Create obtains a fresh bootstrap identity, creates exactly one named client
// and reads it back before returning its secret. A failed result never carries
// credential material.
func (c *InteractiveClientProvisioner) Create(ctx context.Context, spec InteractiveClientSpec) (InteractiveClientCredentials, error) {
	create, finish, err := c.PrepareCreate(ctx, spec)
	if err != nil {
		return InteractiveClientCredentials{}, err
	}
	defer finish()
	return create()
}

// PrepareCreate snapshots the enrollment profile and confirms the bootstrap
// actor. The caller must call finish to release it, even if creation is skipped.
// Calling finish before creation prevents it, as does canceling ctx.
func (c *InteractiveClientProvisioner) PrepareCreate(ctx context.Context, spec InteractiveClientSpec) (PreparedInteractiveCreate, func(), error) {
	spec.Labels = maps.Clone(spec.Labels)
	if err := spec.validate(); err != nil {
		return nil, nil, errors.Join(ErrInteractiveClientNotCreated, err)
	}
	if c.closed.Load() {
		return nil, nil, errors.Join(ErrInteractiveClientNotCreated, errInteractiveClosed)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, errors.Join(ErrInteractiveClientNotCreated, err)
	}
	actor, finish, err := c.bootstrapActor(ctx)
	if err != nil {
		return nil, nil, errors.Join(ErrInteractiveClientNotCreated, err)
	}
	var called atomic.Bool
	return func() (InteractiveClientCredentials, error) {
		if !called.CompareAndSwap(false, true) {
			// The first call may already have created the client. Preserve its enrollment claim.
			return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientOutcomeUnknown, errInteractiveCreateUsed)
		}
		defer finish()
		if c.closed.Load() {
			return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientNotCreated, errInteractiveClosed)
		}
		if err := actor.Err(); err != nil {
			return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientNotCreated, err)
		}
		if grpcPayloadLoggingEnabled() {
			return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientNotCreated, errLogging)
		}
		return c.create(actor, spec)
	}, finish, nil
}

func (c *InteractiveClientProvisioner) create(actor context.Context, spec InteractiveClientSpec) (InteractiveClientCredentials, error) {
	request := &iamv1.CreateInteractiveClientRequest{
		Name: spec.Name, RedirectUris: []string{spec.RedirectURI}, Labels: spec.Labels,
	}
	if c.selectAudience {
		request.Audience = &spec.Audience
	}
	requestCtx, cancel := context.WithTimeout(actor, interactiveCreateTimeout)
	op, err := iamv1.NewInternalInteractiveClientServiceClient(c.edge).Create(requestCtx, request)
	cancel()
	if err != nil {
		code := status.Code(err)
		outcome := ErrInteractiveClientOutcomeUnknown
		switch code {
		case codes.AlreadyExists:
			outcome = ErrInteractiveClientExists
		case codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument:
			// Kaname's native Create authenticates and authorizes the caller before
			// creating a client. Invalid input fails validation or the atomic insert.
			outcome = ErrInteractiveClientNotCreated
		}
		return InteractiveClientCredentials{}, &interactiveClientCreateError{outcome: outcome, code: code}
	}
	body := op.GetResponse()
	if body != nil {
		defer clear(body.Value)
	}
	var reply iamv1.CreateInteractiveClientResponse
	if !op.GetDone() || op.GetId() == "" || op.GetError() != nil || body == nil || body.UnmarshalTo(&reply) != nil {
		return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientOutcomeUnknown, interactiveFailureOperation)
	}
	created := reply.GetInteractiveClient()
	if !spec.matches(created, created.GetId(), created.GetClientId()) || !ValidInteractiveClientSecret(reply.GetClientSecret()) {
		return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientOutcomeUnknown, interactiveFailureMismatch)
	}
	if actor.Err() != nil || c.closed.Load() {
		return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientOutcomeUnknown, interactiveFailureReadback)
	}
	observed, err := c.read(actor, created.GetId(), interactiveReadbackTimeout)
	if err != nil {
		return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientOutcomeUnknown, interactiveFailureReadback, err)
	}
	if !proto.Equal(created, observed) {
		return InteractiveClientCredentials{}, errors.Join(ErrInteractiveClientOutcomeUnknown, interactiveFailureMismatch)
	}
	return InteractiveClientCredentials{ID: created.GetId(), ClientID: created.GetClientId(), ClientSecret: []byte(reply.GetClientSecret())}, nil
}

// Verify reads an existing enrollment for a previously delivered receipt.
func (c *InteractiveClientProvisioner) Verify(ctx context.Context, spec InteractiveClientSpec, id, clientID string) error {
	spec.Labels = maps.Clone(spec.Labels)
	if err := spec.validate(); err != nil {
		return err
	}
	if !ValidInteractiveClientID(id) || !ValidInteractiveOAuthClientID(clientID) {
		return errInteractiveClientSpec
	}
	actor, finish, err := c.bootstrapActor(ctx)
	if err != nil {
		return err
	}
	defer finish()
	observed, err := c.read(actor, id, callTimeout)
	if err != nil {
		return err
	}
	if !spec.matches(observed, id, clientID) {
		return errInteractiveClientRead
	}
	return nil
}

func (c *InteractiveClientProvisioner) read(actor context.Context, id string, timeout time.Duration) (*iamv1.InteractiveClient, error) {
	ctx, cancel := context.WithTimeout(actor, timeout)
	defer cancel()
	client, err := iamv1.NewInternalInteractiveClientServiceClient(c.edge).Get(ctx, &iamv1.GetInteractiveClientRequest{InteractiveClientId: id})
	if status.Code(err) == codes.NotFound {
		return nil, ErrInteractiveClientMissing
	}
	if err != nil {
		return nil, fmt.Errorf("Kaname interactive client read failed (%s)", status.Code(err))
	}
	return client, nil
}

func (s InteractiveClientSpec) validate() error {
	if len(s.RedirectURI) > 512 || !validEnrollmentAudience(s.Audience) ||
		corevalidate.Name("name", s.Name) != nil || len(s.Labels) == 0 || corevalidate.Labels("labels", s.Labels) != nil {
		return errInteractiveClientSpec
	}
	purpose := s.Labels[EnrollmentPurposeLabel]
	if s.Name == cliportal.KindBrowserClientName || purpose == BrowserEnrollmentPurpose {
		if s.Name != cliportal.KindBrowserClientName || purpose != BrowserEnrollmentPurpose ||
			s.RedirectURI != cliportal.KindBrowserOrigin+cliportal.BrowserOAuthCallbackPath ||
			s.Audience != cliportal.KindBrowserAudience {
			return errInteractiveClientSpec
		}
		return nil
	}
	origin, ok := strings.CutSuffix(s.RedirectURI, cliportal.KanameOAuthCallbackPath)
	canonical, err := ioriclient.NormalizeOrigin(origin)
	if !ok || err != nil || canonical != origin {
		return errInteractiveClientSpec
	}
	return nil
}

func (s InteractiveClientSpec) matches(client *iamv1.InteractiveClient, id, clientID string) bool {
	return ValidInteractiveClientID(id) && ValidInteractiveOAuthClientID(clientID) &&
		client.GetId() == id && client.GetClientId() == clientID && client.GetName() == s.Name && maps.Equal(client.GetLabels(), s.Labels) &&
		slices.Equal(client.GetRedirectUris(), []string{s.RedirectURI}) && len(client.GetPostLogoutRedirectUris()) == 0 &&
		slices.Equal(client.GetAudiences(), []string{s.Audience}) && slices.Equal(client.GetGrantTypes(), []string{"authorization_code", "refresh_token"}) &&
		client.GetStatus() == iamv1.InteractiveClient_ACTIVE && client.GetTokenEndpointAuthMethod() == "client_secret_basic"
}

func validEnrollmentAudience(audience string) bool {
	return audience != "" && len(audience) <= 2048 && utf8.ValidString(audience) &&
		strings.IndexFunc(audience, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// ValidInteractiveClientID checks Kaname's immutable administrative client ID.
func ValidInteractiveClientID(value string) bool { return interactiveID.MatchString(value) }

// ValidInteractiveOAuthClientID checks the ID the client presents to OAuth.
func ValidInteractiveOAuthClientID(value string) bool { return interactiveOAuthID.MatchString(value) }

// ValidInteractiveClientSecret checks the native format of a minted secret.
func ValidInteractiveClientSecret(value string) bool {
	const secretBytes = 32 // Kaname ownInteractiveClientProvider generates 256 bits.
	if len(value) != base64.RawURLEncoding.EncodedLen(secretBytes) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	defer clear(decoded)
	return err == nil && len(decoded) == secretBytes
}

func bootstrapMetadata(ctx context.Context, principal string) context.Context {
	return metadata.NewOutgoingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, "service_account",
		principalwire.MetaPrincipalID, principal,
	))
}
