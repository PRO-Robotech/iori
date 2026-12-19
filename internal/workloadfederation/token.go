// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const tokenEndpoint = "/iam/v1/token"

var errTokenConfig = errors.New("invalid workload federation token configuration")

type prepareTokenReason string

const (
	prepareTokenInputInvalid   prepareTokenReason = "exchange_input_invalid"
	prepareTokenKanameRequest  prepareTokenReason = "kaname_request_failed"
	prepareTokenKaname401      prepareTokenReason = "kaname_401"
	prepareTokenKanameStatus   prepareTokenReason = "kaname_unexpected_status"
	prepareTokenOAuthResponse  prepareTokenReason = "oauth_response_invalid"
	prepareTokenAuthentication prepareTokenReason = "oauth_authentication_failed"
	prepareTokenActorMismatch  prepareTokenReason = "actor_mismatch"
	prepareTokenDeadline       prepareTokenReason = "credential_deadline"
)

func recordTokenExchangeFailure(ctx context.Context, reason prepareTokenReason) {
	recordPrepareFailureDetail(ctx, prepareFailure{stage: prepareStageTokenExchange, tokenReason: reason})
}

// TokenAuthority authenticates one exact OAuth audience. The direct Kaname
// authority also owns the restricted capability for presenting the verified JWT.
type TokenAuthority interface {
	Issuer() string
	Audience() string
	Authenticate(context.Context, string) (access.Actor, error)
	Revalidate(context.Context, access.Actor) error
	WithOriginalCredential(context.Context, access.Actor, [sha256.Size]byte,
		func(context.Context) error, func(context.Context, []byte) error) error
}

var _ TokenAuthority = (*access.DirectKaname)(nil)

// TokenConfig pins the ordinary Kaname OAuth endpoint and its resource audience.
type TokenConfig struct {
	Origin   string
	Audience string
	RootCAs  *x509.CertPool
	Timeout  time.Duration
}

// TokenIdentity describes the registered Kaname ServiceAccount for the reviewed
// Pod and the verified lifetimes of its assertion and exact planned operation.
type TokenIdentity struct {
	ServiceAccountID   string
	ClientID           string
	AccountID          string
	AssertionExpiresAt time.Time
	Deadline           time.Time
}

// Credential holds the verified actor, the exact access-token SHA-256, and the
// time limit for use. Its actor capability is available only during Exchange's
// callback. The configured authority owns any synchronous bearer handoff.
type Credential struct {
	Actor     access.Actor
	Digest    [sha256.Size]byte
	ExpiresAt time.Time
}

type TokenClient struct {
	endpoint  string
	form      string
	issuer    string
	audience  string
	timeout   time.Duration
	authority TokenAuthority
	http      *http.Client
}

// NewTokenClient installs a single ordinary JWT-bearer issuer and the matching
// direct OAuth admission authority.
func NewTokenClient(config TokenConfig, authority TokenAuthority) (*TokenClient, error) {
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	if err != nil || origin != config.Origin || config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) ||
		config.Timeout <= 0 || !validTokenAudience(config.Audience) || !validTokenAuthority(authority) {
		return nil, errTokenConfig
	}
	issuer := authority.Issuer()
	if issuer == "" || authority.Audience() != config.Audience {
		return nil, errTokenConfig
	}
	return &TokenClient{
		endpoint: origin + tokenEndpoint, form: tokenFormPrefix(config.Audience),
		issuer: issuer, audience: config.Audience,
		timeout: config.Timeout, authority: authority, http: newTokenHTTPClient(config),
	}, nil
}

// Issuer returns the configured Kaname issuer for the native assertion.
func (c *TokenClient) Issuer() string {
	if c == nil {
		return ""
	}
	return c.issuer
}

// Audience returns the single installed OAuth resource audience requested.
func (c *TokenClient) Audience() string {
	if c == nil {
		return ""
	}
	return c.audience
}

func (c *TokenClient) revalidate(ctx context.Context, actor access.Actor) error {
	return c.authority.Revalidate(ctx, actor)
}

func validTokenAudience(value string) bool {
	return len(value) > 0 && len(value) <= 2048 && utf8.ValidString(value) &&
		strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

func validTokenAuthority(authority TokenAuthority) bool {
	switch v := reflect.ValueOf(authority); v.Kind() {
	case reflect.Invalid:
		return false
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	default:
		return true
	}
}

// Exchange accepts the exact assertion already approved by the caller's Pod
// TokenReview and placement check. It initiates one exchange and retains no
// assertion or result. Kaname consumes the assertion JTI. The owner calls once
// for the attempt and requires a fresh assertion after an uncertain outcome.
func (c *TokenClient) Exchange(ctx context.Context, assertion []byte, expected TokenIdentity,
	use func(context.Context, Credential) error) error {
	if c == nil || c.http == nil || use == nil || ctx.Err() != nil {
		return access.ErrUnavailable
	}
	now := time.Now()
	if !jwsv1.ValidID(expected.ServiceAccountID) || !jwsv1.ValidID(expected.ClientID) || !jwsv1.ValidID(expected.AccountID) ||
		!expected.Deadline.After(now) || expected.Deadline.After(expected.AssertionExpiresAt) ||
		len(assertion) == 0 || len(assertion) > maxFederatedAssertionBytes {
		recordTokenExchangeFailure(ctx, prepareTokenInputInvalid)
		return access.ErrUnauthenticated
	}
	original := bytes.Clone(assertion)
	defer clear(original)
	if !tokenCompact.Match(original) {
		recordTokenExchangeFailure(ctx, prepareTokenInputInvalid)
		return access.ErrUnauthenticated
	}

	ctx, finish := context.WithDeadline(ctx, expected.Deadline)
	defer finish()
	requestCtx, finishRequest := context.WithTimeout(ctx, c.timeout)
	reply, reason, err := c.issueToken(requestCtx, original)
	finishRequest()
	if err != nil {
		recordTokenExchangeFailure(ctx, reason)
		return err
	}
	advertisedExpiry := time.Now().Add(reply.lifetime)
	actor, err := c.authority.Authenticate(ctx, reply.bearer)
	if ctx.Err() != nil {
		recordTokenExchangeFailure(ctx, prepareTokenDeadline)
		return access.ErrUnavailable
	}
	if err != nil {
		recordTokenExchangeFailure(ctx, prepareTokenAuthentication)
		if errors.Is(err, access.ErrUnauthenticated) {
			return access.ErrUnauthenticated
		}
		return access.ErrUnavailable
	}
	now = time.Now()
	if actor.SubjectID != "service_account:"+expected.ServiceAccountID || actor.ClientID != expected.ClientID ||
		actor.AccountID != expected.AccountID || actor.Level != 0 || !actor.ExpiresAt.After(now) ||
		actor.ExpiresAt.After(now.Add(tokenpolicy.MaxTokenTTL)) {
		recordTokenExchangeFailure(ctx, prepareTokenActorMismatch)
		return access.ErrUnauthenticated
	}
	requestDeadline, _ := ctx.Deadline()
	expiresAt := earlierTokenDeadline(requestDeadline, earlierTokenDeadline(actor.ExpiresAt, advertisedExpiry))
	ctx, cancel := context.WithDeadline(ctx, expiresAt)
	defer cancel()
	if ctx.Err() != nil {
		recordTokenExchangeFailure(ctx, prepareTokenDeadline)
		return access.ErrUnavailable
	}
	err = use(ctx, Credential{Actor: actor, Digest: sha256.Sum256([]byte(reply.bearer)), ExpiresAt: expiresAt})
	if ctx.Err() != nil || !time.Now().Before(expiresAt) {
		return access.ErrUnavailable
	}
	return err
}

func earlierTokenDeadline(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}
