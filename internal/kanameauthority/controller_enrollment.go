// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	corevalidate "github.com/PRO-Robotech/corelib/validate"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	controllerManagementIdentity = "/iam/v1/me"
	controllerManagementCheck    = "/iam/v1/authorize:check"
	controllerServiceAccountPath = "/iam/v1/serviceAccounts/"
	controllerOperationPath      = "/operations/"
	controllerEnrollmentTimeout  = 30 * time.Second
)

var (
	// ErrControllerEnrollmentClaim means the publication destination could not
	// be claimed. No new key request was sent.
	ErrControllerEnrollmentClaim = errors.New("Kaname controller enrollment destination was not claimed")
	// ErrControllerEnrollmentOutcomeUnknown requires operator reconciliation
	// before another attempt. A provider write or publication may have committed.
	ErrControllerEnrollmentOutcomeUnknown = errors.New("Kaname controller enrollment outcome requires reconciliation")
	errControllerEnrollmentAuthority      = errors.New("Kaname delegated controller enrollment authority did not verify")
	controllerOperationID                 = regexp.MustCompile(`^iop[0-9a-hjkmnp-tv-z]{17}$`)
	controllerIssuerSubject               = regexp.MustCompile(`^(user|service_account):[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
)

// ControllerEnrollmentIntent identifies the exact pre-enrolled service account
// and one private audience. The attempt is assigned after preflight and also
// written into the provider key's immutable labels for operator reconciliation.
type ControllerEnrollmentIntent struct {
	InstallationID, Attempt, ServiceAccountID, AccountID string
	Issuer, Audience, PeerURI, KeyName                   string
}

// ControllerEnrollmentFence owns a single installation's named publication
// destination. Claim must atomically record the distinct attempt on a pending
// destination and deny a second claim. Publish must atomically make the same
// claimed destination ready and immutable. Neither may reset an ambiguous
// attempt. Publish must consume or copy the key synchronously.
type ControllerEnrollmentFence interface {
	ClaimControllerCredential(context.Context, ControllerEnrollmentIntent) error
	PublishControllerCredential(context.Context, ControllerEnrollmentIntent, ControllerCredentialMaterial) error
}

// ControllerCredentialMaterial is the one-time private key and its public
// bindings. Publication contains renewable authority only, without a bearer.
type ControllerCredentialMaterial struct {
	Profile      ControllerCredentialProfile
	KeyExpiresAt time.Time
	PrivateKey   []byte `json:"-"`
}

func (ControllerCredentialMaterial) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "[Kaname controller enrollment material]")
}

// ControllerEnrollmentConfig uses a delegated public IAM principal, validated
// by native WhoAmI. Kaname must grant that principal scoped service-account
// get/key issue/operation read for this pre-existing account. LiveIdentity
// authenticates the proof bearer through Iori's installed private admission
// for the provided generated client ID, independently of the issuer exchange.
// DelegatedBearer transfers an owned copy which enrollment clears after use.
type ControllerEnrollmentConfig struct {
	InstallationID, ServiceAccountID, AccountID, ServiceAccountName string
	KeyName, Audience, PublicAudience, ControllerPeerURI            string
	DelegatedSubject                                                string
	Management, Issuance                                            ControllerEnrollmentHTTPSPeer
	KeyTTL, MaxTokenTTL                                             time.Duration
	TokenKeys                                                       []ioricred.KeyConfig
	ReadTokenKey                                                    func(path string, limit int) ([]byte, error)
	DelegatedBearer                                                 func(context.Context, ControllerEnrollmentIntent) ([]byte, error)
	LiveIdentity                                                    func(context.Context, ControllerCredentialProfile, string) (access.Actor, error)
}

// EnrollControllerCredential issues one native ES256 key only after a durable
// claim, proves possession through native token issuance and live identity
// readback, and publishes the renewable credential exactly once.
func EnrollControllerCredential(ctx context.Context, cfg ControllerEnrollmentConfig, fence ControllerEnrollmentFence) error {
	if fence == nil || !cfg.valid() {
		return errControllerConfiguration
	}
	management, err := newControllerHTTPSClient(cfg.Management)
	if err != nil {
		return err
	}
	defer management.CloseIdleConnections()
	issuance, err := newControllerHTTPSClient(cfg.Issuance)
	if err != nil {
		return err
	}
	issuance.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, controllerEnrollmentTimeout)
	defer cancel()
	intent := ControllerEnrollmentIntent{InstallationID: cfg.InstallationID,
		ServiceAccountID: cfg.ServiceAccountID, AccountID: cfg.AccountID, Issuer: cfg.Issuance.Origin,
		Audience: cfg.Audience, PeerURI: cfg.ControllerPeerURI, KeyName: cfg.KeyName,
	}
	delegation, err := cfg.DelegatedBearer(ctx, intent)
	defer clear(delegation)
	if err != nil || len(delegation) > maxGrantJWT || !compactGrant.Match(delegation) {
		return errControllerEnrollmentAuthority
	}
	session := controllerEnrollmentSession{config: cfg, client: management, bearer: delegation}
	if !session.confirmDelegation(ctx) || !session.confirmServiceAccount(ctx) || !session.confirmIssuePermission(ctx) {
		return errControllerEnrollmentAuthority
	}
	intent.Attempt = strings.ToLower(rand.Text())
	if err := fence.ClaimControllerCredential(ctx, intent); err != nil {
		return ErrControllerEnrollmentClaim
	}
	material, err := session.issue(ctx, intent)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrControllerEnrollmentOutcomeUnknown, err)
	}
	defer clear(material.PrivateKey)
	if !session.confirmCredential(ctx, material) || !session.confirmServiceAccount(ctx) {
		return fmt.Errorf("%w: issued key did not pass live controller identity checks", ErrControllerEnrollmentOutcomeUnknown)
	}
	if err := fence.PublishControllerCredential(ctx, intent, material); err != nil {
		return fmt.Errorf("%w: immutable publication could not be confirmed", ErrControllerEnrollmentOutcomeUnknown)
	}
	return nil
}

func (cfg ControllerEnrollmentConfig) valid() bool {
	issuer, err := ioriclient.NormalizeOrigin(cfg.Issuance.Origin)
	return err == nil && issuer == cfg.Issuance.Origin && issuer != cfg.Management.Origin &&
		controllerIssuerSubject.MatchString(cfg.DelegatedSubject) &&
		cfg.DelegatedSubject != "service_account:"+bootstrapPrincipalID && cfg.DelegatedSubject != "service_account:"+cfg.ServiceAccountID &&
		controllerServiceAccountID.MatchString(cfg.ServiceAccountID) && controllerAccountID.MatchString(cfg.AccountID) &&
		corevalidate.Name("service-account", cfg.ServiceAccountName) == nil && corevalidate.Name("controller-key", cfg.KeyName) == nil &&
		corevalidate.Name("installation", cfg.InstallationID) == nil && ownerhttp.ValidPeerURI(cfg.ControllerPeerURI) &&
		validEnrollmentAudience(cfg.PublicAudience) && validEnrollmentAudience(cfg.Audience) && cfg.Audience != cfg.PublicAudience &&
		cfg.Audience != issuer && cfg.MaxTokenTTL >= time.Second && cfg.MaxTokenTTL <= controllerMaximumTTL &&
		cfg.MaxTokenTTL%time.Second == 0 && cfg.KeyTTL > cfg.MaxTokenTTL && cfg.KeyTTL <= 365*24*time.Hour &&
		cfg.KeyTTL%time.Second == 0 && len(cfg.TokenKeys) != 0 && cfg.DelegatedBearer != nil && cfg.LiveIdentity != nil
}

type controllerEnrollmentSession struct {
	config ControllerEnrollmentConfig
	client *http.Client
	bearer []byte
}

func (c controllerEnrollmentSession) confirmDelegation(ctx context.Context) bool {
	var identity iamv1.WhoAmIResponse
	if c.readManagement(ctx, controllerManagementIdentity, &identity) != nil ||
		identity.GetSubject() != c.config.DelegatedSubject || identity.GetSystemAdmin() {
		return false
	}
	return freshControllerManagementDecision(identity.GetCheckedAt())
}

func (c controllerEnrollmentSession) confirmIssuePermission(ctx context.Context) bool {
	query := iamv1.AuthorizeCheckRequest{
		Subject: c.config.DelegatedSubject, Action: "iam.issue_s_a_keies.issue", RequiredRelation: "v_update",
		Resource: &iamv1.ResourceRef{Type: "iam_service_account", Id: c.config.ServiceAccountID},
	}
	payload, err := protojson.Marshal(&query)
	if err != nil {
		return false
	}
	raw, err := controllerJSONRequest(ctx, c.client, http.MethodPost, c.config.Management.Origin+controllerManagementCheck,
		"application/json", bytes.NewReader(payload), c.bearer)
	if err != nil {
		return false
	}
	defer clear(raw)
	var decision iamv1.AuthorizeCheckResponse
	return protojson.Unmarshal(raw, &decision) == nil && decision.GetAllowed() && len(decision.GetDenyReasons()) == 0 &&
		freshControllerManagementDecision(decision.GetCheckedAt())
}

func freshControllerManagementDecision(checked *timestamppb.Timestamp) bool {
	now := time.Now()
	return checked.CheckValid() == nil && !checked.AsTime().Before(now.Add(-30*time.Second)) &&
		!checked.AsTime().After(now.Add(30*time.Second))
}

func (c controllerEnrollmentSession) confirmServiceAccount(ctx context.Context) bool {
	var serviceAccount iamv1.ServiceAccount
	return c.readManagement(ctx, controllerServiceAccountPath+c.config.ServiceAccountID, &serviceAccount) == nil &&
		serviceAccount.GetId() == c.config.ServiceAccountID && serviceAccount.GetAccountId() == c.config.AccountID &&
		serviceAccount.GetName() == c.config.ServiceAccountName && serviceAccount.GetEnabled()
}

func (c controllerEnrollmentSession) readManagement(ctx context.Context, path string, response protoreflect.ProtoMessage) error {
	raw, err := controllerJSONRequest(ctx, c.client, http.MethodGet, c.config.Management.Origin+path, "", nil, c.bearer)
	if err != nil {
		return err
	}
	defer clear(raw)
	if protojson.Unmarshal(raw, response) != nil {
		return errors.New("invalid Kaname controller management response")
	}
	return nil
}

func (c controllerEnrollmentSession) issue(ctx context.Context, intent ControllerEnrollmentIntent) (ControllerCredentialMaterial, error) {
	labels := map[string]string{"iori-installation": intent.InstallationID, "iori-enrollment": intent.Attempt}
	request, err := protojson.Marshal(&iamv1.IssueSAKeyRequest{ServiceAccountId: intent.ServiceAccountID, Name: intent.KeyName,
		Audience: []string{intent.Audience}, TtlSeconds: int64(c.config.KeyTTL / time.Second), Labels: labels,
		CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR,
	})
	if err != nil {
		return ControllerCredentialMaterial{}, errControllerConfiguration
	}
	raw, err := controllerJSONRequest(ctx, c.client, http.MethodPost, c.config.Management.Origin+
		controllerServiceAccountPath+intent.ServiceAccountID+"/keys", "application/json", bytes.NewReader(request), c.bearer)
	if err != nil {
		return ControllerCredentialMaterial{}, err
	}
	defer clear(raw)
	op := new(operationpb.Operation)
	if protojson.Unmarshal(raw, op) != nil || !controllerOperationID.MatchString(op.GetId()) {
		return ControllerCredentialMaterial{}, errors.New("invalid native key issuance operation")
	}
	completed, id, err := c.completedOperation(ctx, op, intent)
	if err != nil {
		return ControllerCredentialMaterial{}, err
	}
	return c.verifiedIssuedKey(completed, intent, labels, id)
}

func (c controllerEnrollmentSession) completedOperation(ctx context.Context, op *operationpb.Operation,
	intent ControllerEnrollmentIntent) (*operationpb.Operation, string, error) {
	const pollInterval = 200 * time.Millisecond
	opID, keyID := op.GetId(), ""
	for {
		var metadata iamv1.IssueSAKeyMetadata
		if op.GetId() != opID || op.GetMetadata() == nil || op.GetMetadata().UnmarshalTo(&metadata) != nil ||
			metadata.GetServiceAccountId() != intent.ServiceAccountID || metadata.GetAccountId() != intent.AccountID ||
			!controllerKeyID.MatchString(metadata.GetKeyId()) || keyID != "" && keyID != metadata.GetKeyId() || op.GetError() != nil {
			return nil, "", errors.New("Kaname key issuance operation did not confirm the exact service account and client")
		}
		keyID = metadata.GetKeyId()
		if op.GetDone() {
			return op, keyID, nil
		}
		if op.GetResponse() != nil {
			return nil, "", errors.New("Kaname returned key material before the operation was complete")
		}
		select {
		case <-ctx.Done():
			return nil, "", errors.New("Kaname controller key issuance operation did not finish before the deadline")
		case <-time.After(pollInterval):
		}
		op = new(operationpb.Operation)
		if err := c.readManagement(ctx, controllerOperationPath+opID, op); err != nil {
			return nil, "", err
		}
	}
}

func (c controllerEnrollmentSession) verifiedIssuedKey(op *operationpb.Operation, intent ControllerEnrollmentIntent,
	labels map[string]string, id string) (ControllerCredentialMaterial, error) {
	var response iamv1.IssueSAKeyResponse
	result := op.GetResponse()
	if result == nil {
		return ControllerCredentialMaterial{}, errors.New("completed Kaname operation lacks its one-time controller key")
	}
	defer clear(result.Value)
	if result.UnmarshalTo(&response) != nil {
		return ControllerCredentialMaterial{}, errors.New("invalid completed Kaname controller key operation")
	}
	key := response.GetKey()
	created, expires := key.GetCreatedAt(), key.GetExpiresAt()
	// Field 3 is the deprecated client_secret wire field and must remain absent.
	legacySecret := response.ProtoReflect().Descriptor().Fields().ByNumber(3)
	if key.GetId() != id || response.GetClientId() != id || response.GetKeyId() != id || key.GetSvaId() != intent.ServiceAccountID ||
		key.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR || key.GetName() != intent.KeyName || !maps.Equal(key.GetLabels(), labels) ||
		!slices.Equal(response.GetAudiences(), []string{intent.Audience}) || response.GetAlgorithm() != tokenpolicy.AlgES256 ||
		response.ProtoReflect().Has(legacySecret) || response.GetSecret() != "" || created.CheckValid() != nil || expires.CheckValid() != nil ||
		created.AsTime().After(time.Now().Add(30*time.Second)) || !expires.AsTime().After(time.Now().Add(c.config.MaxTokenTTL)) ||
		expires.AsTime().After(created.AsTime().Add(c.config.KeyTTL+30*time.Second)) {
		return ControllerCredentialMaterial{}, errors.New("Kaname controller key response differs from the claimed enrollment")
	}
	privatePEM := []byte(response.GetPrivateKeyPem())
	privateKey, err := parseControllerPrivateKey(privatePEM)
	publicPEM := []byte(response.GetPublicKeyPem())
	block, rest := pem.Decode(publicPEM)
	if err != nil || len(publicPEM) > 4096 || !bytes.HasPrefix(publicPEM, []byte("-----BEGIN PUBLIC KEY-----")) ||
		block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		clear(privatePEM)
		return ControllerCredentialMaterial{}, errors.New("invalid native controller key pair")
	}
	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil || !privateKey.PublicKey.Equal(publicKey) {
		clear(privatePEM)
		return ControllerCredentialMaterial{}, errors.New("native controller private key differs from the registered public identity")
	}
	return ControllerCredentialMaterial{
		Profile: ControllerCredentialProfile{Issuer: intent.Issuer, Audience: intent.Audience, AccountID: intent.AccountID,
			ServiceAccountID: intent.ServiceAccountID, PeerURI: intent.PeerURI, ClientID: id},
		PrivateKey: privatePEM, KeyExpiresAt: expires.AsTime(),
	}, nil
}

func (c controllerEnrollmentSession) confirmCredential(ctx context.Context, material ControllerCredentialMaterial) bool {
	minter, err := OpenControllerCredentialMinter(ControllerCredentialMinterConfig{
		Profile: material.Profile, Issuance: c.config.Issuance, TokenKeys: c.config.TokenKeys, ReadTokenKey: c.config.ReadTokenKey,
		PrivateKey: material.PrivateKey, KeyExpiresAt: material.KeyExpiresAt, MaxTokenTTL: c.config.MaxTokenTTL,
	})
	if err != nil {
		return false
	}
	defer minter.Close()
	issued, err := minter.Mint(ctx)
	if err != nil {
		return false
	}
	actor, err := c.config.LiveIdentity(ctx, material.Profile, issued.Bearer)
	return err == nil && ctx.Err() == nil && actor.SubjectID == material.Profile.SubjectID() &&
		actor.ClientID == material.Profile.ClientID && actor.AccountID == material.Profile.AccountID &&
		actor.ExpiresAt.Equal(issued.ExpiresAt) && actor.ExpiresAt.After(time.Now())
}
