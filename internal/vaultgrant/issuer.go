// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"regexp"
	"slices"
	"time"

	"filippo.io/edwards25519"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type ActorExchange interface {
	CredentialDigest(context.Context, access.Actor) ([sha256.Size]byte, error)
	ExchangeVaultGrant(context.Context, access.Actor, [sha256.Size]byte, access.VaultExchangeRequest,
		func(context.Context) error) (access.VaultExchangeResponse, error)
}

type SnapshotStore interface {
	ReadVaultGrantIntent(context.Context, store.Address, string, string, string) (store.VaultGrantIntent, error)
	ReadVaultGrantItem(context.Context, store.Address, string, string, int64) (*store.VaultItem, error)
}

type RegistrationQuery struct {
	Address       store.Address
	Object        string
	SourceVersion string
	ModelRevision string
	ModelDigest   string
}

type RegistrationFact struct {
	Query         RegistrationQuery
	ModelRevision string
	ModelDigest   string
	Registered    bool
}

type ModelReader interface {
	CheckRegistration(context.Context, RegistrationQuery) (RegistrationFact, error)
}

type RoleRequest struct {
	Scope        Scope
	AuthMode     vaultkv.AuthMode
	MetadataHash string
	Caller       string
	StartedAt    time.Time
	Deadline     time.Time
}

// RoleReader obtains the exact role or projection proof for the configured mode.
type RoleReader interface {
	ReadBackRole(context.Context, RoleRequest) (string, error)
}

type SigningKey struct {
	Issuer string
	KeyID  string
	Key    ed25519.PrivateKey
}

type RoleKey struct {
	Issuer string
	KeyID  string
	Key    ed25519.PublicKey
}

type IssuerConfig struct {
	Profile       Profile
	Endpoint      vaultkv.Endpoint
	Caller        string
	Audience      string
	ModelRevision string
	ModelDigest   string
	MetadataKey   SigningKey
	RoleKey       RoleKey
}

type Issuer struct {
	resourceVerification
	config IssuerConfig
	actor  ActorExchange
	roles  RoleReader
	grants *GrantVerifier
	now    func() time.Time
}

var _ vaultkv.GrantIssuer = (*Issuer)(nil)

var (
	errIssuerConfig = errors.New("invalid Vault grant issuer configuration")
	trustName       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~:/-]{0,255}$`)
	callerName      = regexp.MustCompile(`^spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+$`)
	sha256Tag       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func NewIssuer(config IssuerConfig, actor ActorExchange, snapshot SnapshotStore, model ModelReader, roles RoleReader,
	grants *GrantVerifier,
) (*Issuer, error) {
	if actor == nil || snapshot == nil || model == nil || roles == nil || grants == nil ||
		config.Endpoint.AuthMode != config.Profile.AuthMode || grants.authMode != config.Profile.AuthMode ||
		!validScopeProfile(config.Profile) || grants.audience != config.Profile.VaultAudience || config.Audience == config.Profile.VaultAudience ||
		config.Endpoint.Validate() != nil || config.Endpoint.KVMount != config.Profile.KVMount ||
		!validCaller(config.Caller) || !trustName.MatchString(config.Audience) || !validModelRevision(config.ModelRevision) ||
		!sha256Tag.MatchString(config.ModelDigest) || !validSigningKey(config.MetadataKey) || !validRoleKey(config.RoleKey) ||
		slices.Equal(config.MetadataKey.Key.Public().(ed25519.PublicKey), config.RoleKey.Key) {
		return nil, errIssuerConfig
	}
	config.MetadataKey.Key = slices.Clone(config.MetadataKey.Key)
	config.RoleKey.Key = slices.Clone(config.RoleKey.Key)
	return &Issuer{
		resourceVerification: resourceVerification{store: snapshot, model: model, modelRevision: config.ModelRevision, modelDigest: config.ModelDigest},
		config:               config, actor: actor, roles: roles, grants: grants, now: time.Now,
	}, nil
}

func validSigningKey(key SigningKey) bool {
	return trustName.MatchString(key.Issuer) && jwsv1.ValidID(key.KeyID) && len(key.Key) == ed25519.PrivateKeySize &&
		slices.Equal(key.Key, ed25519.NewKeyFromSeed(key.Key.Seed()))
}

func validRoleKey(key RoleKey) bool {
	if !trustName.MatchString(key.Issuer) || !jwsv1.ValidID(key.KeyID) || len(key.Key) != ed25519.PublicKeySize {
		return false
	}
	point, err := new(edwards25519.Point).SetBytes(key.Key)
	return err == nil && slices.Equal(point.Bytes(), key.Key) &&
		new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 0
}

func (c *Issuer) Issue(ctx context.Context, request vaultkv.GrantRequest) (vaultkv.Grant, error) {
	if request.Endpoint != c.config.Endpoint {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	scope, err := Derive(request, c.config.Profile)
	if err != nil {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	window, ok := attemptWindow(ctx, request, c.now())
	if !ok {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, window.expires)
	defer cancel()
	digest, err := c.actor.CredentialDigest(ctx, request.Access.Actor)
	if err != nil || ctx.Err() != nil {
		return vaultkv.Grant{}, safeGrantError(ctx, err)
	}
	if err := c.checkModel(ctx, scope); err != nil {
		return vaultkv.Grant{}, err
	}
	if err := c.checkSnapshot(ctx, request, scope); err != nil {
		return vaultkv.Grant{}, err
	}
	metadata, err := c.signMetadata(scope, window, digest)
	if err != nil || ctx.Err() != nil {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	roleRequest := RoleRequest{Scope: scope, AuthMode: c.config.Profile.AuthMode, MetadataHash: taggedSHA256([]byte(metadata.jws)),
		Caller: c.config.Caller, StartedAt: window.started, Deadline: window.deadline}
	role, err := c.roles.ReadBackRole(ctx, roleRequest)
	if err != nil || ctx.Err() != nil {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	verified, ok := c.verifyRole(scope, window, metadata, role)
	if !ok {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	ctx, stop := context.WithDeadline(ctx, verified.expires)
	defer stop()
	proofs := access.VaultExchangeRequest{MetadataJWS: metadata.jws, RoleJWS: role}
	result, err := c.actor.ExchangeVaultGrant(ctx, request.Access.Actor, digest, proofs, func(ctx context.Context) error {
		return c.checkSnapshot(ctx, request, scope)
	})
	if err != nil || ctx.Err() != nil {
		return vaultkv.Grant{}, safeGrantError(ctx, err)
	}
	expected := GrantExpectation{Scope: scope, GrantWindow: GrantWindow{
		StartedAt: window.started, Deadline: window.deadline,
		MetadataIssuedAt: time.Unix(metadata.issuedAt, 0).UTC(), MetadataExpiresAt: window.expires,
		RoleIssuedAt: verified.issued, RoleExpiresAt: verified.expires, RoleObservedAt: verified.observed,
		MetadataJTI: metadata.jti, RoleJTI: verified.jti,
		ProjectionRevision: verified.projectionRevision, ProjectionDigest: verified.projectionDigest,
	}}
	if c.grants.Verify(result.JWT, result.ExpiresAt, expected, c.now()) != nil || ctx.Err() != nil {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	ctx, finish := context.WithDeadline(ctx, result.ExpiresAt)
	defer finish()
	currentDigest, err := c.actor.CredentialDigest(ctx, request.Access.Actor)
	if err != nil || ctx.Err() != nil {
		return vaultkv.Grant{}, safeGrantError(ctx, err)
	}
	if currentDigest != digest {
		return vaultkv.Grant{}, access.ErrUnauthenticated
	}
	if err := c.checkSnapshot(ctx, request, scope); err != nil {
		return vaultkv.Grant{}, err
	}
	if !c.now().Before(result.ExpiresAt) || ctx.Err() != nil {
		return vaultkv.Grant{}, vaultkv.ErrUnavailable
	}
	return vaultkv.Grant{Request: request, Role: scope.Role, Policy: scope.Policy, JWT: result.JWT,
		Mode: c.config.Profile.AuthMode, ExpiresAt: result.ExpiresAt, MaxTokenTTL: int(scope.RoleProfile.TokenTTL)}, nil
}

func safeGrantError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return vaultkv.ErrUnavailable
	case errors.Is(err, access.ErrUnauthenticated):
		return access.ErrUnauthenticated
	case errors.Is(err, access.ErrVaultExchangeDenied), errors.Is(err, vaultkv.ErrPermissionDenied):
		return vaultkv.ErrPermissionDenied
	default:
		return vaultkv.ErrUnavailable
	}
}
