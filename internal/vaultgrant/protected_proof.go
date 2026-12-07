// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	protectedProofType  = "iori-vault-operation+jwt"
	protectedBodyDomain = "iori-vault-operation-body-v1\x00"
	// MaxProtectedProofBytes bounds the compact proof passed to the route.
	MaxProtectedProofBytes = maxEvidenceBytes
)

var (
	// ErrProtectedProof covers malformed or mismatched protected evidence.
	ErrProtectedProof       = errors.New("invalid protected Vault operation proof")
	errProtectedProofConfig = errors.New("invalid protected Vault operation proof configuration")
)

// ProtectedProofConfig pins the authoritative Vault endpoint, the separate
// proof audience of the guard, and approved Iori/Vault credential client pairs.
type ProtectedProofConfig struct {
	Profile        Profile
	Endpoint       vaultkv.Endpoint
	Audience       string
	OAuthIssuer    string
	ClientBindings map[string]string
	BodyKeyID      string
	BodyKey        []byte
}

// ProtectedToken is the identity and digest of the exact OAuth access token
// admitted by the installed direct-audience Kaname authority.
type ProtectedToken struct {
	Actor    access.Actor
	Issuer   string
	Audience string
	Digest   [sha256.Size]byte
}

// ProtectedProofRequest is the HTTP request observed by the protected route.
type ProtectedProofRequest struct {
	Route     vaultkv.Route
	Namespace string
	Body      []byte
}

// VerifiedProtectedProof binds the observed request to its scope and the
// projection to read back. The route must still check current rights and
// projection, then durably consume Scope.AttemptID before using the proof.
type VerifiedProtectedProof struct {
	Scope      Scope
	Projection AppliedProjection
	ExpiresAt  time.Time
}

type protectedProofProfile struct {
	profile        Profile
	endpoint       vaultkv.Endpoint
	audience       string
	oauthIssuer    string
	clientBindings map[string]string
	bodyKeyID      string
	bodyKey        [sha256.Size]byte
}

type ProtectedProofSigner struct {
	profile protectedProofProfile
	key     SigningKey
}

type ProtectedProofVerifier struct {
	profile protectedProofProfile
	key     RoleKey
}

func NewProtectedProofSigner(cfg ProtectedProofConfig, key SigningKey) (*ProtectedProofSigner, error) {
	if !validSigningKey(key) || key.Issuer == cfg.OAuthIssuer ||
		hmac.Equal(cfg.BodyKey, key.Key[:ed25519.SeedSize]) ||
		hmac.Equal(cfg.BodyKey, key.Key[ed25519.SeedSize:]) {
		return nil, errProtectedProofConfig
	}
	profile, err := newProtectedProofProfile(cfg)
	if err != nil {
		return nil, err
	}
	key.Key = slices.Clone(key.Key)
	return &ProtectedProofSigner{profile: profile, key: key}, nil
}

func NewProtectedProofVerifier(cfg ProtectedProofConfig, key RoleKey) (*ProtectedProofVerifier, error) {
	if !validRoleKey(key) || key.Issuer == cfg.OAuthIssuer || hmac.Equal(cfg.BodyKey, key.Key) {
		return nil, errProtectedProofConfig
	}
	profile, err := newProtectedProofProfile(cfg)
	if err != nil {
		return nil, err
	}
	key.Key = slices.Clone(key.Key)
	return &ProtectedProofVerifier{profile: profile, key: key}, nil
}

// Endpoint identifies the only authoritative Vault endpoint accepted by this verifier.
func (v *ProtectedProofVerifier) Endpoint() vaultkv.Endpoint {
	if v == nil {
		return vaultkv.Endpoint{}
	}
	return v.profile.endpoint
}

func newProtectedProofProfile(cfg ProtectedProofConfig) (protectedProofProfile, error) {
	if cfg.Profile.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Endpoint.AuthMode != cfg.Profile.AuthMode ||
		cfg.Endpoint.KVMount != cfg.Profile.KVMount || cfg.Endpoint.Validate() != nil || !validScopeProfile(cfg.Profile) ||
		!trustName.MatchString(cfg.Audience) || cfg.Audience == cfg.Profile.VaultAudience ||
		!validGrantIssuerValue(cfg.OAuthIssuer) || !jwsv1.ValidID(cfg.BodyKeyID) ||
		len(cfg.BodyKey) != sha256.Size || hmac.Equal(cfg.BodyKey, make([]byte, sha256.Size)) ||
		len(cfg.ClientBindings) == 0 {
		return protectedProofProfile{}, errProtectedProofConfig
	}
	bindings := make(map[string]string, len(cfg.ClientBindings))
	for primary, vault := range cfg.ClientBindings {
		if !jwsv1.ValidID(primary) || !jwsv1.ValidID(vault) {
			return protectedProofProfile{}, errProtectedProofConfig
		}
		bindings[primary] = vault
	}
	return protectedProofProfile{
		profile: cfg.Profile, endpoint: cfg.Endpoint, audience: cfg.Audience, oauthIssuer: cfg.OAuthIssuer,
		clientBindings: bindings, bodyKeyID: cfg.BodyKeyID, bodyKey: [sha256.Size]byte(cfg.BodyKey),
	}, nil
}

// Scope rederives the exact projection scope with the Vault credential client
// after checking the original subject, account and approved client pair.
func (s *ProtectedProofSigner) Scope(request vaultkv.GrantRequest, token ProtectedToken) (Scope, error) {
	if s == nil {
		return Scope{}, ErrProtectedProof
	}
	return s.profile.scope(request, token)
}

func (p *protectedProofProfile) scope(request vaultkv.GrantRequest, token ProtectedToken) (Scope, error) {
	primary := request.Access.Actor
	if request.Endpoint != p.endpoint || token.Issuer != p.oauthIssuer || token.Audience != p.profile.VaultAudience ||
		token.Digest == ([sha256.Size]byte{}) || token.Actor.SubjectID != primary.SubjectID ||
		token.Actor.AccountID != primary.AccountID || (primary.AccountID != "" && primary.AccountID != request.Target.AccountID) ||
		!jwsv1.ValidID(primary.ClientID) || !jwsv1.ValidID(token.Actor.ClientID) ||
		p.clientBindings[primary.ClientID] != token.Actor.ClientID {
		return Scope{}, ErrProtectedProof
	}
	request.Access.Actor = token.Actor
	scope, err := Derive(request, p.profile)
	if err != nil {
		return Scope{}, ErrProtectedProof
	}
	return scope, nil
}

// Sign encodes a checked operation. The caller supplies the current applied
// projection and confirms the durable original intent or published snapshot.
func (s *ProtectedProofSigner) Sign(now time.Time, operation vaultkv.ProtectedOperation, token ProtectedToken,
	projection AppliedProjection,
) (string, error) {
	request := operation.Request
	scope, err := s.Scope(request, token)
	if err != nil || !validProtectedProjection(projection) ||
		!validProtectedWindow(request.StartedAt, now.UTC().Truncate(time.Millisecond), request.Deadline, now) ||
		request.Deadline.After(request.Access.Actor.ExpiresAt) || request.Deadline.After(token.Actor.ExpiresAt) {
		return "", ErrProtectedProof
	}
	route, err := vaultkv.CanonicalRoute(request)
	if err != nil || operation.ValidateBody() != nil {
		return "", ErrProtectedProof
	}

	claims := makeProtectedClaims(&s.profile, s.key.Issuer, now, request, route, token, scope, projection)
	if request.Operation == vaultkv.OperationCASCreate {
		claims.Write = &protectedWrite{
			CAS: 0, KeyID: s.profile.bodyKeyID, MAC: s.profile.bodyMAC(request.AttemptID, operation.Body),
		}
	}
	return signEd25519(s.key, protectedProofType, claims)
}

// Verify checks the signature, the authenticated original JWT binding and
// the exact HTTP request before exposing the derived operation scope.
func (v *ProtectedProofVerifier) Verify(now time.Time, raw string, token ProtectedToken, observed ProtectedProofRequest) (VerifiedProtectedProof, error) {
	if v == nil {
		return VerifiedProtectedProof{}, ErrProtectedProof
	}
	var claims protectedProofClaims
	proof, ok := jwsv1.DecodeBounded(raw, protectedProofType, MaxProtectedProofBytes, &claims)
	if !ok || proof.KeyID != v.key.KeyID || claims.Issuer != v.key.Issuer ||
		!ed25519.Verify(v.key.Key, proof.SigningInput, proof.Signature) {
		return VerifiedProtectedProof{}, ErrProtectedProof
	}
	request, ok := claims.request(&v.profile, now, token)
	if !ok || observed.Namespace != v.profile.endpoint.Namespace {
		return VerifiedProtectedProof{}, ErrProtectedProof
	}
	scope, err := v.profile.scope(request, token)
	if err != nil || claims.ACLDigest != scope.ACLDigest || claims.ScopeDigest != scope.RoleDigest {
		return VerifiedProtectedProof{}, ErrProtectedProof
	}
	route, err := vaultkv.CanonicalRoute(request)
	if err != nil || observed.Route != route || claims.Route != fromProtectedRoute(route) {
		return VerifiedProtectedProof{}, ErrProtectedProof
	}
	operation := vaultkv.ProtectedOperation{Request: request, Body: observed.Body}
	if operation.ValidateBody() != nil || !claims.matchesWrite(&v.profile, operation) {
		return VerifiedProtectedProof{}, ErrProtectedProof
	}
	return VerifiedProtectedProof{Scope: scope, Projection: AppliedProjection(claims.Projection), ExpiresAt: request.Deadline}, nil
}

func validProtectedProjection(projection AppliedProjection) bool {
	return validModelRevision(projection.Revision) && sha256Tag.MatchString(projection.Digest)
}

func (p *protectedProofProfile) bodyMAC(attempt string, body []byte) string {
	mac := hmac.New(sha256.New, p.bodyKey[:])
	binding := strings.Join([]string{p.profile.InstallationID, attempt, p.bodyKeyID, ""}, "\x00")
	_, _ = mac.Write([]byte(protectedBodyDomain))
	_, _ = mac.Write([]byte(binding))
	_, _ = mac.Write(body)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}
