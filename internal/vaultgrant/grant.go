// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	grantJWTType     = "iori-vault-grant+jwt"
	accessTokenType  = "at+jwt"
	grantAlgorithm   = "RS256"
	maxGrantJWTBytes = 8 << 10
	maxGrantLifetime = 3 * time.Second
)

var (
	ErrInvalidGrantConfig = errors.New("invalid Vault grant verification profile")
	ErrInvalidGrant       = errors.New("invalid Vault grant")
)

// GrantVerifierConfig pins the dedicated Kaname issuer, audience and RSA key.
type GrantVerifierConfig struct {
	Issuer    string
	Audience  string
	KeyID     string
	PublicKey *rsa.PublicKey
	AuthMode  vaultkv.AuthMode
}

type GrantVerifier struct {
	issuer    string
	audience  string
	keyID     string
	publicKey rsa.PublicKey
	authMode  vaultkv.AuthMode
}

// GrantWindow carries the trusted times and identifiers of both verified input
// proofs and their common attempt.
type GrantWindow struct {
	StartedAt          time.Time
	Deadline           time.Time
	MetadataIssuedAt   time.Time
	MetadataExpiresAt  time.Time
	RoleIssuedAt       time.Time
	RoleExpiresAt      time.Time
	RoleObservedAt     time.Time
	MetadataJTI        string
	RoleJTI            string
	ProjectionRevision string
	ProjectionDigest   string
}

// GrantExpectation binds the result to the derived Vault scope and live proofs.
type GrantExpectation struct {
	Scope
	GrantWindow
}

type grantHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type grantClaims struct {
	SchemaVersion int    `json:"sv"`
	Issuer        string `json:"iss"`
	Audience      string `json:"aud"`
	JTI           string `json:"jti"`
	IssuedAt      int64  `json:"iat"`
	NotBefore     int64  `json:"nbf"`
	Expiration    int64  `json:"exp"`
	grantBinding
}

type grantBinding struct {
	SubjectID       string            `json:"sub"`
	ClientID        string            `json:"client_id"`
	InstallationID  string            `json:"installation_id"`
	AttemptID       string            `json:"attempt_id"`
	RPC             string            `json:"rpc"`
	AuthzObject     string            `json:"authz_object"`
	Relation        string            `json:"relation"`
	AccountID       string            `json:"account_id"`
	ProjectID       string            `json:"project_id"`
	ApplicationID   string            `json:"application_id"`
	EnvironmentID   string            `json:"environment_id"`
	Kind            string            `json:"kind"`
	ResourceID      string            `json:"resource_id"`
	ExpectedVersion string            `json:"expected_version"`
	Version         string            `json:"version"`
	Purpose         vaultkv.Purpose   `json:"vault_purpose"`
	Operation       vaultkv.Operation `json:"vault_op"`
	VaultPath       string            `json:"vault_path"`
	Role            string            `json:"role"`
	ACLDigest       string            `json:"acl_digest"`
	IntentID        string            `json:"intent_id,omitempty"`
	OperationID     string            `json:"operation_id,omitempty"`
	MarkerDigest    string            `json:"marker_digest,omitempty"`
}

func NewGrantVerifier(config GrantVerifierConfig) (*GrantVerifier, error) {
	key := config.PublicKey
	if (config.AuthMode != "" && config.AuthMode != vaultkv.AuthKanameJWT) ||
		!validGrantIssuerValue(config.Issuer) || !validGrantIssuerValue(config.Audience) ||
		!jwsv1.ValidID(config.KeyID) || key == nil || key.N == nil || key.N.Sign() <= 0 || key.N.Bit(0) != 1 ||
		key.N.BitLen() < 2048 || key.N.BitLen() > 8192 || key.E < 3 || key.E > 1<<31-1 || key.E%2 != 1 {
		return nil, ErrInvalidGrantConfig
	}
	return &GrantVerifier{
		issuer: config.Issuer, audience: config.Audience, keyID: config.KeyID, authMode: config.AuthMode,
		publicKey: rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E},
	}, nil
}

func validGrantIssuerValue(value string) bool {
	return len(value) > 0 && len(value) <= 1024 && utf8.ValidString(value) &&
		strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) == -1
}

// Verify checks the signed grant, RPC expiry and live scope before using the
// credential in the configured Vault access mode.
func (v *GrantVerifier) Verify(raw string, expiresAt time.Time, expected GrantExpectation, now time.Time) error {
	if v == nil || v.publicKey.N == nil || expected.VaultAudience != v.audience ||
		len(raw) == 0 || len(raw) > maxGrantJWTBytes || strings.ContainsAny(raw, "\r\n") {
		return ErrInvalidGrant
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return ErrInvalidGrant
	}
	encoding := base64.RawURLEncoding.Strict()
	headerBytes, err := encoding.DecodeString(parts[0])
	var header grantHeader
	typ := grantJWTType
	if v.authMode == vaultkv.AuthKanameJWT {
		typ = accessTokenType
	}
	if err != nil || !jwsv1.DecodeCanonical(headerBytes, &header) ||
		header.Algorithm != grantAlgorithm || header.Type != typ || header.KeyID != v.keyID {
		return ErrInvalidGrant
	}
	signature, err := encoding.DecodeString(parts[2])
	if err != nil || len(signature) != v.publicKey.Size() {
		return ErrInvalidGrant
	}
	digest := sha256.Sum256([]byte(raw[:len(parts[0])+1+len(parts[1])]))
	if rsa.VerifyPKCS1v15(&v.publicKey, crypto.SHA256, digest[:], signature) != nil {
		return ErrInvalidGrant
	}
	payload, err := encoding.DecodeString(parts[1])
	if err != nil {
		return ErrInvalidGrant
	}
	claims, ok := v.decodeClaims(payload, expected)
	if !ok ||
		claims.Issuer != v.issuer || claims.Audience != v.audience ||
		!claims.grantBinding.matches(expected.Scope) ||
		!claims.within(expected, expiresAt, now) {
		return ErrInvalidGrant
	}
	return nil
}

func (v *GrantVerifier) decodeClaims(payload []byte, expected GrantExpectation) (grantClaims, bool) {
	if v.authMode == vaultkv.AuthKanameJWT {
		var claims directGrantClaims
		if !jwsv1.DecodeCanonical(payload, &claims) || claims.SchemaVersion != 2 || !claims.authorizes(expected.Scope) ||
			!validModelRevision(expected.ProjectionRevision) || !sha256Tag.MatchString(expected.ProjectionDigest) ||
			claims.ProjectionRevision != expected.ProjectionRevision || claims.ProjectionDigest != expected.ProjectionDigest {
			return grantClaims{}, false
		}
		claims.grantClaims.Audience = claims.Audience[0]
		return claims.grantClaims, true
	}
	var claims grantClaims
	if expected.ProjectionRevision != "" || expected.ProjectionDigest != "" ||
		!jwsv1.DecodeCanonical(payload, &claims) || claims.SchemaVersion != 1 || !jwsv1.ValidJTI(claims.JTI) {
		return grantClaims{}, false
	}
	return claims, true
}

func (binding grantBinding) matches(scope Scope) bool {
	expected := grantBinding{
		SubjectID: scope.SubjectID, ClientID: scope.ClientID, InstallationID: scope.InstallationID, AttemptID: scope.AttemptID,
		RPC: scope.RPC, AuthzObject: scope.AuthzObject, Relation: scope.Relation, AccountID: scope.AccountID,
		ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID,
		Kind: scope.Kind, ResourceID: scope.ResourceID, ExpectedVersion: scope.ExpectedVersion, Version: scope.Version,
		Purpose: scope.Purpose, Operation: scope.Operation, VaultPath: scope.VaultPath, Role: scope.Role, ACLDigest: scope.ACLDigest,
		IntentID: scope.IntentID, OperationID: scope.OperationID, MarkerDigest: scope.MarkerDigest,
	}
	if binding != expected {
		return false
	}
	// Scope comes from Derive. Keep a complete binding even if a caller passes
	// a zero or incomplete Scope instead of deriving it.
	for _, value := range [...]string{
		binding.SubjectID, binding.ClientID, binding.InstallationID, binding.RPC, binding.AuthzObject,
		binding.Relation, binding.AccountID, binding.ProjectID, binding.ApplicationID, binding.EnvironmentID,
		binding.Kind, binding.ResourceID, binding.ExpectedVersion, binding.Version, string(binding.Operation),
		binding.VaultPath, binding.Role, binding.ACLDigest,
	} {
		if value == "" {
			return false
		}
	}
	switch binding.Purpose {
	case vaultkv.PurposeWrite, vaultkv.PurposeRecover:
		return binding.IntentID != "" && binding.OperationID != "" && binding.MarkerDigest != ""
	case vaultkv.PurposeRead, vaultkv.PurposeReference:
		return binding.IntentID == "" && binding.OperationID == "" && binding.MarkerDigest == ""
	default:
		return false
	}
}

func (claims grantClaims) within(expected GrantExpectation, expiresAt, now time.Time) bool {
	if !jwsv1.ValidJTI(claims.AttemptID) ||
		!jwsv1.ValidJTI(expected.MetadataJTI) || !jwsv1.ValidJTI(expected.RoleJTI) ||
		claims.JTI == claims.AttemptID || claims.JTI == expected.MetadataJTI || claims.JTI == expected.RoleJTI ||
		expected.MetadataJTI == expected.RoleJTI || expected.MetadataJTI == claims.AttemptID || expected.RoleJTI == claims.AttemptID {
		return false
	}
	if claims.IssuedAt <= 0 || claims.IssuedAt != claims.NotBefore ||
		claims.Expiration <= claims.IssuedAt || claims.Expiration > jwsv1.MaxSafeEpoch ||
		claims.Expiration-claims.IssuedAt > int64(maxGrantLifetime/time.Second) ||
		expected.StartedAt.IsZero() || !expected.Deadline.After(expected.StartedAt) ||
		expected.Deadline.Sub(expected.StartedAt) > maxGrantLifetime ||
		expected.RoleObservedAt.Before(expected.StartedAt) || expected.RoleObservedAt.After(now) ||
		expected.MetadataIssuedAt.IsZero() || expected.MetadataIssuedAt.Nanosecond() != 0 ||
		expected.MetadataIssuedAt.Unix() < expected.StartedAt.Unix() || !expected.MetadataIssuedAt.Before(expected.MetadataExpiresAt) ||
		expected.RoleIssuedAt.IsZero() || expected.RoleIssuedAt.Nanosecond() != 0 ||
		expected.RoleIssuedAt.Unix() < expected.RoleObservedAt.Unix() || !expected.RoleIssuedAt.Before(expected.RoleExpiresAt) ||
		!now.Before(expected.Deadline) {
		return false
	}
	exp := time.Unix(claims.Expiration, 0)
	return claims.IssuedAt >= max(expected.MetadataIssuedAt.Unix(), expected.RoleIssuedAt.Unix()) &&
		claims.NotBefore <= now.Unix() && now.Before(exp) &&
		exp.Equal(expiresAt) && !exp.After(expected.Deadline) && !exp.After(expected.MetadataExpiresAt) &&
		!exp.After(expected.RoleExpiresAt) && !exp.After(expected.ActorExpiresAt)
}
