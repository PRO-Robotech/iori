// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	metadataType       = "iori-vault-metadata+jwt"
	directMetadataType = "iori-vault-direct-metadata+jwt"
	roleType           = "iori-vault-role+jwt"
	projectionType     = "iori-vault-projection+jwt"
	maxWindow          = 3 * time.Second
	maxEvidenceBytes   = 8 << 10
)

type evidenceWindow struct {
	started, deadline, expires time.Time
}

type evidenceHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type evidenceClaims struct {
	SV             int    `json:"sv"`
	Issuer         string `json:"iss"`
	Audience       string `json:"aud"`
	IssuedAt       int64  `json:"iat"`
	NotBefore      int64  `json:"nbf"`
	ExpiresAt      int64  `json:"exp"`
	JTI            string `json:"jti"`
	InstallationID string `json:"installation_id"`
	Caller         string `json:"caller"`
	AttemptID      string `json:"attempt_id"`
	StartedAtMS    string `json:"started_at_ms"`
	DeadlineMS     string `json:"deadline_ms"`
}

type metadataClaims struct {
	evidenceClaims
	SubjectID                 string            `json:"sub"`
	ClientID                  string            `json:"client_id"`
	AccessTokenHash           string            `json:"access_token_hash"`
	RPC                       string            `json:"rpc"`
	AuthzObject               string            `json:"authz_object"`
	Relation                  string            `json:"relation"`
	AccountID                 string            `json:"account_id"`
	ProjectID                 string            `json:"project_id"`
	ApplicationID             string            `json:"application_id"`
	EnvironmentID             string            `json:"environment_id"`
	Kind                      string            `json:"kind"`
	ResourceID                string            `json:"resource_id"`
	RegistrationSourceVersion string            `json:"registration_source_version"`
	ModelRevision             string            `json:"model_revision"`
	ModelDigest               string            `json:"model_digest"`
	Purpose                   vaultkv.Purpose   `json:"vault_purpose"`
	Operation                 vaultkv.Operation `json:"vault_op"`
	ExpectedVersion           string            `json:"expected_version"`
	Version                   string            `json:"version"`
	IntentID                  string            `json:"intent_id,omitempty"`
	OperationID               string            `json:"operation_id,omitempty"`
	MarkerDigest              string            `json:"marker_digest,omitempty"`
}

type roleClaims struct {
	evidenceClaims
	MetadataHash       string `json:"metadata_jws_hash"`
	Role               string `json:"role"`
	Policy             string `json:"policy"`
	RoleDigest         string `json:"role_digest"`
	ACLDigest          string `json:"acl_digest"`
	VaultProfileDigest string `json:"vault_profile_digest"`
	VaultPath          string `json:"vault_path"`
	ObservedAtMS       string `json:"observed_at_ms"`
	ProjectionRevision string `json:"projection_revision,omitempty"`
	ProjectionDigest   string `json:"projection_digest,omitempty"`
}

type signedMetadata struct {
	jws, jti string
	issuedAt int64
}

type verifiedRole struct {
	jti                                  string
	issued, expires, observed            time.Time
	projectionRevision, projectionDigest string
}

func attemptWindow(ctx context.Context, request vaultkv.GrantRequest, now time.Time) (evidenceWindow, bool) {
	started, deadline := request.StartedAt.UTC(), request.Deadline.UTC()
	if !started.Equal(started.Truncate(time.Millisecond)) || !deadline.Equal(deadline.Truncate(time.Millisecond)) ||
		started.UnixMilli() <= 0 || started.After(now) || !deadline.After(started) || deadline.Sub(started) > maxWindow ||
		request.Access.Actor.ExpiresAt.IsZero() || deadline.After(request.Access.Actor.ExpiresAt) {
		return evidenceWindow{}, false
	}
	if parent, ok := ctx.Deadline(); ok && deadline.After(parent) {
		return evidenceWindow{}, false
	}
	expires := deadline.Truncate(time.Second)
	if !now.Before(expires) || expires.Unix() > jwsv1.MaxSafeEpoch || ctx.Err() != nil {
		return evidenceWindow{}, false
	}
	return evidenceWindow{started, deadline, expires}, true
}

func (c *Issuer) signMetadata(scope Scope, window evidenceWindow, digest [sha256.Size]byte) (signedMetadata, error) {
	now := c.now().UTC()
	if now.Before(window.started) || !now.Before(window.expires) || digest == ([sha256.Size]byte{}) {
		return signedMetadata{}, vaultkv.ErrUnavailable
	}
	identifier, err := uuid.NewRandom()
	if err != nil || identifier.String() == scope.AttemptID {
		return signedMetadata{}, vaultkv.ErrUnavailable
	}
	claims := metadataClaims{
		evidenceClaims: evidenceClaims{SV: 1, Issuer: c.config.MetadataKey.Issuer, Audience: c.config.Audience,
			IssuedAt: now.Unix(), NotBefore: now.Unix(), ExpiresAt: window.expires.Unix(), JTI: identifier.String(),
			InstallationID: scope.InstallationID, Caller: c.config.Caller, AttemptID: scope.AttemptID,
			StartedAtMS: decimal(window.started.UnixMilli()), DeadlineMS: decimal(window.deadline.UnixMilli())},
		SubjectID: scope.SubjectID, ClientID: scope.ClientID, AccessTokenHash: "sha256:" + hex.EncodeToString(digest[:]),
		RPC: scope.RPC, AuthzObject: scope.AuthzObject, Relation: scope.Relation,
		AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID,
		Kind: scope.Kind, ResourceID: scope.ResourceID, RegistrationSourceVersion: scope.RegistrationSourceVersion,
		ModelRevision: c.config.ModelRevision, ModelDigest: c.config.ModelDigest, Purpose: scope.Purpose, Operation: scope.Operation,
		ExpectedVersion: scope.ExpectedVersion, Version: scope.Version, IntentID: scope.IntentID, OperationID: scope.OperationID, MarkerDigest: scope.MarkerDigest,
	}
	proofType := metadataType
	if c.config.Profile.AuthMode == vaultkv.AuthKanameJWT {
		proofType, claims.SV = directMetadataType, 2
	}
	jws, err := signEd25519(c.config.MetadataKey, proofType, claims)
	if err != nil {
		return signedMetadata{}, err
	}
	return signedMetadata{jws: jws, jti: claims.JTI, issuedAt: claims.IssuedAt}, nil
}

func (c *Issuer) verifyRole(scope Scope, window evidenceWindow, metadata signedMetadata, raw string) (verifiedRole, bool) {
	var claims roleClaims
	proof, ok := jwsv1.DecodeBounded(raw, roleProofType(c.config.Profile.AuthMode), maxEvidenceBytes, &claims)
	if !ok || !claims.matchesMode(c.config.Profile.AuthMode) || proof.KeyID != c.config.RoleKey.KeyID ||
		!ed25519.Verify(c.config.RoleKey.Key, proof.SigningInput, proof.Signature) {
		return verifiedRole{}, false
	}
	now := c.now().UTC()
	observedMS, err := strconv.ParseInt(claims.ObservedAtMS, 10, 64)
	observed := time.UnixMilli(observedMS).UTC()
	if err != nil || decimal(observedMS) != claims.ObservedAtMS || observed.Before(window.started) || observed.After(now) ||
		observed.Unix() < metadata.issuedAt || now.Unix() >= claims.ExpiresAt || claims.IssuedAt < observed.Unix() ||
		claims.IssuedAt > now.Unix() || claims.NotBefore != claims.IssuedAt || claims.ExpiresAt > window.expires.Unix() ||
		claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > 3 ||
		!jwsv1.ValidJTI(claims.JTI) || claims.JTI == scope.AttemptID || claims.JTI == metadata.jti {
		return verifiedRole{}, false
	}
	if claims.Issuer != c.config.RoleKey.Issuer || claims.Audience != c.config.Audience ||
		claims.InstallationID != scope.InstallationID || claims.Caller != c.config.Caller || claims.AttemptID != scope.AttemptID ||
		claims.StartedAtMS != decimal(window.started.UnixMilli()) || claims.DeadlineMS != decimal(window.deadline.UnixMilli()) ||
		claims.MetadataHash != taggedSHA256([]byte(metadata.jws)) || claims.Role != scope.Role || claims.Policy != scope.Policy ||
		claims.RoleDigest != scope.RoleDigest || claims.ACLDigest != scope.ACLDigest ||
		claims.VaultProfileDigest != scope.VaultProfileDigest || claims.VaultPath != scope.VaultPath {
		return verifiedRole{}, false
	}
	return verifiedRole{jti: claims.JTI, issued: time.Unix(claims.IssuedAt, 0).UTC(),
		expires: time.Unix(claims.ExpiresAt, 0).UTC(), observed: observed,
		projectionRevision: claims.ProjectionRevision, projectionDigest: claims.ProjectionDigest}, true
}

func roleProofType(mode vaultkv.AuthMode) string {
	if mode == vaultkv.AuthKanameJWT || mode == vaultkv.AuthProtectedOAuth {
		return projectionType
	}
	return roleType
}

func (claims roleClaims) matchesMode(mode vaultkv.AuthMode) bool {
	switch mode {
	case "":
		return claims.SV == 1 && claims.ProjectionRevision == "" && claims.ProjectionDigest == ""
	case vaultkv.AuthKanameJWT, vaultkv.AuthProtectedOAuth:
		return claims.SV == 2 && validModelRevision(claims.ProjectionRevision) && sha256Tag.MatchString(claims.ProjectionDigest)
	default:
		return false
	}
}

func signEd25519(key SigningKey, proofType string, claims any) (string, error) {
	header, err := canonicalSegment(evidenceHeader{Algorithm: "Ed25519", KeyID: key.KeyID, Type: proofType})
	if err != nil {
		return "", vaultkv.ErrUnavailable
	}
	payload, err := canonicalSegment(claims)
	if err != nil {
		return "", vaultkv.ErrUnavailable
	}
	input := header + "." + payload
	proof := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.Key, []byte(input)))
	if len(proof) > maxEvidenceBytes {
		return "", vaultkv.ErrUnavailable
	}
	return proof, nil
}

func canonicalSegment(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(data)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canonical), nil
}

func taggedSHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func decimal(value int64) string { return strconv.FormatInt(value, 10) }

func validModelRevision(value string) bool {
	revision, err := strconv.ParseInt(value, 10, 64)
	return err == nil && revision > 0 && decimal(revision) == value
}

func validCaller(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && len(value) <= 2048 && callerName.MatchString(value) && path.Clean(parsed.Path) == parsed.Path
}
