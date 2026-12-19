// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadgrant

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	readOperation    = "read"
	observeOperation = "observe"
	zeroTokenDigest  = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

type proofHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type proofClaims struct {
	SchemaVersion          int                        `json:"sv"`
	Issuer                 string                     `json:"iss"`
	Audience               string                     `json:"aud"`
	JTI                    string                     `json:"jti"`
	StartedAtMS            int64                      `json:"started_at_ms"`
	IssuedAtMS             int64                      `json:"issued_at_ms"`
	DeadlineMS             int64                      `json:"deadline_ms"`
	Operation              string                     `json:"operation"`
	VaultOrigin            string                     `json:"vault_origin"`
	VaultMount             string                     `json:"vault_mount"`
	Approval               approvalClaims             `json:"approval"`
	Credential             credentialClaims           `json:"credential"`
	Reference              workloaddelivery.Reference `json:"reference"`
	Keys                   []string                   `json:"keys"`
	DatabaseBindingDigests []string                   `json:"database_binding_digests,omitempty"`
}

type approvalClaims struct {
	Query                  ApprovalQuery          `json:"query"`
	Scope                  workloaddelivery.Scope `json:"scope"`
	AuditID                string                 `json:"audit_id"`
	PodOwnerUID            string                 `json:"pod_owner_uid"`
	RootControllerUID      string                 `json:"root_controller_uid"`
	FenceTargetID          string                 `json:"fence_target_id"`
	ProtectedTargetsDigest string                 `json:"protected_targets_digest"`
	FenceInventoryDigest   string                 `json:"fence_inventory_digest"`
	ACLDigest              string                 `json:"acl_digest"`
	ProjectionRevision     string                 `json:"projection_revision"`
	ProjectionDigest       string                 `json:"projection_digest"`
	ProfileTokenAudience   string                 `json:"profile_token_audience"`
	ServiceAccountID       string                 `json:"service_account_id"`
	ClientID               string                 `json:"client_id"`
	Job                    JobProvenance          `json:"job,omitzero"`
}

type credentialClaims struct {
	Issuer      string `json:"iss"`
	Audience    string `json:"aud"`
	SubjectID   string `json:"sub"`
	AccountID   string `json:"account_id"`
	ClientID    string `json:"client_id"`
	TokenDigest string `json:"token_digest"`
}

func makeClaims(config Config, issuer string, request Request, issued time.Time) proofClaims {
	a := request.Approval
	t := request.Token
	return proofClaims{
		SchemaVersion: 1, Issuer: issuer, Audience: config.Audience, JTI: request.AttemptID,
		StartedAtMS: request.StartedAt.UnixMilli(), IssuedAtMS: issued.UnixMilli(), DeadlineMS: request.Deadline.UnixMilli(),
		Operation: readOperation, VaultOrigin: request.Endpoint.Origin, VaultMount: request.Endpoint.KVMount,
		Approval: approvalClaims{
			Query: a.Query, Scope: a.Scope, AuditID: a.AuditID, PodOwnerUID: a.PodOwnerUID,
			RootControllerUID: a.RootControllerUID, FenceTargetID: a.FenceTargetID,
			ProtectedTargetsDigest: a.ProtectedTargetsDigest, FenceInventoryDigest: a.FenceInventoryDigest, ACLDigest: a.ACLDigest,
			ProjectionRevision: a.Projection.Revision, ProjectionDigest: a.Projection.Digest,
			ProfileTokenAudience: a.ProfileTokenAudience, ServiceAccountID: a.ServiceAccountID, ClientID: a.ClientID,
			Job: a.Job,
		},
		Credential: credentialClaims{
			Issuer: t.Issuer, Audience: t.Audience, SubjectID: t.Actor.SubjectID, AccountID: t.Actor.AccountID,
			ClientID: t.Actor.ClientID, TokenDigest: digestString(t),
		},
		Reference: request.Reference, Keys: request.Keys, DatabaseBindingDigests: request.DatabaseBindingDigests,
	}
}

func (c proofClaims) matches(config Config, issuer, operation string) bool {
	return c.SchemaVersion == 1 && c.Operation == operation && c.Issuer == issuer &&
		c.Audience == config.Audience && c.VaultOrigin == config.Endpoint.Origin && c.VaultMount == config.Endpoint.KVMount
}

func (c credentialClaims) valid(config Config, approval Approval) bool {
	return c.Issuer == config.OAuthIssuer && c.Audience == config.VaultAudience &&
		c.SubjectID == "service_account:"+approval.ServiceAccountID &&
		c.ClientID == approval.ClientID && c.AccountID == approval.Scope.AccountID &&
		c.TokenDigest != zeroTokenDigest && workloaddelivery.ValidMaterialDigest(c.TokenDigest)
}

func (c credentialClaims) matches(token vaultgrant.ProtectedToken) bool {
	return c.Issuer == token.Issuer && c.Audience == token.Audience && c.SubjectID == token.Actor.SubjectID &&
		c.AccountID == token.Actor.AccountID && c.ClientID == token.Actor.ClientID &&
		subtle.ConstantTimeCompare([]byte(c.TokenDigest), []byte(digestString(token))) == 1
}

func (c proofClaims) metadata(endpoint vaultkv.Endpoint) VerifiedSignedMetadata {
	a := c.Approval
	return VerifiedSignedMetadata{
		attemptID: c.JTI, startedAt: time.UnixMilli(c.StartedAtMS).UTC(), deadline: time.UnixMilli(c.DeadlineMS).UTC(),
		approval: Approval{
			Query: a.Query, Scope: a.Scope, AuditID: a.AuditID, PodOwnerUID: a.PodOwnerUID,
			RootControllerUID: a.RootControllerUID, FenceTargetID: a.FenceTargetID,
			ProtectedTargetsDigest: a.ProtectedTargetsDigest, FenceInventoryDigest: a.FenceInventoryDigest, ACLDigest: a.ACLDigest,
			Projection:           vaultgrant.AppliedProjection{Revision: a.ProjectionRevision, Digest: a.ProjectionDigest},
			ProfileTokenAudience: a.ProfileTokenAudience, VaultAudience: c.Credential.Audience,
			ServiceAccountID: a.ServiceAccountID, ClientID: a.ClientID,
			Job: a.Job,
		},
		endpoint: endpoint, reference: c.Reference, keys: c.Keys, databaseBindingDigests: c.DatabaseBindingDigests,
	}
}

func digestString(token vaultgrant.ProtectedToken) string {
	return "sha256:" + hex.EncodeToString(token.Digest[:])
}

func wireType(operation string) string {
	if operation == observeOperation {
		return observationProofType
	}
	return proofType
}

func signProof(key vaultgrant.SigningKey, claims proofClaims) (string, error) {
	header, err := canonicalSegment(proofHeader{Algorithm: "Ed25519", KeyID: key.KeyID, Type: wireType(claims.Operation)})
	if err != nil {
		return "", ErrProof
	}
	payload, err := canonicalSegment(claims)
	if err != nil {
		return "", ErrProof
	}
	encoding := base64.RawURLEncoding
	input := header + "." + payload
	if len(input)+1+encoding.EncodedLen(ed25519.SignatureSize) > MaxProofBytes {
		return "", ErrProof
	}
	return input + "." + encoding.EncodeToString(ed25519.Sign(key.Key, []byte(input))), nil
}

func canonicalSegment(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(encoded)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canonical), nil
}
