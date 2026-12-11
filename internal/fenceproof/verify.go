// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package fenceproof verifies Iori effect-owner attestations.
package fenceproof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// Type identifies the fence JWS profile and its replay namespace.
const Type = "iori-fence+jwt"

// MaxAttestationBytes is the compact proof size limit for this profile.
const MaxAttestationBytes = jwsv1.MaxProofBytes

// ErrEvidenceInvalid covers malformed, untrusted or mismatched evidence.
var ErrEvidenceInvalid = errors.New("fence evidence is invalid")

// Address is the canonical Kaname/Iori environment address.
type Address struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

// Scope authorizes a key for one exact target and mechanism in the installation.
type Scope struct {
	Kind      string
	TargetID  string
	Mechanism string
}

// TrustedKey is an Ed25519 public key pinned by the installation for fence proofs.
type TrustedKey struct {
	Issuer    string
	KeyID     string
	PublicKey ed25519.PublicKey
	Scopes    []Scope
}

// Attempt binds the signed evidence to one target in the barrier report.
type Attempt struct {
	Address       Address
	Generation    int64
	Revision      int64
	TargetsDigest string
	ObservedAt    time.Time
	// RequestedAt is the persisted request time of this generation. Its zero
	// value is only for cryptographic validation of an already superseded
	// generation that cannot be activated by the caller.
	RequestedAt time.Time
	Kind        string
	TargetID    string
	Mechanism   string
	EvidenceRef string
}

func (a Attempt) scope() Scope {
	return Scope{Kind: a.Kind, TargetID: a.TargetID, Mechanism: a.Mechanism}
}

// Verified identifies the proof for durable replay checking. Bind
// (Issuer, Type, JTI) to ClaimsDigest when accepting a barrier. The digest
// covers the canonical payload and stays stable across key rotation.
type Verified struct {
	Issuer       string
	KeyID        string
	JTI          string
	ClaimsDigest [sha256.Size]byte
	IssuedAt     time.Time
	ExpiresAt    time.Time
}

type keyID struct {
	issuer string
	id     string
}

type pinnedKey struct {
	public ed25519.PublicKey
	scopes map[Scope]struct{}
}

// Verifier holds an immutable, fence-only key set for one exact audience.
type Verifier struct {
	audience string
	keys     map[keyID]pinnedKey
}

// NewVerifier snapshots trusted configuration. Install a replacement verifier
// to update or rotate fence keys.
func NewVerifier(audience string, keys []TrustedKey) (*Verifier, error) {
	if !jwsv1.ValidID(audience) || len(keys) == 0 {
		return nil, errors.New("fence verifier requires an exact audience and pinned keys")
	}
	pins := make(map[keyID]pinnedKey, len(keys))
	for i, key := range keys {
		if !jwsv1.ValidID(key.Issuer) || !jwsv1.ValidID(key.KeyID) ||
			len(key.PublicKey) != ed25519.PublicKeySize || len(key.Scopes) == 0 {
			return nil, fmt.Errorf("invalid fence key configuration at index %d", i)
		}
		id := keyID{issuer: key.Issuer, id: key.KeyID}
		if _, exists := pins[id]; exists {
			return nil, fmt.Errorf("duplicate fence key configuration at index %d", i)
		}
		scopes := make(map[Scope]struct{}, len(key.Scopes))
		for j, scope := range key.Scopes {
			if !(target{Kind: scope.Kind, TargetID: scope.TargetID}).valid() || !validMechanism(scope.Mechanism) {
				return nil, fmt.Errorf("invalid fence key scope at key index %d, scope index %d", i, j)
			}
			scopes[scope] = struct{}{}
		}
		pins[id] = pinnedKey{public: slices.Clone(key.PublicKey), scopes: scopes}
	}
	return &Verifier{audience: audience, keys: pins}, nil
}

// Verify checks one proof for a new barrier attempt. The caller separately
// checks current authorization, assignment, revision and plan before writing.
func (v *Verifier) Verify(raw string, now time.Time, attempt Attempt) (Verified, error) {
	var claims payload
	proof, ok := jwsv1.Decode(raw, Type, &claims)
	if !ok {
		return Verified{}, ErrEvidenceInvalid
	}
	return v.verifyClaims(proof, claims, 1, now, attempt)
}

func (v *Verifier) verifyClaims(proof jwsv1.Compact, claims payload, version int, now time.Time, attempt Attempt) (Verified, error) {
	if v == nil || claims.Version != version || claims.Audience != v.audience || !jwsv1.ValidJTI(claims.JTI) {
		return Verified{}, ErrEvidenceInvalid
	}
	key, ok := v.keys[keyID{issuer: claims.Issuer, id: proof.KeyID}]
	if !ok || !ed25519.Verify(key.public, proof.SigningInput, proof.Signature) {
		return Verified{}, ErrEvidenceInvalid
	}
	scope := Scope{Kind: claims.Target.Kind, TargetID: claims.Target.TargetID, Mechanism: claims.Mechanism}
	if _, ok := key.scopes[scope]; !ok || !claims.matches(attempt) || !claims.validTime(now, attempt) {
		return Verified{}, ErrEvidenceInvalid
	}
	return Verified{
		Issuer:       claims.Issuer,
		KeyID:        proof.KeyID,
		JTI:          claims.JTI,
		ClaimsDigest: sha256.Sum256(proof.Payload),
		IssuedAt:     time.Unix(claims.IssuedAt, 0).UTC(),
		ExpiresAt:    time.Unix(claims.ExpiresAt, 0).UTC(),
	}, nil
}
