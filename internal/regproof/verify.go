// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package regproof verifies Iori v1 registration attestations.
package regproof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Type identifies the registration JWS profile and its replay namespace.
const Type = "iori-registration+jwt"

type Kind string

const (
	Application Kind = "application"
	Environment Kind = "environment"
)

// Address is the canonical Kaname/Iori address. An application has no EnvironmentID.
type Address struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId,omitempty"`
}

// Scope authorizes an Iori registration key for an exact kind, account,
// project, and installed provisioner profile.
type Scope struct {
	Kind               Kind
	AccountID          string
	ProjectID          string
	ProvisionerProfile string
}

// TrustedKey is an Ed25519 public key pinned by the installation.
type TrustedKey struct {
	Issuer    string
	KeyID     string
	PublicKey ed25519.PublicKey
	Scopes    []Scope
}

// Attempt binds a new proof to the request and its trusted server context.
type Attempt struct {
	Kind            Kind   // ConfirmRegistration method's resource kind.
	ResourceID      string // Resource ID from the request.
	CatalogRevision string // Catalog revision from the request.

	Reservation           Address   // Address of the persisted reservation.
	CreatedAt             time.Time // Original creation time of that reservation.
	ActiveCatalogRevision string    // Active catalog revision for this attempt.
	ProvisionerProfile    string    // Provisioner profile selected by trusted policy.
}

// Verified identifies the proof for durable replay checking. Bind
// (Issuer, Type, JTI) to ClaimsDigest in the confirmation transaction. The
// digest covers the canonical payload and stays stable across key rotation.
type Verified struct {
	Issuer       string
	KeyID        string
	JTI          string
	ClaimsDigest [sha256.Size]byte
	ExpiresAt    time.Time
}

var (
	ErrEvidenceInvalid        = errors.New("registration evidence is invalid")
	ErrProvisioningIncomplete = errors.New("registration evidence differs from the current reservation or catalog")
)

// VerificationError contains a contract error category and a safe request field.
type VerificationError struct {
	Field  string
	reason error
}

func (e *VerificationError) Error() string { return e.reason.Error() }
func (e *VerificationError) Unwrap() error { return e.reason }

func invalid(field string) error {
	return &VerificationError{Field: field, reason: ErrEvidenceInvalid}
}

func incomplete(field string) error {
	return &VerificationError{Field: field, reason: ErrProvisioningIncomplete}
}

type keyID struct {
	issuer string
	id     string
}

type pinnedKey struct {
	public ed25519.PublicKey
	scopes map[Scope]struct{}
}

// Verifier holds an immutable, registration-only key set for one audience.
type Verifier struct {
	audience string
	keys     map[keyID]pinnedKey
}

// NewVerifier snapshots trusted configuration. A caller installs a replacement
// verifier to update or rotate its registration keys.
func NewVerifier(audience string, keys []TrustedKey) (*Verifier, error) {
	if !canonicalID.MatchString(audience) || len(keys) == 0 {
		return nil, errors.New("registration verifier requires an exact audience and pinned keys")
	}
	pins := make(map[keyID]pinnedKey, len(keys))
	for i, key := range keys {
		if !canonicalID.MatchString(key.Issuer) || !canonicalID.MatchString(key.KeyID) ||
			len(key.PublicKey) != ed25519.PublicKeySize || len(key.Scopes) == 0 {
			return nil, fmt.Errorf("invalid registration key configuration at index %d", i)
		}
		id := keyID{issuer: key.Issuer, id: key.KeyID}
		if _, exists := pins[id]; exists {
			return nil, fmt.Errorf("duplicate registration key configuration at index %d", i)
		}
		scopes := make(map[Scope]struct{}, len(key.Scopes))
		for j, scope := range key.Scopes {
			if !scope.Kind.valid() || !canonicalID.MatchString(scope.AccountID) ||
				!canonicalID.MatchString(scope.ProjectID) || scope.ProvisionerProfile == "" {
				return nil, fmt.Errorf("invalid registration key scope at key index %d, scope index %d", i, j)
			}
			scopes[scope] = struct{}{}
		}
		pins[id] = pinnedKey{public: slices.Clone(key.PublicKey), scopes: scopes}
	}
	return &Verifier{audience: audience, keys: pins}, nil
}

// Verify checks a proof for a new confirmation attempt. The caller separately
// checks current authorization and live registration before committing.
func (v *Verifier) Verify(raw string, now time.Time, attempt Attempt) (Verified, error) {
	proof, ok := decodeProof(raw)
	if !ok || proof.claims.Audience != v.audience {
		return Verified{}, invalid("registrationProof")
	}
	p := proof.claims
	key, ok := v.keys[keyID{issuer: p.Issuer, id: proof.header.KeyID}]
	if !ok || !ed25519.Verify(key.public, proof.signingInput, proof.signature) {
		return Verified{}, invalid("registrationProof")
	}
	address, err := p.validate(now)
	if err != nil {
		return Verified{}, err
	}
	if p.Kind != attempt.Kind || address.resourceID(p.Kind) != attempt.ResourceID {
		return Verified{}, invalid("registrationProof.address")
	}
	if p.CatalogRevision != attempt.CatalogRevision {
		return Verified{}, invalid("registrationProof.catalogRevision")
	}
	if !attempt.Reservation.valid(attempt.Kind) {
		return Verified{}, incomplete("registrationProof.address")
	}
	if !key.allows(p.Kind, address, attempt.ProvisionerProfile) ||
		!key.allows(p.Kind, attempt.Reservation, attempt.ProvisionerProfile) {
		return Verified{}, invalid("registrationProof")
	}
	if address.AccountID != attempt.Reservation.AccountID || address.ProjectID != attempt.Reservation.ProjectID {
		return Verified{}, invalid("registrationProof.address")
	}
	if address != attempt.Reservation {
		return Verified{}, incomplete("registrationProof.address")
	}
	if !slices.Equal(p.Ancestors, address.ancestors(p.Kind)) {
		return Verified{}, incomplete("registrationProof.ancestors")
	}
	if attempt.CreatedAt.IsZero() || p.SourceVersion != attempt.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339) {
		return Verified{}, incomplete("registrationProof.sourceVersion")
	}
	if p.CatalogRevision != attempt.ActiveCatalogRevision {
		return Verified{}, incomplete("registrationProof.catalogRevision")
	}
	return Verified{
		Issuer:       p.Issuer,
		KeyID:        proof.header.KeyID,
		JTI:          p.JTI,
		ClaimsDigest: sha256.Sum256(proof.payload),
		ExpiresAt:    time.Unix(p.ExpiresAt, 0).UTC(),
	}, nil
}

func (k pinnedKey) allows(kind Kind, address Address, profile string) bool {
	_, ok := k.scopes[Scope{
		Kind:               kind,
		AccountID:          address.AccountID,
		ProjectID:          address.ProjectID,
		ProvisionerProfile: profile,
	}]
	return ok
}
