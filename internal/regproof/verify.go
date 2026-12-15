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

	"github.com/PRO-Robotech/iori/internal/jwsv1"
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
	Issuer      string
	KeyID       string
	PublicKey   ed25519.PublicKey
	Scopes      []Scope
	LiveProject *LiveProjectTrust
}

// LiveProjectTrust requires the named provisioner to have current authorization
// for the persisted reservation and a matching native registration snapshot.
// It is an alternative to installing static scopes for a key.
type LiveProjectTrust struct {
	ProvisionerProfile string
	Kinds              []Kind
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
	public      ed25519.PublicKey
	scopes      map[Scope]struct{}
	liveProject *LiveProjectTrust
}

// Verifier holds an immutable, registration-only key set for one audience.
type Verifier struct {
	audience string
	keys     map[keyID]pinnedKey
}

// NewVerifier snapshots trusted configuration. A caller installs a replacement
// verifier to update or rotate its registration keys.
func NewVerifier(audience string, keys []TrustedKey) (*Verifier, error) {
	if !jwsv1.ValidID(audience) || len(keys) == 0 {
		return nil, errors.New("registration verifier requires an exact audience and pinned keys")
	}
	pins := make(map[keyID]pinnedKey, len(keys))
	materialModes := make(map[string]bool, len(keys))
	for i, key := range keys {
		live := key.LiveProject != nil
		if !jwsv1.ValidID(key.Issuer) || !jwsv1.ValidID(key.KeyID) ||
			len(key.PublicKey) != ed25519.PublicKeySize || live == (len(key.Scopes) != 0) {
			return nil, fmt.Errorf("invalid registration key configuration at index %d", i)
		}
		material := string(key.PublicKey)
		if wasLive, seen := materialModes[material]; seen && (wasLive || live) {
			return nil, fmt.Errorf("live Project registration key material is reused at index %d", i)
		}
		materialModes[material] = live
		id := keyID{issuer: key.Issuer, id: key.KeyID}
		if _, exists := pins[id]; exists {
			return nil, fmt.Errorf("duplicate registration key configuration at index %d", i)
		}
		pinned := pinnedKey{public: slices.Clone(key.PublicKey)}
		if live {
			config := *key.LiveProject
			kinds := make(map[Kind]bool, len(config.Kinds))
			if !jwsv1.ValidID(config.ProvisionerProfile) || len(config.Kinds) == 0 {
				return nil, fmt.Errorf("invalid live Project registration key configuration at index %d", i)
			}
			for _, kind := range config.Kinds {
				if !kind.valid() || kinds[kind] {
					return nil, fmt.Errorf("invalid live Project registration kind at key index %d", i)
				}
				kinds[kind] = true
			}
			config.Kinds = slices.Clone(config.Kinds)
			pinned.liveProject = &config
			pins[id] = pinned
			continue
		}
		scopes := make(map[Scope]struct{}, len(key.Scopes))
		for j, scope := range key.Scopes {
			if !scope.Kind.valid() || !jwsv1.ValidID(scope.AccountID) ||
				!jwsv1.ValidID(scope.ProjectID) || scope.ProvisionerProfile == "" {
				return nil, fmt.Errorf("invalid registration key scope at key index %d, scope index %d", i, j)
			}
			scopes[scope] = struct{}{}
		}
		pinned.scopes = scopes
		pins[id] = pinned
	}
	return &Verifier{audience: audience, keys: pins}, nil
}

// LiveProjectProfiles returns the installed provisioner names that must each
// identify one authenticated caller in the confirmation service.
func (v *Verifier) LiveProjectProfiles() []string {
	var profiles []string
	for _, key := range v.keys {
		if key.liveProject != nil {
			profiles = append(profiles, key.liveProject.ProvisionerProfile)
		}
	}
	slices.Sort(profiles)
	return slices.Compact(profiles)
}

// Verify checks a statically scoped proof for a new confirmation attempt.
// The caller separately checks current authorization and registration.
func (v *Verifier) Verify(raw string, now time.Time, attempt Attempt) (Verified, error) {
	return v.VerifyForConfirmation(raw, now, attempt, nil)
}

// VerifyForConfirmation requires authorizeLiveProject for a live Project key.
// The callback must verify the current permission of the authenticated
// provisioner and the exact native registration for the persisted attempt. It
// runs only after the signature and all signed reservation claims match.
func (v *Verifier) VerifyForConfirmation(raw string, now time.Time, attempt Attempt, authorizeLiveProject func(Attempt) error) (Verified, error) {
	proof, p, ok := decodeProof(raw)
	if !ok || p.Audience != v.audience {
		return Verified{}, invalid("registrationProof")
	}
	key, ok := v.keys[keyID{issuer: p.Issuer, id: proof.KeyID}]
	if !ok || !ed25519.Verify(key.public, proof.SigningInput, proof.Signature) {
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
	if key.liveProject == nil {
		if !key.allows(p.Kind, address, attempt.ProvisionerProfile) ||
			!key.allows(p.Kind, attempt.Reservation, attempt.ProvisionerProfile) {
			return Verified{}, invalid("registrationProof")
		}
	} else if authorizeLiveProject == nil || key.liveProject.ProvisionerProfile != attempt.ProvisionerProfile ||
		!slices.Contains(key.liveProject.Kinds, p.Kind) {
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
	if key.liveProject != nil {
		if err := authorizeLiveProject(attempt); err != nil {
			return Verified{}, err
		}
	}
	return Verified{
		Issuer:       p.Issuer,
		KeyID:        proof.KeyID,
		JTI:          p.JTI,
		ClaimsDigest: sha256.Sum256(proof.Payload),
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
