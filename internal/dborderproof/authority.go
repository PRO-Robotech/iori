// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package dborderproof authenticates scoped facts from installed database
// order authorities. It does not derive access or native observations itself.
package dborderproof

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type Role string

const (
	AdmissionRole   Role = "iori-database-admission-v1+jwt"
	PermitRole      Role = "iori-database-permit-v1+jwt"
	OutcomeRole     Role = "iori-database-applied-outcome-v1+jwt"
	CloseRole       Role = "iori-database-close-v1+jwt"
	ResourcesRole   Role = "iori-database-resources-v1+jwt"
	PublicationRole Role = "iori-database-publication-v1+jwt"
)

// Check establishes current authority for the exact typed fact. A true decision
// requires a validity bound measured in the caller's time domain. Signers and
// verifiers receive their checks from the protected composition. The verifier
// checks current authority separately from the signed claimant's statement.
type Check[T any] func(context.Context, T) (allowed bool, validUntil time.Time, err error)

type Checks struct {
	Admission   Check[dborderowner.Admission]
	Permit      Check[dborderowner.EffectPermit]
	Outcome     Check[dborderowner.EffectOutcome]
	Close       Check[dborderowner.EffectOrder]
	Resources   Check[dborderowner.ResourceAttestation]
	Publication Check[dborderowner.PublicationAttestation]
	Correlation Check[dborderowner.NativeEffectAttestation]
}

func (c Checks) supports(role Role) bool {
	switch role {
	case AdmissionRole:
		return c.Admission != nil
	case PermitRole:
		return c.Permit != nil
	case OutcomeRole:
		return c.Outcome != nil
	case CloseRole:
		return c.Close != nil
	case ResourcesRole:
		return c.Resources != nil && c.Correlation != nil
	case PublicationRole:
		return c.Publication != nil && c.Correlation != nil
	default:
		return false
	}
}

type SigningKey struct {
	Issuer     string
	KeyID      string
	PrivateKey ed25519.PrivateKey
}

type VerificationKey struct {
	Issuer    string
	KeyID     string
	PublicKey ed25519.PublicKey
}

// Signer holds only the private key for its installed role. Its methods accept
// typed facts inside the trusted operator process.
type Signer struct {
	settings Settings
	role     Role
	key      SigningKey
	checks   Checks
}

func NewSigner(settings Settings, role Role, key SigningKey, checks Checks) (*Signer, error) {
	if !settings.valid() || !checks.supports(role) || !jwsv1.ValidID(key.Issuer) || !jwsv1.ValidID(key.KeyID) ||
		len(key.PrivateKey) != ed25519.PrivateKeySize {
		return nil, dborderowner.ErrInvalid
	}
	derived := ed25519.NewKeyFromSeed(key.PrivateKey[:ed25519.SeedSize])
	defer clear(derived)
	if !bytes.Equal(key.PrivateKey, derived) || !validPublicKey(key.PrivateKey.Public().(ed25519.PublicKey)) {
		return nil, dborderowner.ErrInvalid
	}
	key.PrivateKey = bytes.Clone(key.PrivateKey)
	return &Signer{settings: settings, role: role, key: key, checks: checks}, nil
}

// Verifier pins one public key and issuer for each enrolled role and can be
// shared by the database registry and effect fence callbacks.
type Verifier struct {
	settings Settings
	keys     map[Role]VerificationKey
	checks   Checks
}

func NewVerifier(settings Settings, keys map[Role]VerificationKey, checks Checks) (*Verifier, error) {
	if !settings.valid() || len(keys) == 0 {
		return nil, dborderowner.ErrInvalid
	}
	pins := make(map[Role]VerificationKey, len(keys))
	usedKeys := make(map[[ed25519.PublicKeySize]byte]bool, len(keys))
	usedIDs := make(map[[2]string]bool, len(keys))
	for role, key := range keys {
		if !checks.supports(role) || !jwsv1.ValidID(key.Issuer) || !jwsv1.ValidID(key.KeyID) || !validPublicKey(key.PublicKey) {
			return nil, dborderowner.ErrInvalid
		}
		public, id := [ed25519.PublicKeySize]byte(key.PublicKey), [2]string{key.Issuer, key.KeyID}
		if usedKeys[public] || usedIDs[id] {
			return nil, dborderowner.ErrInvalid
		}
		usedKeys[public], usedIDs[id] = true, true
		key.PublicKey = bytes.Clone(key.PublicKey)
		pins[role] = key
	}
	return &Verifier{settings: settings, keys: pins, checks: checks}, nil
}

func validPublicKey(key ed25519.PublicKey) bool {
	return len(key) == ed25519.PublicKeySize && [ed25519.PublicKeySize]byte(key) != ([ed25519.PublicKeySize]byte{})
}

func (s *Signer) SignAdmission(ctx context.Context, fact dborderowner.Admission) ([]byte, error) {
	return sign(ctx, s, AdmissionRole, evidence{fact: digest(fact)}, s.settings.admission(fact), checkFact(s.checks.Admission, fact))
}

func (s *Signer) SignPermit(ctx context.Context, fact dborderowner.EffectPermit) ([]byte, error) {
	return sign(ctx, s, PermitRole, permitEvidence(fact), s.settings.permit(fact), checkFact(s.checks.Permit, fact))
}

func (s *Signer) SignAppliedOutcome(ctx context.Context, fact dborderowner.EffectOutcome) ([]byte, error) {
	return sign(ctx, s, OutcomeRole, evidence{fact: digest(fact)}, s.settings.applied(fact), checkFact(s.checks.Outcome, fact))
}

func (s *Signer) SignClose(ctx context.Context, fact dborderowner.EffectOrder) ([]byte, error) {
	return sign(ctx, s, CloseRole, evidence{fact: digest(fact)}, s.settings.order(fact), checkFact(s.checks.Close, fact))
}

func (s *Signer) SignResources(ctx context.Context, fact dborderowner.NativeEffectAttestation) ([]byte, error) {
	return sign(ctx, s, ResourcesRole, nativeEvidence(fact), s.settings.native(fact, ResourcesRole),
		both(checkFact(s.checks.Resources, fact.Resources), checkFact(s.checks.Correlation, fact)))
}

func (s *Signer) SignPublication(ctx context.Context, fact dborderowner.NativeEffectAttestation) ([]byte, error) {
	return sign(ctx, s, PublicationRole, nativeEvidence(fact), s.settings.native(fact, PublicationRole),
		both(checkFact(s.checks.Publication, fact.Publication), checkFact(s.checks.Correlation, fact)))
}

func (v *Verifier) VerifyAdmission(ctx context.Context, fact dborderowner.Admission, raw []byte) (dborderowner.ProofVerification, error) {
	return verify(ctx, v, AdmissionRole, raw, evidence{fact: digest(fact)}, v.settings.admission(fact), checkFact(v.checks.Admission, fact))
}

func (v *Verifier) VerifyPermit(ctx context.Context, fact dborderowner.EffectPermit, raw []byte) (bool, error) {
	verified, err := verify(ctx, v, PermitRole, raw, permitEvidence(fact), v.settings.permit(fact), checkFact(v.checks.Permit, fact))
	// The verifier requires this bound to equal the permit's typed expiry,
	// which the existing journal path carries through SQL and WAL itself.
	return !verified.ValidUntil.IsZero(), err
}

func (v *Verifier) VerifyOutcome(ctx context.Context, fact dborderowner.EffectOutcome, raw []byte) (dborderowner.ProofVerification, error) {
	return verify(ctx, v, OutcomeRole, raw, evidence{fact: digest(fact)}, v.settings.applied(fact), checkFact(v.checks.Outcome, fact))
}

func (v *Verifier) VerifyClose(ctx context.Context, fact dborderowner.EffectOrder, raw []byte) (dborderowner.ProofVerification, error) {
	return verify(ctx, v, CloseRole, raw, evidence{fact: digest(fact)}, v.settings.order(fact), checkFact(v.checks.Close, fact))
}

// VerifyResources and VerifyPublication check the relevant projection of the
// signed evidence. EffectRegistry also passes these same bytes to the mandatory
// VerifyEffectCorrelation callback with the complete trusted journal snapshot.
func (v *Verifier) VerifyResources(ctx context.Context, fact dborderowner.ResourceAttestation, raw []byte) (dborderowner.ProofVerification, error) {
	return verify(ctx, v, ResourcesRole, raw, evidence{fact: digest(fact)}, v.settings.resources(fact), checkFact(v.checks.Resources, fact))
}

func (v *Verifier) VerifyPublication(ctx context.Context, fact dborderowner.PublicationAttestation, raw []byte) (dborderowner.ProofVerification, error) {
	return verify(ctx, v, PublicationRole, raw, evidence{fact: digest(fact)}, v.settings.publication(fact), checkFact(v.checks.Publication, fact))
}

func (v *Verifier) VerifyEffectCorrelation(ctx context.Context, fact dborderowner.NativeEffectAttestation, raw []byte) (dborderowner.ProofVerification, error) {
	role := ResourcesRole
	if fact.Publication != (dborderowner.PublicationAttestation{}) {
		role = PublicationRole
	}
	return verify(ctx, v, role, raw, nativeEvidence(fact), v.settings.native(fact, role), checkFact(v.checks.Correlation, fact))
}

type currentCheck func(context.Context) (bool, time.Time, error)

func checkFact[T any](check Check[T], fact T) currentCheck {
	return func(ctx context.Context) (bool, time.Time, error) {
		return check(ctx, fact)
	}
}

func both(first, second currentCheck) currentCheck {
	return func(ctx context.Context) (bool, time.Time, error) {
		ok, until, err := first(ctx)
		if err != nil || !ok || ctx.Err() != nil || !time.Now().Before(until) {
			return ok, until, err
		}
		ok, other, err := second(ctx)
		return ok, earlier(until, other), err
	}
}
