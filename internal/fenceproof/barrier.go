// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof

import (
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

// Barrier binds one observation instant to the current assignment, revision,
// and complete protected inventory. The caller obtains these coordinates and
// the generation's request boundary from the trusted assignment authority.
type Barrier struct {
	Address       Address
	Generation    int64
	Revision      int64
	TargetsDigest string
	RequestedAt   time.Time
	ObservedAt    time.Time
	Targets       []store.FenceTarget
}

// Proof is the submitted evidence for one protected target.
type Proof struct {
	Target      store.FenceTarget
	Mechanism   string
	EvidenceRef string
	Attestation string
}

// VerifyBarrier checks complete, exact coverage by fresh v1 proofs.
// Verified identities are returned in proof order for the caller's replay
// and expiry checks at the protected write boundary.
func (v *Verifier) VerifyBarrier(now time.Time, expected Barrier, proofs []Proof) ([]Verified, error) {
	if v == nil || !expected.Address.valid() || expected.Generation <= 0 || expected.Revision < 0 ||
		!validObservationBoundary(expected.RequestedAt, expected.ObservedAt, now.Add(5*time.Second)) ||
		len(proofs) != len(expected.Targets) {
		return nil, ErrEvidenceInvalid
	}
	targets, digest, ok := store.CanonicalFenceTargets(expected.Targets)
	if !ok || digest != expected.TargetsDigest {
		return nil, ErrEvidenceInvalid
	}

	remaining := make(map[store.FenceTarget]struct{}, len(targets))
	for _, target := range targets {
		remaining[target] = struct{}{}
	}
	type replayBinding struct {
		issuer string
		jti    string
	}
	seen := make(map[replayBinding]struct{}, len(proofs))
	verified := make([]Verified, 0, len(proofs))
	attempt := Attempt{
		Address: expected.Address, Generation: expected.Generation, Revision: expected.Revision,
		TargetsDigest: expected.TargetsDigest, ObservedAt: expected.ObservedAt, RequestedAt: expected.RequestedAt,
	}
	for _, proof := range proofs {
		if _, ok := remaining[proof.Target]; !ok {
			return nil, ErrEvidenceInvalid
		}
		delete(remaining, proof.Target)
		attempt.Kind, attempt.TargetID = proof.Target.Kind, proof.Target.TargetID
		attempt.Mechanism, attempt.EvidenceRef = proof.Mechanism, proof.EvidenceRef
		identity, err := v.Verify(proof.Attestation, now, attempt)
		if err != nil {
			return nil, err
		}
		// All entries have the same fence profile type.
		binding := replayBinding{issuer: identity.Issuer, jti: identity.JTI}
		if _, ok := seen[binding]; ok {
			return nil, ErrEvidenceInvalid
		}
		seen[binding] = struct{}{}
		verified = append(verified, identity)
	}
	return verified, nil
}
