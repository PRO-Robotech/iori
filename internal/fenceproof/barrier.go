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

func (b Barrier) attempt() Attempt {
	return Attempt{
		Address: b.Address, Generation: b.Generation, Revision: b.Revision,
		TargetsDigest: b.TargetsDigest, ObservedAt: b.ObservedAt, RequestedAt: b.RequestedAt,
	}
}

// Proof is the submitted evidence for one protected target.
type Proof struct {
	Target      store.FenceTarget
	Mechanism   string
	EvidenceRef string
	Attestation string
}

// VerifiedProof carries the signature result and its durable replay namespace.
// TransitionDigest is present for a trusted-build transition proof.
type VerifiedProof struct {
	Verified
	Type             string
	TransitionDigest string
}

type replayBinding struct {
	issuer    string
	proofType string
	jti       string
}

func (v VerifiedProof) replayBinding() replayBinding {
	return replayBinding{issuer: v.Issuer, proofType: v.Type, jti: v.JTI}
}

// VerifyBarrier checks complete, exact coverage by fresh v1 proofs.
// Verified identities are returned in proof order for the caller's replay
// and expiry checks at the protected write boundary.
func (v *Verifier) VerifyBarrier(now time.Time, expected Barrier, proofs []Proof) ([]Verified, error) {
	if v == nil {
		return nil, ErrEvidenceInvalid
	}
	return verifyBarrier(now, expected, proofs, func(proof Proof, attempt Attempt) (Verified, replayBinding, error) {
		verified, err := v.Verify(proof.Attestation, now, attempt)
		return verified, replayBinding{issuer: verified.Issuer, proofType: Type, jti: verified.JTI}, err
	})
}

// VerifyBarrier checks the full inventory for the authoritative transition.
// Physical owners supply transition proofs. Other owners supply ordinary v1
// proofs under the same audience. Results follow the submitted proof order.
func (v *TransitionVerifier) VerifyBarrier(now time.Time, expected Barrier, intent TransitionIntent,
	ordinary *Verifier, proofs []Proof) ([]VerifiedProof, error) {
	if v == nil || v.keys == nil || (ordinary != nil && ordinary.audience != v.keys.audience) {
		return nil, ErrEvidenceInvalid
	}
	digest, err := intent.scopedDigest(v.installation, expected.attempt())
	if err != nil {
		return nil, err
	}
	return verifyBarrier(now, expected, proofs, func(proof Proof, attempt Attempt) (VerifiedProof, replayBinding, error) {
		if physicalOwner(proof.Target.Kind) {
			verified, err := v.verifyDigest(proof.Attestation, now, digest, attempt)
			return verified, verified.replayBinding(), err
		}
		if ordinary == nil {
			return VerifiedProof{}, replayBinding{}, ErrEvidenceInvalid
		}
		verified, err := ordinary.Verify(proof.Attestation, now, attempt)
		result := VerifiedProof{Verified: verified, Type: Type}
		return result, result.replayBinding(), err
	})
}

// Both profiles use the same observation boundary, exact target coverage, and
// replay identity. The caller binds the returned identities at the write.
func verifyBarrier[T any](now time.Time, expected Barrier, proofs []Proof,
	verify func(Proof, Attempt) (T, replayBinding, error)) ([]T, error) {
	if !expected.Address.valid() || expected.Generation <= 0 || expected.Revision < 0 ||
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
	seen := make(map[replayBinding]struct{}, len(proofs))
	verified := make([]T, 0, len(proofs))
	attempt := expected.attempt()
	for _, proof := range proofs {
		if _, ok := remaining[proof.Target]; !ok {
			return nil, ErrEvidenceInvalid
		}
		delete(remaining, proof.Target)
		attempt.Kind, attempt.TargetID = proof.Target.Kind, proof.Target.TargetID
		attempt.Mechanism, attempt.EvidenceRef = proof.Mechanism, proof.EvidenceRef
		identity, binding, err := verify(proof, attempt)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[binding]; ok {
			return nil, ErrEvidenceInvalid
		}
		seen[binding] = struct{}{}
		verified = append(verified, identity)
	}
	return verified, nil
}
