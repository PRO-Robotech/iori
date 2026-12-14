// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/gowebpki/jcs"
)

// ActivationBundleDigest binds the accepted ReportAssignmentBarrier receipt
// to the exact transition, observation and signed evidence for every target.
// The caller authenticates acceptance and verifies the proofs independently.
func ActivationBundleDigest(intent TransitionIntent, activationOperationID string, observedAt time.Time, proofs []Proof) (string, error) {
	if !jwsv1.ValidID(activationOperationID) || !validObservationBoundary(observedAt, observedAt, observedAt) ||
		len(proofs) == 0 || len(proofs) > store.MaxFenceTargets {
		return "", ErrEvidenceInvalid
	}
	intentDigest, err := intent.Digest()
	if err != nil {
		return "", err
	}
	targets := make([]store.FenceTarget, len(proofs))
	type signedProof struct {
		Target      store.FenceTarget `json:"target"`
		Mechanism   string            `json:"mechanism"`
		EvidenceRef string            `json:"evidenceRef"`
		Attestation string            `json:"attestation"`
	}
	accepted := make([]signedProof, len(proofs))
	for i, proof := range proofs {
		if !validMechanism(proof.Mechanism) || !jwsv1.ValidID(proof.EvidenceRef) ||
			proof.Attestation == "" || len(proof.Attestation) > MaxAttestationBytes {
			return "", ErrEvidenceInvalid
		}
		targets[i] = proof.Target
		accepted[i] = signedProof(proof)
	}
	_, inventoryDigest, valid := store.CanonicalFenceTargets(targets)
	if !valid || inventoryDigest != intent.TargetsDigest {
		return "", ErrEvidenceInvalid
	}
	slices.SortFunc(accepted, func(a, b signedProof) int {
		return store.CompareFenceTargets(a.Target, b.Target)
	})
	payload, err := json.Marshal(struct {
		TransitionDigest      string        `json:"transitionDigest"`
		ActivationOperationID string        `json:"activationOperationId"`
		ObservedAt            string        `json:"observedAt"`
		Proofs                []signedProof `json:"proofs"`
	}{intentDigest, activationOperationID, observedAt.UTC().Format(time.RFC3339Nano), accepted})
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(payload)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte("iori/trusted-build-activation-bundle/v1\x00"), canonical...))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}
