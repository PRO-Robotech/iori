// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

const installedMechanism = "fenced_at_owner"

type BarrierSubmission struct {
	ObservedAt time.Time
	Targets    []store.FenceTarget
	Proofs     []fenceproof.Proof
}

// AttestInstalled issues evidence only for this owner's physically confirmed
// fence. The common observation point must be inside the installed interval.
func (o *Owner) AttestInstalled(ctx context.Context, pair Pair, controller string, observedAt time.Time) (fenceproof.Proof, error) {
	observed, err := o.Observe(ctx, pair)
	if err != nil {
		return fenceproof.Proof{}, err
	}
	if controller != observed.controller {
		return fenceproof.Proof{}, ErrDenied
	}
	if ctx.Err() != nil || observed.State != Installed || observedAt.Before(observed.InstalledAt) ||
		observedAt.After(observed.MeasuredAt) || observed.evidenceRef == "" {
		return fenceproof.Proof{}, ErrStale
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: o.key.TargetID}
	attempt := fenceproof.Attempt{Address: fenceproof.Address(o.key.Address), Generation: pair.Generation, Revision: pair.Revision,
		TargetsDigest: pair.TargetsDigest, ObservedAt: observedAt, RequestedAt: observed.InstalledAt,
		Kind: target.Kind, TargetID: target.TargetID, Mechanism: installedMechanism, EvidenceRef: observed.evidenceRef}
	encoded, err := o.proofs.Signer.Sign(time.Now().UTC(), attempt)
	if err != nil {
		return fenceproof.Proof{}, ErrUnavailable
	}
	return fenceproof.Proof{Target: target, Mechanism: installedMechanism, EvidenceRef: observed.evidenceRef, Attestation: encoded}, nil
}

func (o *Owner) verifyOpeningBarrier(fence Fence, submission BarrierSubmission, now time.Time) (time.Time, string, error) {
	ref := installedEvidenceRef(fence)
	if ref == "" || fence.InstalledAt.IsZero() || submission.ObservedAt.After(now) {
		return time.Time{}, "", ErrStale
	}
	expected := fenceproof.Barrier{Address: fenceproof.Address(o.key.Address), Generation: fence.Pair.Generation, Revision: fence.Pair.Revision,
		TargetsDigest: fence.Pair.TargetsDigest, RequestedAt: fence.InstalledAt, ObservedAt: submission.ObservedAt, Targets: submission.Targets}
	verified, err := o.proofs.Verifier.VerifyBarrier(now, expected, submission.Proofs)
	if err != nil {
		return time.Time{}, "", ErrDenied
	}
	var expires time.Time
	for _, proof := range verified {
		if expires.IsZero() || proof.ExpiresAt.Before(expires) {
			expires = proof.ExpiresAt
		}
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: o.key.TargetID}
	own := slices.ContainsFunc(submission.Proofs, func(proof fenceproof.Proof) bool {
		return proof.Target == target && proof.EvidenceRef == ref && proof.Mechanism == installedMechanism
	})
	if !own || expires.IsZero() || !now.Before(expires) {
		return time.Time{}, "", ErrDenied
	}
	proofs := slices.Clone(submission.Proofs)
	slices.SortFunc(proofs, func(a, b fenceproof.Proof) int {
		return store.CompareFenceTargets(a.Target, b.Target)
	})
	return expires, "sha256:" + hashIdentity(proofs), nil
}

func installedEvidenceRef(fence Fence) string {
	digest, ok := strings.CutPrefix(fence.Gate, "closed-")
	if !ok || !digestPattern.MatchString("sha256:"+digest) {
		return ""
	}
	return "fence-" + digest
}
