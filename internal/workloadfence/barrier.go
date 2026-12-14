// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/base64"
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

// TransitionAuthority obtains the proof profile from the exact authenticated
// assignment. A nil intent authorizes an ordinary barrier proof.
type TransitionAuthority interface {
	AuthorizeInstalledProof(ctx context.Context, key Key, pair Pair, controller string) (*fenceproof.TransitionIntent, error)
}

// TransitionOpeningCheckpoint binds a published mixed barrier to the local
// closed Deployment and its WAL-confirmed journal interval.
type TransitionOpeningCheckpoint struct {
	ClosedAt, MeasuredAt time.Time
	EvidenceRef          string
}

type TransitionOpeningAuthority interface {
	VerifyTransitionOpening(ctx context.Context, key Key, pair Pair, controller, activationDigest string,
		checkpoint TransitionOpeningCheckpoint, submission BarrierSubmission) (time.Time, error)
}

func (o *Owner) openingAdmission(ctx context.Context, pair Pair, controller string) (OpeningAdmission, error) {
	if authority, ok := o.authority.(TrustedAuthority); ok {
		return authority.AuthorizeWorkloadOpening(ctx, o.key, pair, controller)
	}
	admission, err := o.authority.AuthorizeBaseAdmission(ctx, o.key, pair, controller)
	return OpeningAdmission{Base: &admission}, err
}

func (o *Owner) verifyGateOpening(ctx context.Context, fence Fence, activationDigest string,
	submission BarrierSubmission) (time.Time, string, error) {
	if activationDigest == "" {
		return o.verifyOpeningBarrier(fence, submission, time.Now().UTC())
	}
	authority, ok := o.authority.(TransitionOpeningAuthority)
	if !ok {
		return time.Time{}, "", ErrUnavailable
	}
	observed, err := o.observe(ctx, fence.Pair, func(current Fence) error {
		if current.State != Installed || current.Sequence != fence.Sequence || current.ControllerIdentity != fence.ControllerIdentity {
			return ErrStale
		}
		return o.authorizeObservation(ctx, current)
	})
	if err != nil {
		return time.Time{}, "", err
	}
	checkpoint := TransitionOpeningCheckpoint{ClosedAt: observed.InstalledAt, MeasuredAt: observed.MeasuredAt,
		EvidenceRef: observed.evidenceRef}
	expires, err := authority.VerifyTransitionOpening(ctx, o.key, fence.Pair, fence.ControllerIdentity,
		activationDigest, checkpoint, submission)
	if err != nil {
		return time.Time{}, "", err
	}
	if !time.Now().Before(expires) {
		return time.Time{}, "", ErrStale
	}
	return expires, activationDigest, nil
}

// AttestInstalled issues evidence only for this owner's physically confirmed
// fence. The common observation point must be inside the installed interval.
func (o *Owner) AttestInstalled(ctx context.Context, pair Pair, controller string, observedAt time.Time) (fenceproof.Proof, error) {
	var intent *fenceproof.TransitionIntent
	observed, err := o.observe(ctx, pair, func(fence Fence) error {
		if controller != fence.ControllerIdentity {
			return ErrDenied
		}
		authority, ok := o.authority.(TransitionAuthority)
		if !ok || fence.State != Installed {
			if err := o.authorizeObservation(ctx, fence); err != nil {
				return ErrUnavailable
			}
			return nil
		}
		pending, err := authority.AuthorizeInstalledProof(ctx, o.key, pair, controller)
		if err != nil {
			return ErrUnavailable
		}
		if pending != nil && (o.proofs.TransitionSigner == nil || pending.ControllerSubjectID != controller ||
			fence.Gate != gateMarker(fence) || fence.PriorOpen != "" || fence.BaseAdmission != nil || fence.TrustedAdmission != nil || fence.hasBarrier()) {
			return ErrUnavailable
		}
		intent = pending
		return nil
	})
	if err != nil {
		return fenceproof.Proof{}, err
	}
	if ctx.Err() != nil || observed.State != Installed || observedAt.Before(observed.InstalledAt) ||
		observedAt.After(observed.MeasuredAt) || observed.evidenceRef == "" {
		return fenceproof.Proof{}, ErrStale
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: o.key.TargetID}
	attempt := fenceproof.Attempt{Address: fenceproof.Address(o.key.Address), Generation: pair.Generation, Revision: pair.Revision,
		TargetsDigest: pair.TargetsDigest, ObservedAt: observedAt, RequestedAt: observed.InstalledAt,
		Kind: target.Kind, TargetID: target.TargetID, Mechanism: installedMechanism, EvidenceRef: observed.evidenceRef}
	now := time.Now().UTC()
	var encoded string
	if intent == nil {
		encoded, err = o.proofs.Signer.Sign(now, attempt)
	} else {
		// Keep the installed gate identity and bind the exact native GET
		// result and journal checkpoint into the signed reference.
		attempt.EvidenceRef += "." + base64.RawURLEncoding.EncodeToString(observed.checkpoint[:])
		encoded, err = o.proofs.TransitionSigner.Sign(now, *intent, attempt)
	}
	if err != nil {
		return fenceproof.Proof{}, ErrUnavailable
	}
	return fenceproof.Proof{Target: target, Mechanism: installedMechanism, EvidenceRef: attempt.EvidenceRef, Attestation: encoded}, nil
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
