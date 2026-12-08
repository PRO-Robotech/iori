// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (a *JobAuthority) AuthorizeOpen(ctx context.Context, gate jobledger.Gate, submission jobledger.BarrierSubmission) (jobledger.OpeningPermit, error) {
	if gate.Open {
		return jobledger.OpeningPermit{}, jobledger.ErrInvalid
	}
	target, err := a.freshJobTarget(ctx, gate, false)
	if err != nil {
		return jobledger.OpeningPermit{}, err
	}
	if target.GetTrustedBuildState().GetTransition() != nil && a.cfg.TransitionBarrier == nil {
		return jobledger.OpeningPermit{}, jobledger.ErrDenied
	}
	admission, err := a.jobPolicyAdmission(gate, target.GetTrustedBuildState())
	if err != nil {
		return jobledger.OpeningPermit{}, err
	}
	inventory := target.inventory
	if a.cfg.Barrier == nil || a.cfg.ClosedFences == nil {
		return jobledger.OpeningPermit{}, jobledger.ErrUnavailable
	}
	if len(submission.Proofs) != len(inventory) {
		return jobledger.OpeningPermit{}, jobledger.ErrDenied
	}
	closed, err := a.cfg.ClosedFences.ReadClosedFence(ctx, gate)
	if err != nil {
		return jobledger.OpeningPermit{}, err
	}
	if !closed.Covers(gate, submission.ObservedAt) {
		return jobledger.OpeningPermit{}, jobledger.ErrDenied
	}
	// The local owner only signs after its own admission is closed and drained.
	// Bind that checkpoint as well as Iori's complete current target inventory.
	self := store.FenceTarget{Kind: "jobs", TargetID: gate.Scope.TargetID}
	proofPin := target.GetActiveTrustedBuildBarrier()
	if target.GetTrustedBuildState().GetTransition() != nil {
		if proofPin.GetExpiresAt() == nil || proofPin.GetExpiresAt().CheckValid() != nil {
			return jobledger.OpeningPermit{}, jobledger.ErrDenied
		}
		verified, err := verifyPublishedTransitionBarrier(time.Now(), transitionOpeningRequest{
			target: target.ControllerTarget, installation: gate.Scope.InstallationID, address: gate.Scope.Address, controller: gate.ControllerID,
			activation: transitionActivation{operationID: proofPin.GetOperationId(), bundleDigest: proofPin.GetBundleDigest()},
			checkpoint: transitionOpeningCheckpoint{target: self, closedAt: closed.ReadyAt, measuredAt: closed.MeasuredAt,
				matchesEvidence: func(ref string) bool { return ref == closed.EvidenceRef }},
			observedAt: submission.ObservedAt, proofs: submission.Proofs,
		}, a.cfg.Barrier, a.cfg.TransitionBarrier)
		if err != nil || !verified.expiresAt.Equal(proofPin.GetExpiresAt().AsTime()) {
			return jobledger.OpeningPermit{}, jobledger.ErrDenied
		}
		readback, err := a.freshJobTarget(ctx, gate, false)
		if err != nil {
			return jobledger.OpeningPermit{}, err
		}
		if !proto.Equal(target.GetTrustedBuildState(), readback.GetTrustedBuildState()) ||
			!proto.Equal(proofPin, readback.GetActiveTrustedBuildBarrier()) || !time.Now().Before(verified.expiresAt) {
			return jobledger.OpeningPermit{}, jobledger.ErrStale
		}
		return jobledger.OpeningPermit{ExpiresAt: verified.expiresAt, BarrierDigest: verified.bundleDigest, Admission: admission}, nil
	}
	if proofPin != nil {
		return jobledger.OpeningPermit{}, jobledger.ErrDenied
	}
	proofs := slices.Clone(submission.Proofs)
	if !slices.ContainsFunc(proofs, func(proof fenceproof.Proof) bool {
		return proof.Target == self && proof.Mechanism == jobledger.FenceMechanism && proof.EvidenceRef == closed.EvidenceRef
	}) {
		return jobledger.OpeningPermit{}, jobledger.ErrDenied
	}
	expected := fenceproof.Barrier{
		Address: fenceproof.Address(gate.Scope.Address), Generation: gate.Pair.Generation, Revision: gate.Pair.Revision,
		TargetsDigest: gate.Pair.TargetsDigest, RequestedAt: closed.ReadyAt, ObservedAt: submission.ObservedAt, Targets: inventory,
	}
	verified, err := a.cfg.Barrier.VerifyBarrier(time.Now(), expected, proofs)
	if err != nil {
		return jobledger.OpeningPermit{}, jobledger.ErrDenied
	}
	expires := verified[0].ExpiresAt
	for _, proof := range verified[1:] {
		if proof.ExpiresAt.Before(expires) {
			expires = proof.ExpiresAt
		}
	}
	readback, err := a.freshJobTarget(ctx, gate, false)
	if err != nil {
		return jobledger.OpeningPermit{}, err
	}
	if err := a.confirmJobPolicyAdmission(admission, readback.GetTrustedBuildState()); err != nil {
		return jobledger.OpeningPermit{}, err
	}
	if readback.GetTrustedBuildState().GetTransition() != nil || readback.GetActiveTrustedBuildBarrier() != nil {
		return jobledger.OpeningPermit{}, jobledger.ErrStale
	}
	if !time.Now().Before(expires) {
		return jobledger.OpeningPermit{}, jobledger.ErrStale
	}
	slices.SortFunc(proofs, func(left, right fenceproof.Proof) int {
		return store.CompareFenceTargets(left.Target, right.Target)
	})
	canonical, err := json.Marshal(proofs)
	if err != nil {
		return jobledger.OpeningPermit{}, jobledger.ErrUnavailable
	}
	digest := sha256.Sum256(canonical)
	return jobledger.OpeningPermit{ExpiresAt: expires, BarrierDigest: "sha256:" + hex.EncodeToString(digest[:]), Admission: admission}, nil
}
