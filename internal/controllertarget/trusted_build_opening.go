// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type transitionActivation struct {
	operationID  string
	bundleDigest string
}

// transitionOpeningCheckpoint is supplied after observing the owner's current
// closed state and confirming it durably. matchesEvidence must bind the proof
// reference to that closed episode.
type transitionOpeningCheckpoint struct {
	target          store.FenceTarget
	closedAt        time.Time
	measuredAt      time.Time
	matchesEvidence func(string) bool
}

type transitionOpeningRequest struct {
	target       *ioriv1.ControllerTarget
	installation string
	address      store.Address
	controller   string
	activation   transitionActivation
	checkpoint   transitionOpeningCheckpoint
	observedAt   time.Time
	proofs       []fenceproof.Proof
}

type verifiedTransitionOpening struct {
	intent       fenceproof.TransitionIntent
	bundleDigest string
	expiresAt    time.Time
}

func publishedTransition(target *ioriv1.ControllerTarget, installation string, address store.Address,
	controller string) (*fenceproof.TransitionIntent, error) {
	state := target.GetTrustedBuildState()
	if state == nil || len(state.ProtoReflect().GetUnknown()) != 0 || state.TransitionOpen == nil ||
		state.GetTransitionOpen() || target.GetTarget().GetMode() != "active" || target.GetPlanState() != "usable" {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	intent, err := boundTransitionIntent(target, installation, address, controller)
	if err != nil || intent.NextPolicy != targetPolicyEpoch(state) {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	mode := "trusted"
	if intent.NextPolicy.ID == "" {
		mode = "base"
	}
	if state.GetMode() != mode {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	return intent, nil
}

// verifyPublishedTransitionBarrier reauthenticates the exact accepted proof
// bundle at opening time. The caller gets the absolute deadline to apply at
// its durable opening boundary.
func verifyPublishedTransitionBarrier(now time.Time, request transitionOpeningRequest,
	ordinary *fenceproof.Verifier, transition *fenceproof.TransitionVerifier) (verifiedTransitionOpening, error) {
	checkpoint := request.checkpoint
	if checkpoint.matchesEvidence == nil || request.observedAt.After(checkpoint.measuredAt) || request.observedAt.After(now) {
		return verifiedTransitionOpening{}, fenceproof.ErrEvidenceInvalid
	}
	intent, err := publishedTransition(request.target, request.installation, request.address, request.controller)
	if err != nil {
		return verifiedTransitionOpening{}, err
	}
	bundleDigest, err := fenceproof.ActivationBundleDigest(*intent, request.activation.operationID, request.observedAt, request.proofs)
	if err != nil || bundleDigest != request.activation.bundleDigest {
		return verifiedTransitionOpening{}, fenceproof.ErrEvidenceInvalid
	}
	if !slices.ContainsFunc(request.proofs, func(proof fenceproof.Proof) bool {
		return proof.Target == checkpoint.target && proof.Mechanism == "fenced_at_owner" && checkpoint.matchesEvidence(proof.EvidenceRef)
	}) {
		return verifiedTransitionOpening{}, fenceproof.ErrEvidenceInvalid
	}

	targets := request.target.GetProtectedTargets()
	if len(targets) > store.MaxFenceTargets {
		return verifiedTransitionOpening{}, fenceproof.ErrEvidenceInvalid
	}
	inventory := make([]store.FenceTarget, len(targets))
	for i, target := range targets {
		inventory[i] = store.FenceTarget{Kind: target.GetKind(), TargetID: target.GetTargetId()}
	}
	expected := fenceproof.Barrier{
		Address: intent.Address, Generation: intent.SuccessorGeneration, Revision: intent.DesiredRevision,
		TargetsDigest: intent.TargetsDigest, ObservedAt: request.observedAt, RequestedAt: checkpoint.closedAt, Targets: inventory,
	}
	verified, err := transition.VerifyBarrier(now, expected, *intent, ordinary, request.proofs)
	if err != nil {
		return verifiedTransitionOpening{}, err
	}
	expires := verified[0].ExpiresAt
	for _, proof := range verified[1:] {
		if proof.ExpiresAt.Before(expires) {
			expires = proof.ExpiresAt
		}
	}
	return verifiedTransitionOpening{intent: *intent, bundleDigest: bundleDigest, expiresAt: expires}, nil
}
