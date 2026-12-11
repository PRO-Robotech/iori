// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// pendingTransition derives the proof profile after the caller has verified
// the authenticated target's exact assignment and inventory. A published
// bound transition must await mixed-barrier opening before effects resume.
func pendingTransition(target *ioriv1.ControllerTarget, installation string, address store.Address,
	controller string) (*fenceproof.TransitionIntent, error) {
	state := target.GetTrustedBuildState()
	if state == nil {
		return nil, nil
	}
	summary := target.GetTarget()
	transition := state.GetTransition()
	if len(state.ProtoReflect().GetUnknown()) != 0 ||
		(state.TransitionOpen != nil && state.GetAssignmentGeneration() != summary.GetGeneration()) {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	if transition == nil {
		if state.GetTransitionOpen() {
			return nil, fenceproof.ErrEvidenceInvalid
		}
		switch state.GetMode() {
		case "base", "trusted":
			return nil, nil
		case "closed":
			if summary.GetMode() == "active" || (summary.GetMode() == "pending_barrier" && state.TransitionOpen != nil) {
				return nil, nil
			}
		}
		return nil, fenceproof.ErrEvidenceInvalid
	}
	if summary.GetMode() != "pending_barrier" || state.GetMode() != "closed" ||
		(state.TransitionOpen != nil && !state.GetTransitionOpen()) {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	intent, err := boundTransitionIntent(target, installation, address, controller)
	if err != nil || intent.PreviousPolicy != targetPolicyEpoch(state) {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	return intent, nil
}

func boundTransitionIntent(target *ioriv1.ControllerTarget, installation string, address store.Address,
	controller string) (*fenceproof.TransitionIntent, error) {
	state, summary := target.GetTrustedBuildState(), target.GetTarget()
	transition := state.GetTransition()
	scope := summary.GetAddress()
	if transition == nil || len(transition.ProtoReflect().GetUnknown()) != 0 ||
		(store.Address{AccountID: scope.GetAccountId(), ProjectID: scope.GetProjectId(),
			ApplicationID: scope.GetApplicationId(), EnvironmentID: scope.GetEnvironmentId()}) != address {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	previous, next := transition.GetPreviousPolicy(), transition.GetNextPolicy()
	if previous == nil || next == nil || len(previous.ProtoReflect().GetUnknown()) != 0 ||
		len(next.ProtoReflect().GetUnknown()) != 0 {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	intent := fenceproof.TransitionIntent{
		InstallationID: installation, Address: fenceproof.Address(address),
		PreviousPolicy: fenceproof.TransitionPolicy{ID: previous.GetPolicyId(), Revision: previous.GetPolicyRevision(),
			Digest: previous.GetPolicyDigest(), Generation: previous.GetGeneration()},
		NextPolicy: fenceproof.TransitionPolicy{ID: next.GetPolicyId(), Revision: next.GetPolicyRevision(),
			Digest: next.GetPolicyDigest(), Generation: next.GetGeneration()},
		PreviousAssignmentGeneration: transition.GetPredecessorAssignmentGeneration(),
		SuccessorGeneration:          transition.GetSuccessorAssignmentGeneration(),
		DesiredRevision:              transition.GetRevision(),
		TargetsDigest:                transition.GetProtectedTargetsDigest(),
		ControllerSubjectID:          transition.GetControllerSubjectId(),
		AssignmentOperationID:        transition.GetAssignmentOperationId(),
	}
	if intent.SuccessorGeneration != summary.GetGeneration() || intent.SuccessorGeneration != state.GetAssignmentGeneration() ||
		intent.DesiredRevision != summary.GetRevision() || intent.TargetsDigest != target.GetProtectedTargetsDigest() ||
		intent.ControllerSubjectID != controller {
		return nil, fenceproof.ErrEvidenceInvalid
	}
	if _, err := intent.Digest(); err != nil {
		return nil, err
	}
	return &intent, nil
}

func targetPolicyEpoch(state *ioriv1.TrustedBuildState) fenceproof.TransitionPolicy {
	return fenceproof.TransitionPolicy{ID: state.GetPolicyId(), Revision: state.GetPolicyRevision(),
		Digest: state.GetPolicyDigest(), Generation: state.GetGeneration()}
}
