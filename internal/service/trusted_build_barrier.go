// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (s *Service) prepareTrustedBuildBarrier(state store.AssignmentState, record *store.AssignmentRecord,
	request *store.BarrierRequest, proofs []barrierProof, expected fenceproof.Attempt, now time.Time) error {
	transition := state.TrustedBuild.Transition
	if transition == nil {
		return apierror.Dependency()
	}
	if record.Generation != request.Generation || assignmentRevision(state) != request.ExpectedRevision ||
		record.TargetsDigest != request.TargetsDigest ||
		record.ControllerSubjectID != transition.ControllerSubjectID || record.ControllerSubjectID != request.ControllerSubjectID {
		return barrierError(store.ErrBarrierMismatch)
	}

	evidence := make([]fenceproof.Proof, len(proofs))
	for i, item := range proofs {
		proof := item.input
		evidence[i] = fenceproof.Proof{Target: fenceTarget(proof), Mechanism: proof.GetMechanism(),
			EvidenceRef: proof.GetEvidenceRef(), Attestation: proof.GetAttestation()}
	}
	context := fenceproof.Barrier{
		Address: expected.Address, Generation: expected.Generation, Revision: expected.Revision,
		TargetsDigest: expected.TargetsDigest, RequestedAt: expected.RequestedAt,
		ObservedAt: expected.ObservedAt, Targets: record.Targets,
	}
	intent := fenceproof.TransitionIntent{
		InstallationID: s.barriers.installationID, Address: expected.Address,
		PreviousPolicy: transitionPolicy(transition.PreviousPolicy), NextPolicy: transitionPolicy(transition.NextPolicy),
		PreviousAssignmentGeneration: transition.PreviousAssignmentGeneration, SuccessorGeneration: transition.SuccessorGeneration,
		DesiredRevision: transition.Revision, TargetsDigest: transition.TargetsDigest,
		ControllerSubjectID: transition.ControllerSubjectID, AssignmentOperationID: transition.AssignmentOperationID,
	}
	verified, err := s.barriers.transition.VerifyBarrier(now, context, intent, s.barriers.proofs, evidence)
	if err != nil {
		return badFenceEvidence("/barrier/proofs")
	}
	bundleDigest, err := fenceproof.ActivationBundleDigest(intent, request.Receipt.ID, expected.ObservedAt, evidence)
	if err != nil {
		return badFenceEvidence("/barrier/proofs")
	}
	request.TransitionInstallationID = intent.InstallationID
	request.TransitionBundleDigest = bundleDigest
	request.Evidence = make([]store.BarrierEvidence, len(verified))
	for i, v := range verified {
		proof := evidence[i]
		request.Evidence[i] = store.BarrierEvidence{
			Kind: proof.Target.Kind, TargetID: proof.Target.TargetID, Mechanism: proof.Mechanism,
			EvidenceRef: proof.EvidenceRef, Issuer: v.Issuer, KeyID: v.KeyID, JTI: v.JTI,
			ClaimsDigest: v.ClaimsDigest, IssuedAt: v.IssuedAt, ExpiresAt: v.ExpiresAt, Attestation: proof.Attestation,
			ProofType: v.Type, TransitionDigest: v.TransitionDigest,
		}
	}
	return nil
}

func transitionPolicy(epoch store.TrustedBuildPolicyEpoch) fenceproof.TransitionPolicy {
	return fenceproof.TransitionPolicy{ID: epoch.Policy.ID, Revision: epoch.Policy.Revision,
		Digest: epoch.Digest, Generation: epoch.Generation}
}
