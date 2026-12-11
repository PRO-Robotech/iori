// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	reportAssignmentBarrier = "v_reportassignmentbarrier"
	barrierRuleVersion      = 1
)

type BarrierRepository interface {
	FindBarrierReceipt(context.Context, store.BarrierRequest) (*store.Receipt, error)
	ActivateAssignment(context.Context, store.BarrierRequest) (*store.Receipt, error)
	GetBarrierReceipt(context.Context, store.Address, string, string, string) (*store.Receipt, error)
}

type assignmentBarriers struct {
	repo           BarrierRepository
	proofs         *fenceproof.Verifier
	transition     *fenceproof.TransitionVerifier
	installationID string
}

func (s *Service) WithAssignmentBarriers(repo BarrierRepository, proofs *fenceproof.Verifier) (*Service, error) {
	if !s.AssignmentsEnabled() || repo == nil || proofs == nil {
		return nil, errors.New("assignment barriers require assignments, storage and installed proof keys")
	}
	enabled := *s
	enabled.barriers = &assignmentBarriers{repo: repo, proofs: proofs}
	return &enabled, nil
}

// WithTrustedBuildTransitionProofs installs the separate keys for physical policy fences.
func (s *Service) WithTrustedBuildTransitionProofs(installationID string, verifier *fenceproof.TransitionVerifier) (*Service, error) {
	if s.barriers == nil || installationID == "" || verifier == nil {
		return nil, errors.New("trusted-build transition proofs require installed assignment barriers and scoped keys")
	}
	enabled := *s
	barriers := *s.barriers
	barriers.installationID, barriers.transition = installationID, verifier
	enabled.barriers = &barriers
	return &enabled, nil
}

func (c *Controller) ReportAssignmentBarrier(ctx context.Context, request *ioriv1.ReportAssignmentBarrierRequest) (*operation.Operation, error) {
	s := c.service
	if s.barriers == nil {
		return nil, apierror.NotFound()
	}
	caller, subject, err := privateControllerAttempt(ctx)
	if err != nil {
		return nil, err
	}
	if !idempotencyPattern.MatchString(caller.idempotencyKey) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/idempotencyKey", "FORMAT", "provide a valid idempotency key")
	}
	ctx = store.WithControllerReport(ctx)
	address, err := s.authorizedBarrierAddress(ctx, caller, request.GetEnvironmentId())
	if err != nil {
		return nil, err
	}
	state, err := s.assignments.repo.ReadAssignment(ctx, address)
	if err != nil {
		return nil, storageError(err)
	}
	record, mode := currentControllerAssignment(state, subject)
	if state.Address != address || record == nil {
		return nil, apierror.NotFound()
	}
	barrier := request.GetBarrier()
	proofs, hash, err := barrierIntent(barrier)
	if err != nil {
		return nil, err
	}
	mutation := store.BarrierRequest{
		Receipt: store.Receipt{
			ID: ids.NewID("ior"), Key: caller.idempotencyKey, Address: address, SubjectID: caller.actor.SubjectID,
			SubjectKind: "service_account", ClientID: caller.actor.ClientID, OwnerAccountID: caller.ownerAccount(address.AccountID),
			RPC: store.ReportAssignmentBarrierRPC, RequestHash: hash[:], RuleVersion: barrierRuleVersion,
		},
		RequestID: caller.requestID, ControllerSubjectID: subject,
		Generation: barrier.GetAssignmentGeneration(), ExpectedRevision: barrier.GetDesiredRevision(),
		TargetsDigest: barrier.GetProtectedTargetsDigest(), ObservedAt: barrier.GetObservedAt().AsTime(),
	}
	repo := s.barriers.repo
	if err := s.admitPrivateReport(ctx, caller, address, reportAssignmentBarrier); err != nil {
		return nil, err
	}
	receipt, lookupErr := repo.FindBarrierReceipt(ctx, mutation)
	var outcomeErr error
	switch {
	case lookupErr != nil && !errors.Is(lookupErr, store.ErrBarrierMismatch):
		outcomeErr = barrierError(lookupErr)
	case receipt == nil:
		outcomeErr = s.prepareBarrier(ctx, state, record, mode, &mutation, proofs)
		if outcomeErr != nil {
			// A matching request could have activated while the planner ran.
			// The retry can also bind a key, so admit it before the lookup.
			if err := s.recheckPlannedEnvironment(ctx, caller, address, reportAssignmentBarrier, ""); err != nil {
				return nil, err
			}
			existing, err := repo.FindBarrierReceipt(ctx, mutation)
			if err != nil && !errors.Is(err, store.ErrBarrierMismatch) {
				outcomeErr = barrierError(err)
			} else if existing != nil {
				receipt, outcomeErr = existing, nil
			}
		}
	}

	if err := s.recheckPlannedEnvironment(ctx, caller, address, reportAssignmentBarrier, ""); err != nil {
		return nil, err
	}
	if outcomeErr != nil {
		return nil, outcomeErr
	}
	if receipt != nil {
		// The current generation can change while Registry and IAM respond.
		receipt, err := repo.GetBarrierReceipt(ctx, address, receipt.ID, subject, mutation.Receipt.OwnerAccountID)
		if err != nil {
			return nil, barrierError(err)
		}
		if receipt == nil {
			return nil, apierror.NotFound()
		}
		return operationMessage(receipt)
	}
	receipt, err = repo.ActivateAssignment(ctx, mutation)
	if err != nil {
		return nil, barrierError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) authorizedBarrierAddress(ctx context.Context, caller attempt, id string) (store.Address, error) {
	env, err := s.authorizedEnvironment(ctx, caller, id, reportAssignmentBarrier, false)
	if err != nil {
		return store.Address{}, err
	}
	address := env.Address
	if address.EnvironmentID != id || !validApplicationAddress(applicationAddress(address), address.ApplicationID) {
		return store.Address{}, apierror.NotFound()
	}
	return address, nil
}

type barrierProof struct {
	input *ioriv1.FenceProof
	field string
}

func barrierIntent(barrier *ioriv1.BarrierRequest) ([]barrierProof, [sha256.Size]byte, error) {
	if barrier == nil || barrier.GetAssignmentGeneration() <= 0 || barrier.DesiredRevision == nil || barrier.GetDesiredRevision() < 0 ||
		barrier.GetObservedAt() == nil || barrier.GetObservedAt().CheckValid() != nil || !sha256DigestPattern.MatchString(barrier.GetProtectedTargetsDigest()) ||
		len(barrier.GetProofs()) > store.MaxFenceTargets {
		return nil, [sha256.Size]byte{}, badFenceEvidence("/barrier")
	}
	if barrier.GetObservedAt().GetNanos()%int32(time.Millisecond) != 0 {
		return nil, [sha256.Size]byte{}, badFenceEvidence("/barrier/observedAt")
	}
	proofs := make([]barrierProof, 0, len(barrier.GetProofs()))
	for index, proof := range barrier.GetProofs() {
		field := "/barrier/proofs/" + strconv.Itoa(index)
		if proof.GetTarget() == nil || proof.GetAttestation() == "" || len(proof.GetAttestation()) > fenceproof.MaxAttestationBytes {
			return nil, [sha256.Size]byte{}, badFenceEvidence(field)
		}
		proofs = append(proofs, barrierProof{input: proof, field: field})
	}
	slices.SortFunc(proofs, func(a, b barrierProof) int {
		return store.CompareFenceTargets(fenceTarget(a.input), fenceTarget(b.input))
	})
	normalized := &ioriv1.BarrierRequest{
		AssignmentGeneration: barrier.AssignmentGeneration, DesiredRevision: barrier.DesiredRevision,
		ProtectedTargetsDigest: barrier.ProtectedTargetsDigest, ObservedAt: barrier.ObservedAt,
		Proofs: make([]*ioriv1.FenceProof, len(proofs)),
	}
	for index, proof := range proofs {
		if index > 0 && fenceTarget(proofs[index-1].input) == fenceTarget(proof.input) {
			return nil, [sha256.Size]byte{}, badFenceEvidence(proof.field + "/target")
		}
		normalized.Proofs[index] = proof.input
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(normalized)
	if err != nil {
		return nil, [sha256.Size]byte{}, badFenceEvidence("/barrier")
	}
	return proofs, sha256.Sum256(raw), nil
}

func fenceTarget(proof *ioriv1.FenceProof) store.FenceTarget {
	return store.FenceTarget{Kind: proof.GetTarget().GetKind(), TargetID: proof.GetTarget().GetTargetId()}
}

func (s *Service) prepareBarrier(ctx context.Context, state store.AssignmentState, record *store.AssignmentRecord, mode string,
	request *store.BarrierRequest, proofs []barrierProof) error {
	at := time.Now().UTC().Truncate(time.Millisecond)
	if request.ObservedAt.After(at.Add(5 * time.Second)) {
		return badFenceEvidence("/barrier/observedAt")
	}
	address := state.Address
	expected := fenceproof.Attempt{
		Address: fenceproof.Address{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID},
		Generation: request.Generation, Revision: request.ExpectedRevision, TargetsDigest: request.TargetsDigest,
		ObservedAt: request.ObservedAt,
	}
	if record.Generation == request.Generation {
		expected.RequestedAt = record.RequestedBoundary
	}
	if s.barriers.transition != nil && state.TrustedBuild.TransitionOpen && mode == "pending_barrier" {
		if err := s.prepareTrustedBuildBarrier(state, record, request, proofs, expected, at); err != nil {
			return err
		}
		return s.requireCurrentBarrierPlan(ctx, state)
	}
	request.Evidence = make([]store.BarrierEvidence, 0, len(proofs))
	submitted := make([]store.FenceTarget, 0, len(proofs))
	for _, item := range proofs {
		proof := item.input
		target := fenceTarget(proof)
		expected.Kind, expected.TargetID, expected.Mechanism, expected.EvidenceRef = target.Kind, target.TargetID, proof.GetMechanism(), proof.GetEvidenceRef()
		verified, err := s.barriers.proofs.Verify(proof.GetAttestation(), at, expected)
		if err != nil {
			return badFenceEvidence(item.field + "/attestation")
		}
		submitted = append(submitted, target)
		request.Evidence = append(request.Evidence, store.BarrierEvidence{
			Kind: target.Kind, TargetID: target.TargetID, Mechanism: expected.Mechanism, EvidenceRef: expected.EvidenceRef,
			Issuer: verified.Issuer, KeyID: verified.KeyID, JTI: verified.JTI, ClaimsDigest: verified.ClaimsDigest,
			IssuedAt: verified.IssuedAt, ExpiresAt: verified.ExpiresAt, Attestation: proof.GetAttestation(),
		})
	}
	if mode != "pending_barrier" || record.Generation != request.Generation || assignmentRevision(state) != request.ExpectedRevision ||
		record.TargetsDigest != request.TargetsDigest || !slices.Equal(record.Targets, submitted) {
		return barrierError(store.ErrBarrierMismatch)
	}
	return s.requireCurrentBarrierPlan(ctx, state)
}

func (s *Service) requireCurrentBarrierPlan(ctx context.Context, state store.AssignmentState) error {
	planState, err := s.assignmentPlanState(ctx, state)
	if err != nil {
		return err
	}
	if planState != "usable" {
		return barrierError(store.ErrBarrierMismatch)
	}
	return nil
}

func badFenceEvidence(field string) error {
	return apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", field, "VALIDATION", "invalid barrier evidence")
}

func barrierError(err error) error {
	switch {
	case errors.Is(err, store.ErrBarrierMismatch):
		return apierror.Detail(codes.FailedPrecondition, "BARRIER_MISMATCH", "barrier does not match the current assignment", "reread_target", false)
	case errors.Is(err, store.ErrBarrierEvidenceInvalid):
		return badFenceEvidence("/barrier/proofs")
	default:
		return assignmentError(err)
	}
}
