// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	reportStatusRelation = "v_reportstatus"
	statusRuleVersion    = 1
)

type StatusRepository interface {
	RevisionStatusRepository
	FindStatusReceipt(context.Context, store.StatusRequest) (*store.Receipt, error)
	AcceptStatus(context.Context, store.StatusRequest) (*store.Receipt, error)
	GetStatusReceipt(context.Context, store.Address, string, string, string) (*store.Receipt, error)
	ReadSpecRevision(context.Context, store.Address, int64) (*store.Snapshot, error)
}

type statusReports struct {
	repo     StatusRepository
	evidence statusevidence.Authority
}

func (s *Service) WithStatusReports(repo StatusRepository, authority statusevidence.Authority) (*Service, error) {
	if !s.AssignmentsEnabled() || repo == nil || authority == nil {
		return nil, errors.New("status reports require assignments, storage and an installed evidence authority")
	}
	enabled := *s
	enabled.statuses = &statusReports{repo: repo, evidence: authority}
	enabled.statusReads = repo
	return &enabled, nil
}

func (c *Controller) ReportStatus(ctx context.Context, request *ioriv1.ReportStatusRequest) (*operation.Operation, error) {
	s := c.service
	if s.statuses == nil {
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
	address, err := s.authorizedStatusAddress(ctx, caller, request.GetEnvironmentId())
	if err != nil {
		return nil, err
	}
	report := request.GetReport()
	hash, err := statusIntent(report)
	if err != nil {
		return nil, err
	}
	mutation := store.StatusRequest{
		Receipt: store.Receipt{
			ID: ids.NewID("ior"), Key: caller.idempotencyKey, Address: address, SubjectID: caller.actor.SubjectID,
			SubjectKind: "service_account", ClientID: caller.actor.ClientID, OwnerAccountID: caller.ownerAccount(address.AccountID),
			RPC: store.ReportStatusRPC, RequestHash: hash[:], RuleVersion: statusRuleVersion,
		},
		RequestID: caller.requestID, ControllerSubjectID: subject, Generation: report.GetAssignmentGeneration(),
		Revision: report.GetSpecRevision(), Sequence: report.GetSequence(), ObservedAt: report.GetObservedAt().AsTime(),
	}
	repo := s.statuses.repo
	if s.requestQuota != nil {
		// Preserve the terminal ownership and barrier checks before emitting
		// quota information. The replay and commit still check under SQL locks.
		if _, _, outcome := s.reportingAssignment(ctx, &mutation); outcome != nil {
			if err := s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, reportStatusRelation, ""); err != nil {
				return nil, err
			}
			return nil, outcome
		}
	}
	if err := s.admitPrivateReport(ctx, caller, address, reportStatusRelation); err != nil {
		return nil, err
	}
	receipt, lookupErr := repo.FindStatusReceipt(ctx, mutation)
	var outcomeErr error
	switch {
	case lookupErr != nil:
		outcomeErr = statusStoreError(lookupErr)
	case receipt == nil:
		outcomeErr = s.prepareStatus(ctx, &mutation, report)
		if status.Code(outcomeErr) == codes.Unauthenticated {
			return nil, outcomeErr
		}
		if outcomeErr != nil {
			// A matching report could have been accepted while verifying
			// evidence. Admit the retry before it can bind a replay key.
			if err := s.recheckPlannedEnvironment(ctx, caller, address, reportStatusRelation, ""); err != nil {
				return nil, err
			}
			existing, err := repo.FindStatusReceipt(ctx, mutation)
			if err != nil {
				outcomeErr = statusStoreError(err)
			} else if existing != nil {
				receipt, outcomeErr = existing, nil
			}
		}
	}

	if err := s.recheckPlannedEnvironment(ctx, caller, address, reportStatusRelation, ""); err != nil {
		return nil, err
	}
	if outcomeErr != nil {
		return nil, outcomeErr
	}
	if receipt != nil {
		// The current generation can change while Registry and IAM respond.
		receipt, err := repo.GetStatusReceipt(ctx, address, receipt.ID, subject, mutation.Receipt.OwnerAccountID)
		if err != nil {
			return nil, statusStoreError(err)
		}
		if receipt == nil {
			return nil, apierror.NotFound()
		}
		return operationMessage(receipt)
	}
	receipt, err = repo.AcceptStatus(ctx, mutation)
	if err != nil {
		return nil, statusStoreError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) authorizedStatusAddress(ctx context.Context, caller attempt, id string) (store.Address, error) {
	env, err := s.authorizedEnvironment(ctx, caller, id, reportStatusRelation, false)
	if err != nil {
		return store.Address{}, err
	}
	address := env.Address
	if address.EnvironmentID != id || !validApplicationAddress(applicationAddress(address), address.ApplicationID) {
		return store.Address{}, apierror.NotFound()
	}
	return address, nil
}

func statusIntent(report *ioriv1.StatusReport) ([sha256.Size]byte, error) {
	if err := statusevidence.ValidateHeader(report, time.Now().UTC().Truncate(time.Millisecond)); err != nil {
		return [sha256.Size]byte{}, err
	}
	normalized := proto.CloneOf(report)
	slices.SortStableFunc(normalized.Components, func(a, b *ioriv1.ComponentObservation) int {
		return cmp.Compare(a.GetComponentId(), b.GetComponentId())
	})
	byInstanceID := func(a, b *ioriv1.InstanceEvidence) int {
		return cmp.Compare(a.GetInstanceId(), b.GetInstanceId())
	}
	for _, component := range normalized.GetComponents() {
		if component == nil {
			return [sha256.Size]byte{}, invalidStatusEvidence("/report/components")
		}
		slices.SortStableFunc(component.ReadyInstances, byInstanceID)
		if route := component.GetRoute(); route != nil {
			slices.SortStableFunc(route.ActiveDestinations, byInstanceID)
		}
	}
	slices.SortStableFunc(normalized.RouteRetirements, func(a, b *ioriv1.RouteRetirementObservation) int {
		return cmp.Or(cmp.Compare(a.GetRef().GetId(), b.GetRef().GetId()),
			cmp.Compare(a.GetRef().GetVersion(), b.GetRef().GetVersion()), cmp.Compare(a.GetRemovedAtRevision(), b.GetRemovedAtRevision()))
	})
	for _, retirement := range normalized.GetRouteRetirements() {
		if retirement == nil {
			return [sha256.Size]byte{}, invalidStatusEvidence("/report/routeRetirements")
		}
		slices.Sort(retirement.ServingRevisions)
	}
	slices.SortStableFunc(normalized.WorkloadRetirements, func(a, b *ioriv1.WorkloadRetirementObservation) int {
		return cmp.Or(cmp.Compare(a.GetRemovedAtRevision(), b.GetRemovedAtRevision()), cmp.Compare(a.GetComponentId(), b.GetComponentId()))
	})
	for _, retirement := range normalized.GetWorkloadRetirements() {
		if retirement == nil {
			return [sha256.Size]byte{}, invalidStatusEvidence("/report/workloadRetirements")
		}
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(normalized)
	if err != nil {
		return [sha256.Size]byte{}, invalidStatusEvidence("/report")
	}
	return sha256.Sum256(raw), nil
}

func (s *Service) reportingAssignment(ctx context.Context, request *store.StatusRequest) (store.AssignmentState, *store.AssignmentRecord, error) {
	address := request.Receipt.Address
	state, err := s.assignments.repo.ReadAssignment(ctx, address)
	if err != nil {
		return store.AssignmentState{}, nil, storageError(err)
	}
	record, mode := currentControllerAssignment(state, request.ControllerSubjectID)
	if state.Address != address || record == nil || record.Generation != request.Generation {
		return store.AssignmentState{}, nil, apierror.NotFound()
	}
	if mode != "active" {
		return store.AssignmentState{}, nil, statusStoreError(store.ErrBarrierRequired)
	}
	return state, record, nil
}

func (s *Service) prepareStatus(ctx context.Context, request *store.StatusRequest, report *ioriv1.StatusReport) error {
	address := request.Receipt.Address
	state, record, err := s.reportingAssignment(ctx, request)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	if record.ActivatedBoundary == nil {
		return apierror.Dependency()
	}
	if request.ObservedAt.Before(*record.ActivatedBoundary) || request.ObservedAt.After(now.Add(5*time.Second)) {
		return invalidStatusEvidence("/report/observedAt")
	}

	loadSpec := func(ctx context.Context, revision int64) (*ioriv1.SpecSnapshot, error) {
		saved := state.Current
		if saved == nil || saved.Revision != revision {
			var err error
			saved, err = s.statuses.repo.ReadSpecRevision(ctx, address, revision)
			if err != nil {
				return nil, storageError(err)
			}
		}
		if saved == nil {
			return nil, nil
		}
		return snapshotMessage(saved)
	}
	specification, err := loadSpec(ctx, request.Revision)
	if err != nil {
		return err
	}
	if specification == nil {
		return invalidStatusEvidence("/report/specRevision")
	}
	planState, err := s.assignmentPlanState(ctx, state)
	if err != nil {
		return err
	}
	if planState != "usable" && len(report.GetWorkloadRetirements()) != 0 {
		return assignmentError(store.ErrAssignmentConflict)
	}
	result, err := statusevidence.Evaluate(ctx, s.statuses.evidence, statusevidence.Query{
		Address: address, Spec: specification, DesiredRevision: assignmentRevision(state),
		ControllerSubjectID: request.ControllerSubjectID,
		Retirements:         state.RouteRetirements, ProtectedTargets: record.Targets, ProtectedTargetsDigest: record.TargetsDigest,
		InitialWorkloadPlacement: record.InitialWorkloadPlacement,
		WorkloadRetirements:      state.WorkloadRetirements, MoreWorkloadRetirements: state.MoreWorkloadRetirements,
		Now: now, LoadSpec: loadSpec,
	}, report)
	if err != nil {
		return err
	}
	if result.Observation == nil {
		return apierror.Dependency()
	}
	request.View, err = protojson.Marshal(&ioriv1.RevisionStatus{LastObservation: result.Observation, Diagnostics: result.Diagnostics})
	if err != nil {
		return apierror.Internal()
	}
	request.Complete, request.Terminal, request.Routes = planState == "usable" && result.Complete, result.Terminal, result.Routes
	request.WorkloadRetirements, request.ProtectedTargetsDigest = result.WorkloadRetirements, record.TargetsDigest
	return nil
}

func invalidStatusEvidence(field string) error {
	return apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", field, "VALIDATION", "invalid status evidence")
}

func statusStoreError(err error) error {
	switch {
	case errors.Is(err, store.ErrBarrierRequired):
		return apierror.Detail(codes.FailedPrecondition, "BARRIER_REQUIRED", "controller assignment must be activated", "reread_target", false)
	case errors.Is(err, store.ErrObservationConflict):
		return apierror.Detail(codes.Aborted, "OBSERVATION_CONFLICT", "report sequence refers to another observation", "reread_target", false)
	case errors.Is(err, store.ErrObservationOutOfOrder):
		return apierror.Detail(codes.Aborted, "OBSERVATION_OUT_OF_ORDER", "report must follow the last accepted observation", "reread_target", false)
	case errors.Is(err, store.ErrStatusEvidenceInvalid):
		return invalidStatusEvidence("/report")
	default:
		return assignmentError(err)
	}
}
