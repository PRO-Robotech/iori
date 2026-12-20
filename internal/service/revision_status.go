// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	readRevisionStatus = "v_readrevisionstatus"
	statusFreshness    = statusevidence.Freshness
)

// RevisionStatusRepository provides the scoped snapshot used by public status reads.
type RevisionStatusRepository interface {
	ReadRevisionStatus(context.Context, store.Address, int64, time.Time) (store.RevisionStatusState, error)
}

// WithRevisionStatusReads enables public reads without a private status reporter.
func (s *Service) WithRevisionStatusReads(repo RevisionStatusRepository) (*Service, error) {
	if repo == nil {
		return nil, errors.New("revision status reads require a repository")
	}
	enabled := *s
	enabled.statusReads = repo
	enabled.statuses = nil
	return &enabled, nil
}

func (s *Service) StatusEnabled() bool { return s.statusReads != nil }

func (s *Service) GetRevisionStatus(ctx context.Context, request *ioriv1.GetRevisionStatusRequest) (*ioriv1.RevisionStatus, error) {
	if !s.StatusEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	revision := request.GetRevision()
	if request != nil && request.Revision != nil && revision <= 0 {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/revision", "RANGE", "use a positive revision")
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, request.GetEnvironmentId(), readRevisionStatus)
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return nil, err
	}
	evaluatedAt := time.Now()
	state, outcomeErr := s.readRevisionStatus(ctx, address, revision, evaluatedAt)
	var planState string
	checkPlan := outcomeErr == nil && state.Target != nil && state.Target.Revision == assignmentRevision(state.Assignment) && state.Assignment.Latest != nil
	if checkPlan {
		if s.statuses == nil {
			// A retained assignment is historical when controller reporting is closed.
			planState = "outdated"
		} else {
			planState, outcomeErr = s.assignmentPlanState(ctx, state.Assignment)
		}
	}
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readRevisionStatus, readEnvironment); err != nil {
		return nil, err
	}
	if outcomeErr != nil {
		return nil, outcomeErr
	}
	if checkPlan {
		// A concurrent report can change observations while keeping its plan valid.
		evaluatedAt = time.Now()
		current, err := s.readRevisionStatus(ctx, address, revision, evaluatedAt)
		if err != nil {
			return nil, err
		}
		if !sameAssignmentPlanBasis(state.Assignment, current.Assignment) {
			return nil, apierror.Dependency()
		}
		state = current
	}
	view, err := projectRevisionStatus(state, planState, evaluatedAt)
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	return view, err
}

func (s *Service) readRevisionStatus(ctx context.Context, address store.Address, revision int64, evaluatedAt time.Time) (store.RevisionStatusState, error) {
	state, err := s.statusReads.ReadRevisionStatus(ctx, address, revision, evaluatedAt)
	if ctx.Err() != nil {
		return store.RevisionStatusState{}, apierror.Dependency()
	}
	if err != nil {
		return store.RevisionStatusState{}, storageError(err)
	}
	desired := assignmentRevision(state.Assignment)
	if state.Assignment.Address != address || (state.Assignment.Current != nil && desired <= 0) {
		return store.RevisionStatusState{}, apierror.Dependency()
	}
	if state.Target == nil {
		if revision > 0 {
			return store.RevisionStatusState{}, apierror.Detail(codes.NotFound, "REVISION_NOT_FOUND", "revision not found", "choose_context", false)
		}
		if desired != 0 {
			return store.RevisionStatusState{}, apierror.Dependency()
		}
		return state, nil
	}
	if revision == 0 {
		revision = desired
	}
	if revision <= 0 || revision > desired || state.Target.Revision != revision {
		return store.RevisionStatusState{}, apierror.Dependency()
	}
	return state, nil
}

func sameAssignmentPlanBasis(before, after store.AssignmentState) bool {
	return assignmentRevision(before) == assignmentRevision(after) && sameAssignmentPlacement(before, after)
}

func sameAssignmentPlacement(before, after store.AssignmentState) bool {
	return before.Address == after.Address &&
		sameStatusAssignment(before.Latest, after.Latest) && sameStatusAssignment(before.Active, after.Active) &&
		slices.Equal(before.RouteRetirements, after.RouteRetirements) &&
		before.MoreWorkloadRetirements == after.MoreWorkloadRetirements &&
		slices.Equal(before.WorkloadRetirements, after.WorkloadRetirements)
}

func sameStatusAssignment(before, after *store.AssignmentRecord) bool {
	if before == nil || after == nil {
		return before == after
	}
	if before.Generation != after.Generation || before.ControllerSubjectID != after.ControllerSubjectID ||
		before.InitialWorkloadPlacement != after.InitialWorkloadPlacement ||
		before.InitialJobComponent != after.InitialJobComponent ||
		before.ControllerHomeAccountID != after.ControllerHomeAccountID ||
		before.TargetsDigest != after.TargetsDigest || !slices.Equal(before.Targets, after.Targets) || !before.RequestedAt.Equal(after.RequestedAt) {
		return false
	}
	if before.ActivatedAt == nil || after.ActivatedAt == nil {
		return before.ActivatedAt == after.ActivatedAt
	}
	return before.ActivatedAt.Equal(*after.ActivatedAt)
}

func projectRevisionStatus(state store.RevisionStatusState, planState string, now time.Time) (*ioriv1.RevisionStatus, error) {
	assignment := state.Assignment
	address := assignment.Address
	desired := assignmentRevision(assignment)
	view := &ioriv1.RevisionStatus{
		Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID,
			ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
		},
		Revision: proto.Int64(desired), DesiredRevision: proto.Int64(desired), EvaluatedAt: timestamppb.New(now.Truncate(time.Millisecond)),
		Result: "wait", NextAction: "wait", PendingRouteRetirements: proto.Int32(0),
	}
	latest := assignment.Latest
	if latest != nil {
		entry, err := assignmentEntry(latest)
		if err != nil {
			return nil, err
		}
		view.CurrentAssignmentGeneration = proto.Int64(entry.GetGeneration())
		view.AssignmentRequestedAt = entry.GetRequestedAt()
	}
	if state.Target == nil {
		view.State = "spec_absent"
		return view, nil
	}
	view.Revision = proto.Int64(state.Target.Revision)
	if len(assignment.RouteRetirements) > store.MaxRouteRetirements ||
		!store.ValidWorkloadRetirements(assignment.WorkloadRetirements, assignment.MoreWorkloadRetirements, desired) ||
		state.Last != nil && state.Last.Revision != state.Target.Revision || state.LastVerified != nil && !state.LastVerified.Complete {
		return nil, apierror.Dependency()
	}
	view.PendingRouteRetirements = proto.Int32(int32(len(assignment.RouteRetirements)))
	var err error
	view.LastObservation, view.Diagnostics, err = statusObservationMessage(state.Last)
	if err != nil {
		return nil, err
	}
	view.LastVerified, _, err = statusObservationMessage(state.LastVerified)
	if err != nil {
		return nil, err
	}
	if latest != nil && latest.ActivatedAt != nil {
		if !sameStatusAssignment(latest, assignment.Active) {
			return nil, apierror.Dependency()
		}
		view.LatestServingObservations, err = statusServingMessages(state.Routes, latest.Generation, now)
		if err != nil {
			return nil, err
		}
	}
	if err := projectLatestStatus(view, state, planState, now); err != nil {
		return nil, err
	}
	if view.Result != "ready" {
		clearStatusEndpoints(view.LastObservation)
		clearStatusEndpoints(view.LastVerified)
	}
	clearStatusEndpoints(view.ContradictingObservation)
	return view, nil
}

func projectLatestStatus(view *ioriv1.RevisionStatus, state store.RevisionStatusState, planState string, now time.Time) error {
	latest := state.Assignment.Latest
	switch {
	case view.GetRevision() < view.GetDesiredRevision():
		view.State, view.Result, view.NextAction = "superseded", "superseded", "inspect_desired_revision"
		return nil
	case latest == nil:
		view.State, view.NextAction = "unassigned", "contact_platform_operator"
		return nil
	case planState == "outdated":
		view.State, view.NextAction = "fence_plan_changed", "contact_platform_operator"
		return nil
	case planState != "usable":
		return apierror.Dependency()
	case latest.ActivatedAt == nil:
		view.State = "handoff"
		return nil
	}
	last := state.Last
	if last == nil || last.Generation != latest.Generation {
		started := state.Target.CreatedAt
		if latest.ActivatedBoundary == nil {
			return apierror.Dependency()
		}
		if latest.ActivatedBoundary.After(started) {
			started = *latest.ActivatedBoundary
		}
		started = started.Truncate(time.Millisecond)
		due := started.Add(statusFreshness)
		view.FirstObservationStartedAt, view.FirstObservationDueAt = timestamppb.New(started), timestamppb.New(due)
		view.State = "waiting_first_report"
		if !now.Before(due) {
			view.State, view.NextAction = "first_report_overdue", "contact_platform_operator"
		}
		return nil
	}
	deadline := last.ObservedAt.Add(statusFreshness)
	view.FreshUntil = timestamppb.New(deadline)
	if statusContradicts(state.Contradiction, state.LastVerified, last, now) {
		contradiction, _, err := statusObservationMessage(state.Contradiction)
		if err != nil {
			return err
		}
		view.ContradictingObservation = contradiction
	}
	pendingWorkloads := len(state.Assignment.WorkloadRetirements) > 0 || state.Assignment.MoreWorkloadRetirements
	addPendingRetirementDiagnostics(view, pendingWorkloads)
	fresh := now.Before(deadline)
	switch {
	case last.Terminal:
		view.State, view.Result, view.NextAction = "needs_intervention", "attempt_failed", statusFailureAction(view)
		if !fresh {
			view.State = "stale"
		}
		view.RecordedOutcome = &ioriv1.RecordedFailure{
			Result: view.Result, ReportOperationId: last.OperationID, AssignmentGeneration: last.Generation, ObservedAt: view.LastObservation.ObservedAt,
		}
	case view.ContradictingObservation != nil:
		view.State = "partial"
	case !fresh:
		view.State, view.NextAction = "stale", "contact_platform_operator"
	case last.Complete && view.GetPendingRouteRetirements() == 0 && !pendingWorkloads:
		if view.LastVerified.GetReportOperationId() != last.OperationID {
			return apierror.Dependency()
		}
		view.State, view.Result, view.NextAction = "ready", "ready", "none"
	case view.GetPendingRouteRetirements() == 0 && !pendingWorkloads &&
		len(view.LastObservation.GetComponents()) == 1 && len(view.LastObservation.GetReadyComponents()) == 0 &&
		view.LastObservation.GetComponents()[0].GetState() == "suspended":
		view.State, view.Result, view.NextAction = "suspended", "suspended", "none"
	case pendingWorkloads || statusPartiallyReady(view):
		view.State = "partial"
	default:
		view.State = "reconciling"
	}
	return nil
}

func statusContradicts(contradiction, verified, last *store.StatusObservation, now time.Time) bool {
	return contradiction != nil && verified != nil && verified.Generation == last.Generation && verified.Revision == last.Revision &&
		contradiction.Generation == last.Generation && contradiction.Revision < last.Revision && contradiction.Sequence > verified.Sequence &&
		contradiction.ObservedAt.After(verified.ObservedAt) && now.Before(contradiction.ObservedAt.Add(statusFreshness))
}

func statusObservationMessage(row *store.StatusObservation) (*ioriv1.UserObservation, []*ioriv1.Diagnostic, error) {
	if row == nil {
		return nil, nil, nil
	}
	observed, received := timestamppb.New(row.ObservedAt), timestamppb.New(row.ReceivedAt.Truncate(time.Millisecond))
	stored := new(ioriv1.RevisionStatus)
	if row.Generation <= 0 || row.Revision <= 0 || row.Sequence <= 0 || row.OperationID == "" || row.RequestID == "" ||
		row.ObservedAt.IsZero() || row.ReceivedAt.IsZero() || observed.CheckValid() != nil || received.CheckValid() != nil ||
		protojson.Unmarshal(row.View, stored) != nil || len(stored.GetLastObservation().GetComponents()) == 0 {
		return nil, nil, apierror.Dependency()
	}
	return &ioriv1.UserObservation{
		AssignmentGeneration: row.Generation, SpecRevision: row.Revision, ReportOperationId: row.OperationID, ReportRequestId: row.RequestID,
		ObservedAt: observed, ReceivedAt: received, Components: stored.LastObservation.Components, ReadyComponents: stored.LastObservation.ReadyComponents,
	}, stored.Diagnostics, nil
}

func statusServingMessages(rows []store.StatusServingObservation, generation int64, now time.Time) ([]*ioriv1.RouteServingObservation, error) {
	observations := make([]*ioriv1.RouteServingObservation, 0, len(rows))
	for _, row := range rows {
		if row.Generation != generation {
			continue
		}
		at, received := timestamppb.New(row.MeasuredAt.Truncate(time.Millisecond)), timestamppb.New(row.ReceivedAt.Truncate(time.Millisecond))
		if row.MeasuredAt.IsZero() || row.ReceivedAt.IsZero() || at.CheckValid() != nil || received.CheckValid() != nil {
			return nil, apierror.Dependency()
		}
		revisions := slices.Clone(row.ServingRevisions)
		slices.Sort(revisions)
		observations = append(observations, &ioriv1.RouteServingObservation{
			Ref: &ioriv1.ExternalRef{Id: row.RouteID, Version: row.RouteVersion}, ReportedRevision: row.Revision,
			AssignmentGeneration: row.Generation, Sequence: row.Sequence, ObservedAt: at, ReceivedAt: received,
			ReportOperationId: row.OperationID, ReportRequestId: row.RequestID,
			ActiveDestinationCount: proto.Int32(row.ActiveDestinationCount), UnattributedDestinationCount: proto.Int32(row.UnattributedDestinationCount),
			ServingRevisions: slices.Compact(revisions), Fresh: proto.Bool(now.Before(row.MeasuredAt.Add(statusFreshness))),
		})
	}
	slices.SortFunc(observations, func(a, b *ioriv1.RouteServingObservation) int {
		if order := strings.Compare(a.Ref.Id, b.Ref.Id); order != 0 {
			return order
		}
		return strings.Compare(a.Ref.Version, b.Ref.Version)
	})
	return observations, nil
}

func statusPartiallyReady(view *ioriv1.RevisionStatus) bool {
	if view.GetPendingRouteRetirements() > 0 || len(view.LastObservation.ReadyComponents) > 0 {
		return true
	}
	for _, component := range view.LastObservation.Components {
		switch component.GetRoute().GetState() {
		case "mixed", "previous_revision":
			return true
		}
		if component.State == "ready" || component.GetMatchingReadyReplicas() > 0 {
			return true
		}
	}
	for _, diagnostic := range view.Diagnostics {
		switch diagnostic.Code {
		case "INSUFFICIENT_READY_INSTANCES", "MIXED_TRAFFIC", "ROUTE_UNVERIFIED", "APPLIED_CONFIG_MISMATCH", "UNVERIFIED_FENCE":
			return true
		}
	}
	return false
}

func statusFailureAction(view *ioriv1.RevisionStatus) string {
	for _, diagnostic := range view.Diagnostics {
		switch diagnostic.NextAction {
		case "fix_spec":
			return "fix_spec"
		case "contact_registry_owner", "contact_binding_owner":
			return "contact_dependency_owner"
		}
	}
	return "contact_platform_operator"
}

func addPendingRetirementDiagnostics(view *ioriv1.RevisionStatus, pendingWorkloads bool) {
	var missing []*ioriv1.Diagnostic
	if view.GetPendingRouteRetirements() > 0 && !slices.ContainsFunc(view.Diagnostics, func(diagnostic *ioriv1.Diagnostic) bool {
		return diagnostic.Code == "ROUTE_RETIREMENT_PENDING"
	}) {
		missing = append(missing, &ioriv1.Diagnostic{
			Code: "ROUTE_RETIREMENT_PENDING", Stage: "verify_route", Source: "route_provider", NextAction: "wait_for_reconciliation",
		})
	}
	if pendingWorkloads {
		missing = append(missing, &ioriv1.Diagnostic{
			Code: "WORKLOAD_RETIREMENT_PENDING", Stage: "reconcile", Source: "kubernetes", NextAction: "wait_for_reconciliation",
		})
	}
	view.Diagnostics = append(view.Diagnostics[:min(len(view.Diagnostics), 32-len(missing))], missing...)
}

func clearStatusEndpoints(observation *ioriv1.UserObservation) {
	for _, component := range observation.GetComponents() {
		component.VerifiedEndpoint = nil
	}
}
