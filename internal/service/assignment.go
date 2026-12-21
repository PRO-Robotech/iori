// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	assignController      = "v_assigncontroller"
	readAssignment        = "v_readassignment"
	assignmentRuleVersion = 1
)

type AssignmentRepository interface {
	// ReadAssignment returns one WAL-confirmed snapshot for the exact address.
	// A missing or unconfirmed Environment or Application returns store.ErrNotFound.
	ReadAssignment(context.Context, store.Address) (store.AssignmentState, error)
	FindAssignmentReceipt(context.Context, store.Address, string, string, string) (*store.Receipt, error)
	RequestAssignment(context.Context, store.AssignmentRequest) (*store.Receipt, error)
	ListControllerTargets(context.Context, store.Address, string) ([]store.AssignmentState, error)
	ListAssignedControllerProjects(ctx context.Context, account, subject, after string, limit int) ([]string, error)
	ListInstallationControllerProjects(ctx context.Context, homeAccount, subject, after string, limit int) ([]store.Address, error)
}

// AssignmentPlanAuthority attests the exact controller's eligibility and the
// complete required effect-owner inventory for the supplied snapshot. The
// inventory includes both topologies, open retirements and previously admitted
// actions or channels without authoritative closure, even before any status
// report. A successful answer is bound to the query and gives the complete set
// for that scope. An unavailable or incomplete inventory must return an error.
type AssignmentPlanAuthority interface {
	PlanAssignment(context.Context, AssignmentPlanQuery) (AssignmentPlan, error)
}

type AssignmentPlanQuery struct {
	Address             store.Address
	ControllerSubjectID string
	Generation          int64
	Revision            int64
	Current             *store.Snapshot
	Latest              *store.AssignmentRecord
	Active              *store.AssignmentRecord
	// RouteRetirements comes from the same snapshot as Current. Its owners
	// remain in the inventory while a retirement is open.
	RouteRetirements []store.RouteRetirement
	// WorkloadRetirements includes the oldest requirements in the same snapshot.
	// The placement owner retains all unresolved historical slots, including
	// episodes that fall after this bounded page.
	WorkloadRetirements     []store.WorkloadRetirement
	MoreWorkloadRetirements bool
	// A digest is supplied only when assessing the existing latest generation.
	PinnedTargetsDigest string
}

type AssignmentPlan struct {
	Address             store.Address
	ControllerSubjectID string
	Generation          int64
	Revision            int64
	Targets             []store.FenceTarget
	// InitialWorkloadPlacement binds the new Environment to the installation's
	// workload owner in the same transaction as the assignment receipt.
	InitialWorkloadPlacement bool
	// InitialJobComponent selects the installed Job-only placement for an
	// Environment that already has an accepted Job declaration.
	InitialJobComponent string
	// ControllerHomeAccountID pins the enrolled installation identity for a
	// first logical assignment in a different Account.
	ControllerHomeAccountID string
	// Outdated indicates a trusted topology change that invalidates an existing
	// plan even when the required areas still fit within the original set.
	Outdated bool
}

type controllerTargetChecker interface {
	CheckControllerTarget(ctx context.Context, actor access.Actor, controllerID, projectID, environmentID string) (bool, error)
}

type assignments struct {
	repo    AssignmentRepository
	plans   AssignmentPlanAuthority
	cursors *CursorKeys
}

// WithAssignments enables assignments with an explicit trusted owner inventory.
func (s *Service) WithAssignments(repo AssignmentRepository, plans AssignmentPlanAuthority, cursors *CursorKeys) (*Service, error) {
	if s.reservations == nil || repo == nil || plans == nil || cursors == nil {
		return nil, errors.New("controller assignments require registration authorities, a repository, plan authority, and cursor keys")
	}
	enabled := *s
	enabled.assignments = &assignments{repo: repo, plans: plans, cursors: cursors}
	return &enabled, nil
}

func (s *Service) AssignmentsEnabled() bool { return s.assignments != nil }

func (s *Service) AssignController(ctx context.Context, request *ioriv1.AssignControllerRequest) (*operation.Operation, error) {
	if !s.AssignmentsEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, request.GetEnvironmentId(), assignController)
	if err != nil {
		return nil, err
	}
	input := request.GetInput()
	if input == nil || !kanameIDPattern.MatchString(input.GetControllerSubjectId()) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/controllerSubjectId", "FORMAT", "invalid controller subject ID")
	}
	if input.ExpectedGeneration == nil {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/expectedGeneration", "REQUIRED", "provide the expected assignment generation")
	}
	expected := input.GetExpectedGeneration()
	if expected < 0 {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/expectedGeneration", "RANGE", "use a nonnegative assignment generation")
	}
	revision := input.GetExpectedSpecRevision()
	if input.ExpectedSpecRevision != nil && revision <= 0 {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/expectedSpecRevision", "RANGE", "use a positive specification revision")
	}
	if err := s.chargeRequest(ctx, caller, address, true); err != nil {
		return nil, err
	}
	subject := input.GetControllerSubjectId()
	kind, _, _ := strings.Cut(caller.actor.SubjectID, ":")
	// Keep unpinned receipts replayable. A changed or removed precondition
	// describes a different request, even if it would produce the same plan.
	payload := "iori/assign-controller/v1\x00" + strconv.FormatInt(expected, 10) + "\x00" + subject
	if revision > 0 {
		payload += "\x00" + strconv.FormatInt(revision, 10)
	}
	fingerprint := sha256.Sum256([]byte(payload))
	intent := store.Receipt{
		Key: caller.idempotencyKey, Address: address, SubjectID: caller.actor.SubjectID, SubjectKind: kind, ClientID: caller.actor.ClientID,
		OwnerAccountID: caller.ownerAccount(address.AccountID), RPC: store.AssignControllerRPC,
		RequestHash: fingerprint[:], RuleVersion: assignmentRuleVersion,
	}
	existing, outcomeErr := s.findAssignmentReceipt(ctx, intent)
	var mutation store.AssignmentRequest
	if outcomeErr == nil && existing == nil {
		mutation, outcomeErr = s.prepareAssignment(ctx, intent, caller, subject, expected, revision)
		if outcomeErr != nil {
			// A concurrent request may have committed after the first read.
			receipt, lookupErr := s.findAssignmentReceipt(ctx, intent)
			if receipt != nil || lookupErr != nil {
				existing, outcomeErr = receipt, lookupErr
			}
		}
	}

	// Check the original credential after the planner, receipt lookup and
	// registration. A conflict or a replay also discloses assignment state.
	if err := s.recheckPlannedEnvironment(ctx, caller, address, assignController, readEnvironment); err != nil {
		return nil, err
	}
	if outcomeErr != nil {
		return nil, outcomeErr
	}
	if existing != nil {
		return operationMessage(existing)
	}
	receipt, err := s.assignments.repo.RequestAssignment(ctx, mutation)
	if err != nil {
		return nil, assignmentError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) findAssignmentReceipt(ctx context.Context, intent store.Receipt) (*store.Receipt, error) {
	receipt, err := s.assignments.repo.FindAssignmentReceipt(ctx, intent.Address, intent.SubjectID, intent.Key, intent.OwnerAccountID)
	if err != nil {
		return nil, assignmentError(err)
	}
	if receipt == nil {
		return nil, nil
	}
	if receipt.Address != intent.Address || receipt.SubjectID != intent.SubjectID || receipt.OwnerAccountID != intent.OwnerAccountID || receipt.RPC != intent.RPC {
		return nil, apierror.Dependency()
	}
	if receipt.RuleVersion != intent.RuleVersion || !bytes.Equal(receipt.RequestHash, intent.RequestHash) {
		return nil, assignmentError(store.ErrIdempotencyConflict)
	}
	return receipt, nil
}

func (s *Service) prepareAssignment(ctx context.Context, intent store.Receipt, caller attempt, subject string, expected, revision int64) (store.AssignmentRequest, error) {
	state, err := s.assignments.repo.ReadAssignment(ctx, intent.Address)
	if err != nil {
		return store.AssignmentRequest{}, assignmentError(err)
	}
	if state.Address != intent.Address {
		return store.AssignmentRequest{}, apierror.Dependency()
	}
	var generation int64
	if state.Latest != nil {
		generation = state.Latest.Generation
	}
	if expected != generation {
		return store.AssignmentRequest{}, assignmentError(store.ErrAssignmentConflict)
	}
	if generation == math.MaxInt64 {
		return store.AssignmentRequest{}, assignmentError(store.ErrAssignmentLimit)
	}
	query := assignmentPlanQuery(state, subject, generation+1, "")
	if revision > 0 && query.Revision != revision {
		return store.AssignmentRequest{}, assignmentError(store.ErrAssignmentConflict)
	}
	plan, err := s.assignmentPlan(ctx, query)
	if err != nil {
		return store.AssignmentRequest{}, err
	}
	targets, digest, ok := store.CanonicalFenceTargets(plan.Targets)
	if !ok || plan.Outdated {
		return store.AssignmentRequest{}, apierror.Dependency()
	}
	jobPlacement := plan.InitialJobComponent != ""
	if plan.ControllerHomeAccountID != "" {
		if !(plan.InitialWorkloadPlacement || jobPlacement) || !kanameIDPattern.MatchString(plan.ControllerHomeAccountID) ||
			plan.ControllerHomeAccountID == intent.Address.AccountID {
			return store.AssignmentRequest{}, apierror.Dependency()
		}
		if err := s.checkCanonicalControllerProject(ctx, intent.Address); err != nil {
			return store.AssignmentRequest{}, err
		}
	}
	if plan.InitialWorkloadPlacement {
		if generation != 0 || query.Revision != 0 || len(targets) != 1 || targets[0].Kind != "workloads" {
			return store.AssignmentRequest{}, apierror.Dependency()
		}
	}
	var specDigest string
	if jobPlacement {
		if plan.InitialWorkloadPlacement || generation != 0 || plan.ControllerHomeAccountID == "" ||
			len(targets) != 1 || targets[0].Kind != "jobs" || store.InitialJobComponent(query.Current) != plan.InitialJobComponent ||
			len(query.RouteRetirements) != 0 || len(query.WorkloadRetirements) != 0 || query.MoreWorkloadRetirements {
			return store.AssignmentRequest{}, apierror.Dependency()
		}
		specDigest = query.Current.Digest
	}
	if plan.InitialWorkloadPlacement || jobPlacement {
		checker, ok := s.authority.(controllerTargetChecker)
		if !ok {
			return store.AssignmentRequest{}, apierror.Dependency()
		}
		allowed, err := checker.CheckControllerTarget(ctx, caller.actor, subject, intent.Address.ProjectID, intent.Address.EnvironmentID)
		if err != nil {
			return store.AssignmentRequest{}, authorityErrorFrom(err, apierror.SourceKaname)
		}
		if !allowed {
			return store.AssignmentRequest{}, apierror.Forbidden()
		}
	}
	intent.ID = ids.NewID("ior")
	return store.AssignmentRequest{
		Receipt: intent, RequestID: caller.requestID, ControllerSubjectID: subject, ExpectedGeneration: expected,
		ExpectedRevision: query.Revision, Targets: targets, TargetsDigest: digest, InitialWorkloadPlacement: plan.InitialWorkloadPlacement,
		InitialJobComponent: plan.InitialJobComponent, ExpectedSpecDigest: specDigest, ControllerHomeAccountID: plan.ControllerHomeAccountID,
	}, nil
}

func (s *Service) GetControllerAssignment(ctx context.Context, request *ioriv1.GetControllerAssignmentRequest) (*ioriv1.AssignmentView, error) {
	if !s.AssignmentsEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, request.GetEnvironmentId(), readAssignment)
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return nil, err
	}
	state, err := s.assignments.repo.ReadAssignment(ctx, address)
	if err != nil {
		return nil, assignmentError(err)
	}
	if state.Address != address {
		return nil, apierror.Dependency()
	}
	view, planErr := s.assignmentView(ctx, state)
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readAssignment, readEnvironment); err != nil {
		return nil, err
	}
	if planErr == nil {
		current, err := s.assignments.repo.ReadAssignment(ctx, address)
		if err != nil {
			return nil, assignmentError(err)
		}
		if !sameAssignmentPlanBasis(state, current) {
			return nil, apierror.Dependency()
		}
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	return view, planErr
}

func (s *Service) recheckPlannedEnvironment(ctx context.Context, caller attempt, address store.Address, relation, visible string) error {
	if ctx.Err() != nil {
		return apierror.Dependency()
	}
	current, err := s.confirmedReadEnvironment(ctx, address.EnvironmentID)
	if err != nil {
		return err
	}
	if current != address {
		return apierror.NotFound()
	}
	return s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, relation, visible)
}

func (s *Service) assignmentView(ctx context.Context, state store.AssignmentState) (*ioriv1.AssignmentView, error) {
	view := &ioriv1.AssignmentView{
		Address: &ioriv1.EnvironmentAddress{
			AccountId: state.Address.AccountID, ProjectId: state.Address.ProjectID,
			ApplicationId: state.Address.ApplicationID, EnvironmentId: state.Address.EnvironmentID,
		},
		State: "not_requested", LastGeneration: proto.Int64(0),
	}
	latest := state.Latest
	if latest == nil {
		if state.Active != nil {
			return nil, apierror.Dependency()
		}
		return view, nil
	}
	latestEntry, err := assignmentEntry(latest)
	if err != nil {
		return nil, err
	}
	if state.Active != nil {
		view.Active, err = assignmentEntry(state.Active)
		if err != nil || view.Active.ActivatedAt == nil || view.Active.Generation > latestEntry.Generation {
			return nil, apierror.Dependency()
		}
	}
	view.LastGeneration = proto.Int64(latestEntry.Generation)
	view.State = "pending_barrier"
	view.Pending = latestEntry
	if latestEntry.ActivatedAt != nil {
		if !proto.Equal(latestEntry, view.Active) {
			return nil, apierror.Dependency()
		}
		view.State = "active"
		view.Pending = nil
	} else if view.Active.GetGeneration() == latestEntry.Generation {
		return nil, apierror.Dependency()
	}
	planState, err := s.assignmentPlanState(ctx, state)
	if err != nil {
		return nil, err
	}
	view.PlanState = proto.String(planState)
	view.ProtectedTargetsDigest = proto.String(latest.TargetsDigest)
	return view, nil
}

func assignmentEntry(row *store.AssignmentRecord) (*ioriv1.AssignmentEntry, error) {
	at := timestamppb.New(row.RequestedAt)
	if row.Generation <= 0 || !kanameIDPattern.MatchString(row.ControllerSubjectID) || row.RequestedAt.IsZero() || at.CheckValid() != nil {
		return nil, apierror.Dependency()
	}
	entry := &ioriv1.AssignmentEntry{Generation: row.Generation, ControllerSubjectId: row.ControllerSubjectID, RequestedAt: at}
	if row.ActivatedAt != nil {
		entry.ActivatedAt = timestamppb.New(*row.ActivatedAt)
		if row.ActivatedAt.Before(row.RequestedAt) || entry.ActivatedAt.CheckValid() != nil {
			return nil, apierror.Dependency()
		}
	}
	return entry, nil
}

func assignmentRevision(state store.AssignmentState) int64 {
	if state.Current == nil {
		return 0
	}
	return state.Current.Revision
}

func assignmentPlanQuery(state store.AssignmentState, subject string, generation int64, digest string) AssignmentPlanQuery {
	return AssignmentPlanQuery{
		Address: state.Address, ControllerSubjectID: subject, Generation: generation, Revision: assignmentRevision(state),
		Current: state.Current, Latest: state.Latest, Active: state.Active, PinnedTargetsDigest: digest,
		RouteRetirements: slices.Clone(state.RouteRetirements), WorkloadRetirements: slices.Clone(state.WorkloadRetirements),
		MoreWorkloadRetirements: state.MoreWorkloadRetirements,
	}
}

func (s *Service) assignmentPlan(ctx context.Context, query AssignmentPlanQuery) (AssignmentPlan, error) {
	plan, err := s.assignments.plans.PlanAssignment(ctx, query)
	if err != nil || ctx.Err() != nil || plan.Address != query.Address || plan.ControllerSubjectID != query.ControllerSubjectID ||
		plan.Generation != query.Generation || plan.Revision != query.Revision {
		return AssignmentPlan{}, apierror.Dependency()
	}
	return plan, nil
}

func (s *Service) assignmentPlanState(ctx context.Context, state store.AssignmentState) (string, error) {
	latest := state.Latest
	if latest == nil {
		return "", apierror.Dependency()
	}
	pinned, digest, ok := store.CanonicalFenceTargets(latest.Targets)
	if !ok || digest != latest.TargetsDigest || !slices.Equal(pinned, latest.Targets) {
		return "", apierror.Dependency()
	}
	plan, err := s.assignmentPlan(ctx, assignmentPlanQuery(state, latest.ControllerSubjectID, latest.Generation, digest))
	if err != nil {
		return "", err
	}
	required, ok := store.SortedFenceTargets(plan.Targets)
	if !ok {
		return "", apierror.Dependency()
	}
	if plan.Outdated || plan.ControllerHomeAccountID != latest.ControllerHomeAccountID || plan.InitialJobComponent != latest.InitialJobComponent {
		return "outdated", nil
	}
	for _, target := range required {
		if _, ok := slices.BinarySearchFunc(pinned, target, store.CompareFenceTargets); !ok {
			return "outdated", nil
		}
	}
	return "usable", nil
}

func assignmentError(err error) error {
	switch {
	case errors.Is(err, store.ErrAssignmentConflict), errors.Is(err, store.ErrRevisionConflict):
		return apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "environment assignment base changed", "reread_target", false)
	case errors.Is(err, store.ErrAssignmentLimit):
		return apierror.Detail(codes.ResourceExhausted, "RESOURCE_LIMIT", "controller assignment limit reached", "contact_operator", false)
	case errors.Is(err, store.ErrIdempotencyConflict):
		return apierror.Detail(codes.Aborted, "IDEMPOTENCY_CONFLICT", "idempotency key refers to another request", "use_new_key", false)
	default:
		return storageError(err)
	}
}
