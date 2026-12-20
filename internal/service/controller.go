// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	privateControllerAudience = "private"
	readControllerTarget      = "v_readcontrollertarget"
	controllerListParallelism = 8
)

// ManagedIssuerLookup reads an observation bound to the exact assignment
// already authorized by GetTarget. It cannot initiate issuer work.
type ManagedIssuerLookup func(context.Context, store.AssignmentState) (*ioriv1.ManagedHTTPSIssuerStatus, error)

func (s *Service) WithManagedIssuerLookup(lookup ManagedIssuerLookup) *Service {
	enabled := *s
	enabled.managedIssuer = lookup
	return &enabled
}

// Controller serves assignment reads on the private controller listener.
type Controller struct {
	ioriv1.UnimplementedInternalControllerServiceServer
	service *Service
}

// Controller uses the access authority that authenticated the
// private attempt. Kaname binds the verified actor to that authority instance.
func (s *Service) Controller(authority access.Authority) *Controller {
	if !s.AssignmentsEnabled() || authority == nil {
		return nil
	}
	private := *s
	private.authority = authority
	return &Controller{service: &private}
}

func privateControllerAttempt(ctx context.Context) (attempt, string, error) {
	caller, ok := ctx.Value(attemptKey{}).(attempt)
	if !ok || caller.actor.SubjectID == "" || caller.actor.ClientID == "" {
		return attempt{}, "", apierror.Authentication()
	}
	if caller.surface != privateControllerAudience {
		return attempt{}, "", apierror.NotFound()
	}
	subject, serviceAccount := strings.CutPrefix(caller.actor.SubjectID, "service_account:")
	if !serviceAccount || !kanameIDPattern.MatchString(subject) {
		return attempt{}, "", apierror.Authentication()
	}
	return caller, subject, nil
}

func (c *Controller) ListTargets(ctx context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	caller, subject, err := privateControllerAttempt(ctx)
	if err != nil {
		return nil, err
	}
	id := request.GetProjectId()
	if !kanameIDPattern.MatchString(id) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/projectId", "FORMAT", "invalid project ID")
	}
	page, err := parseCatalogPage(request.GetPageSize(), nil, request.PageToken)
	if err != nil {
		return nil, err
	}
	s := c.service
	if err := s.checkControllerProject(ctx, caller, id); err != nil {
		return nil, err
	}
	project, err := s.resolveCatalogProject(ctx, id)
	if err != nil {
		return nil, err
	}
	parent := store.Address{AccountID: project.AccountID, ProjectID: project.ProjectID}
	scope := newCursorScope(caller, ioriv1.InternalControllerService_ListTargets_FullMethodName, parent, "")
	scope.Order = "environment_id:asc"
	position, err := s.assignments.cursors.open(page.token, scope)
	if err != nil {
		return nil, err
	}
	var after string
	if position != nil {
		if !position.CreatedAt.IsZero() || !environmentIDPattern.MatchString(position.ID) {
			return nil, invalidCursor()
		}
		after = position.ID
	}
	if s.requestQuota != nil {
		if err := s.checkControllerProject(ctx, caller, parent.ProjectID); err != nil {
			return nil, err
		}
	}
	if err := s.chargeRequest(ctx, caller, parent, false); err != nil {
		return nil, err
	}
	candidates, err := s.listControllerCandidates(ctx, parent, subject)
	if err != nil {
		return nil, err
	}
	allowed, err := c.admitTargetCandidates(ctx, caller, subject, after, candidates)
	if err != nil {
		return nil, err
	}
	response := &ioriv1.ListTargetsResponse{}
	// Permissions apply to the canonical Environment independently of generation.
	// Reread ownership after the checks and retry the page if a new candidate
	// changes its membership before we have checked that candidate.
	current, err := s.listControllerCandidates(ctx, parent, subject)
	if err != nil {
		return nil, err
	}
	for _, state := range current {
		if state.Address.EnvironmentID <= after {
			continue
		}
		record, mode := currentControllerAssignment(state, subject)
		if !caller.mayUseControllerAssignment(state.Address, record) {
			continue
		}
		admitted, checked := allowed[state.Address]
		if !checked {
			return nil, apierror.Dependency()
		}
		if !admitted {
			continue
		}
		if len(response.Targets) == page.size {
			last := response.Targets[len(response.Targets)-1].GetAddress().GetEnvironmentId()
			token := s.assignments.cursors.seal(scope, pagetoken.Cursor{ID: last})
			if token == "" {
				return nil, apierror.Dependency()
			}
			response.NextPageToken = &token
			break
		}
		response.Targets = append(response.Targets, controllerTargetSummary(state, record, mode))
	}
	if err := s.checkControllerProject(ctx, caller, parent.ProjectID); err != nil {
		return nil, err
	}
	return response, nil
}

func (s *Service) checkControllerProject(ctx context.Context, caller attempt, projectID string) error {
	return s.checkAccess(ctx, caller, "project:"+projectID, "v_get", "")
}

func (s *Service) checkCanonicalControllerProject(ctx context.Context, address store.Address) error {
	project, err := s.resolveCatalogProject(ctx, address.ProjectID)
	if err != nil {
		return err
	}
	if project.AccountID != address.AccountID {
		return apierror.NotFound()
	}
	return nil
}

func (s *Service) checkControllerReportScope(ctx context.Context, caller attempt, address store.Address) error {
	if err := s.checkControllerProject(ctx, caller, address.ProjectID); err != nil {
		return err
	}
	if caller.actor.AccountID == address.AccountID {
		return nil
	}
	state, err := s.assignments.repo.ReadAssignment(ctx, address)
	if err != nil {
		return storageError(err)
	}
	if state.Address != address {
		return apierror.NotFound()
	}
	if !caller.actor.InstallationController && (state.Latest == nil || state.Latest.ControllerHomeAccountID == "") {
		return nil
	}
	if !caller.mayUseControllerAssignment(address, state.Latest) ||
		caller.actor.SubjectID != "service_account:"+state.Latest.ControllerSubjectID {
		return apierror.NotFound()
	}
	return s.checkCanonicalControllerProject(ctx, address)
}

func (s *Service) authorizedReportAddress(ctx context.Context, caller attempt, id, relation string) (store.Address, error) {
	env, err := s.authorizedEnvironment(ctx, caller, id, relation, false)
	if err != nil {
		return store.Address{}, err
	}
	address := env.Address
	if address.EnvironmentID != id || !validApplicationAddress(applicationAddress(address), address.ApplicationID) {
		return store.Address{}, apierror.NotFound()
	}
	if err := s.checkControllerReportScope(ctx, caller, address); err != nil {
		return store.Address{}, err
	}
	return address, nil
}

func (s *Service) checkControllerReportAccess(ctx context.Context, caller attempt, address store.Address, relation string) error {
	if err := s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, relation, ""); err != nil {
		return err
	}
	return s.checkControllerReportScope(ctx, caller, address)
}

func (s *Service) recheckControllerReport(ctx context.Context, caller attempt, address store.Address, relation string) error {
	if err := s.recheckPlannedEnvironment(ctx, caller, address, relation, ""); err != nil {
		return err
	}
	return s.checkControllerReportScope(ctx, caller, address)
}

func (s *Service) listControllerCandidates(ctx context.Context, parent store.Address, subject string) ([]store.AssignmentState, error) {
	return readControllerCandidates(ctx, parent, subject, s.assignments.repo.ListControllerTargets)
}

func readControllerCandidates(ctx context.Context, parent store.Address, subject string,
	read func(context.Context, store.Address, string) ([]store.AssignmentState, error),
) ([]store.AssignmentState, error) {
	states, err := read(ctx, parent, subject)
	if err != nil {
		return nil, storageError(err)
	}
	if ctx.Err() != nil || len(states) > store.MaxControllerTargets {
		return nil, apierror.Dependency()
	}
	var previous string
	for _, state := range states {
		address := state.Address
		if address.AccountID != parent.AccountID || address.ProjectID != parent.ProjectID ||
			(parent.ApplicationID != "" && address.ApplicationID != parent.ApplicationID) ||
			address.EnvironmentID <= previous || !environmentIDPattern.MatchString(address.EnvironmentID) ||
			!validApplicationAddress(applicationAddress(address), address.ApplicationID) {
			return nil, apierror.Dependency()
		}
		previous = address.EnvironmentID
	}
	return states, nil
}

func (c *Controller) admitTargetCandidates(ctx context.Context, caller attempt, subject, after string, candidates []store.AssignmentState) (map[store.Address]bool, error) {
	checks, checkCtx := errgroup.WithContext(ctx)
	checks.SetLimit(controllerListParallelism)
	type admission struct {
		checked, allowed bool
	}
	results := make([]admission, len(candidates))
	for i, state := range candidates {
		record, _ := currentControllerAssignment(state, subject)
		if state.Address.EnvironmentID <= after || !caller.mayUseControllerAssignment(state.Address, record) {
			continue
		}
		checks.Go(func() error {
			if checkCtx.Err() != nil {
				return apierror.Dependency()
			}
			s := c.service
			permitted, err := s.catalogPermission(checkCtx, caller, "iori_environment:"+state.Address.EnvironmentID, readControllerTarget)
			if err != nil {
				return err
			}
			results[i].checked = true
			if !permitted {
				return nil
			}
			registered, err := s.registration.Confirmed(checkCtx, state.Address)
			if err != nil {
				return authorityError(err)
			}
			results[i].allowed = registered
			return nil
		})
	}
	if err := checks.Wait(); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	authorized := make(map[store.Address]bool, len(candidates))
	for i, result := range results {
		if result.checked {
			authorized[candidates[i].Address] = result.allowed
		}
	}
	return authorized, nil
}

func (c *Controller) GetTarget(ctx context.Context, request *ioriv1.GetTargetRequest) (*ioriv1.ControllerTarget, error) {
	caller, subject, err := privateControllerAttempt(ctx)
	if err != nil {
		return nil, err
	}
	id := request.GetEnvironmentId()
	if !environmentIDPattern.MatchString(id) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	s := c.service
	state, mode, err := s.loadControllerTargetRead(ctx, caller, subject, id)
	if err != nil {
		return nil, err
	}
	address := state.Address
	if s.requestQuota != nil {
		if err := s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, readControllerTarget, ""); err != nil {
			return nil, err
		}
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return nil, err
	}
	identity, err := s.controllerWorkloadIdentity(ctx, state, mode)
	if err != nil {
		return nil, err
	}
	var issuer *ioriv1.ManagedHTTPSIssuerStatus
	if s.managedIssuer != nil && identity != nil && mode == "active" && state.Current != nil {
		issuer, err = s.managedIssuer(ctx, state)
		if err != nil || ctx.Err() != nil {
			return nil, apierror.Dependency()
		}
	}
	current, planState, err := s.recheckControllerTarget(ctx, caller, subject, state, mode, readCurrentTarget)
	if err != nil {
		return nil, err
	}
	target, err := controllerTargetMessage(current, current.Latest, mode, planState)
	if err != nil {
		return nil, err
	}
	if planState == "usable" && identity != nil && identity.GetExpiresAt().AsTime().After(time.Now()) {
		target.LiveWorkloadIdentity = identity
		if issuer != nil && issuer.GetClusterId() == identity.GetClusterId() &&
			issuer.GetGeneration() == target.GetTarget().GetGeneration() && issuer.GetRevision() == target.GetCurrent().GetRevision() &&
			issuer.GetSpecDigest() == target.GetCurrent().GetSpecDigest() && issuer.GetProtectedTargetsDigest() == target.GetProtectedTargetsDigest() {
			target.ManagedHttpsIssuer = issuer
		}
	}
	return target, nil
}

func (s *Service) loadControllerTargetRead(ctx context.Context, caller attempt, subject, id string) (store.AssignmentState, string, error) {
	if err := s.checkAccess(ctx, caller, "iori_environment:"+id, readControllerTarget, ""); err != nil {
		return store.AssignmentState{}, "", err
	}
	env, err := s.repo.GetEnvironment(ctx, id)
	if err != nil {
		return store.AssignmentState{}, "", storageError(err)
	}
	address := env.Address
	if !env.Confirmed || address.EnvironmentID != id || !validApplicationAddress(applicationAddress(address), address.ApplicationID) {
		return store.AssignmentState{}, "", apierror.NotFound()
	}
	return s.readRegisteredControllerAssignment(ctx, caller, subject, address)
}

func (s *Service) readRegisteredControllerAssignment(ctx context.Context, caller attempt, subject string, address store.Address) (store.AssignmentState, string, error) {
	state, err := s.assignments.repo.ReadAssignment(ctx, address)
	if err != nil {
		return store.AssignmentState{}, "", storageError(err)
	}
	record, mode := currentControllerAssignment(state, subject)
	if state.Address != address || !caller.mayUseControllerAssignment(address, record) {
		return store.AssignmentState{}, "", apierror.NotFound()
	}
	if err := s.checkControllerProject(ctx, caller, address.ProjectID); err != nil {
		return store.AssignmentState{}, "", err
	}
	if record.ControllerHomeAccountID != "" {
		if err := s.checkCanonicalControllerProject(ctx, address); err != nil {
			return store.AssignmentState{}, "", err
		}
	}
	if err := s.requireControllerTargetRegistration(ctx, address); err != nil {
		return store.AssignmentState{}, "", err
	}
	return state, mode, nil
}

func (s *Service) requireControllerTargetRegistration(ctx context.Context, address store.Address) error {
	registered, err := s.registration.Confirmed(ctx, address)
	if err != nil {
		return authorityError(err)
	}
	if !registered {
		return apierror.NotFound()
	}
	return nil
}

type controllerReadPurpose uint8

const (
	confirmPinnedTarget controllerReadPurpose = iota
	readCurrentTarget
)

func (s *Service) recheckControllerTarget(ctx context.Context, caller attempt, subject string,
	state store.AssignmentState, mode string, purpose controllerReadPurpose,
) (store.AssignmentState, string, error) {
	address := state.Address
	planState, planErr := s.assignmentPlanState(ctx, state)
	if ctx.Err() != nil {
		return store.AssignmentState{}, "", apierror.Dependency()
	}
	// The opening read resolved the exact address. The trailing ReadAssignment
	// confirms its Environment and Application in the same WAL-confirmed snapshot
	// as the assignment, after the fresh registration and permission checks.
	if err := s.requireControllerTargetRegistration(ctx, address); err != nil {
		return store.AssignmentState{}, "", err
	}
	if err := s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, readControllerTarget, ""); err != nil {
		return store.AssignmentState{}, "", err
	}
	if err := s.checkControllerProject(ctx, caller, address.ProjectID); err != nil {
		return store.AssignmentState{}, "", err
	}
	if planErr != nil {
		return store.AssignmentState{}, "", planErr
	}
	current, err := s.assignments.repo.ReadAssignment(ctx, address)
	if err != nil {
		return store.AssignmentState{}, "", storageError(err)
	}
	if ctx.Err() != nil {
		return store.AssignmentState{}, "", apierror.Dependency()
	}
	latest, latestMode := currentControllerAssignment(current, subject)
	if current.Address != address || !caller.mayUseControllerAssignment(address, latest) {
		return store.AssignmentState{}, "", apierror.NotFound()
	}
	if latestMode != mode || !sameAssignmentPlacement(state, current) || !state.TrustedBuild.Equal(current.TrustedBuild) {
		return store.AssignmentState{}, "", apierror.Dependency()
	}
	if before, after := assignmentRevision(state), assignmentRevision(current); before != after {
		// Both authorized reads succeeded, but the plan belongs to the old
		// revision. Only an ordinary read can ask discovery to start over.
		// A scoped observation is bound to its original signed opening.
		if purpose == readCurrentTarget && mode == "active" && planState == "usable" &&
			before > 0 && after > before && sameStatusAssignment(state.Active, state.Latest) {
			return store.AssignmentState{}, "", assignmentError(store.ErrRevisionConflict)
		}
		return store.AssignmentState{}, "", apierror.Dependency()
	}
	return current, planState, nil
}

func (a attempt) mayUseControllerAssignment(address store.Address, record *store.AssignmentRecord) bool {
	if record == nil {
		return false
	}
	if record.ControllerHomeAccountID != "" {
		return a.actor.InstallationController && a.actor.AccountID == record.ControllerHomeAccountID
	}
	return !a.actor.InstallationController || address.AccountID == a.actor.AccountID
}

func currentControllerAssignment(state store.AssignmentState, subject string) (*store.AssignmentRecord, string) {
	latest := state.Latest
	if latest == nil || latest.Generation < 1 || latest.ControllerSubjectID != subject {
		return nil, ""
	}
	if latest.ActivatedAt == nil {
		return latest, "pending_barrier"
	}
	if state.Active == nil || state.Active.Generation != latest.Generation || state.Active.ControllerSubjectID != subject {
		return nil, ""
	}
	return latest, "active"
}

func controllerTargetSummary(state store.AssignmentState, record *store.AssignmentRecord, mode string) *ioriv1.ControllerTargetSummary {
	address := state.Address
	result := &ioriv1.ControllerTargetSummary{
		Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID,
			ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
		},
		Generation: record.Generation,
		Mode:       mode,
	}
	if state.Current != nil {
		result.Revision = proto.Int64(state.Current.Revision)
	}
	return result
}

func controllerTargetMessage(state store.AssignmentState, record *store.AssignmentRecord, mode, planState string) (*ioriv1.ControllerTarget, error) {
	if len(state.RouteRetirements) > store.MaxRouteRetirements ||
		!store.ValidWorkloadRetirements(state.WorkloadRetirements, state.MoreWorkloadRetirements, assignmentRevision(state)) {
		return nil, apierror.Dependency()
	}
	result := &ioriv1.ControllerTarget{
		Target:                  controllerTargetSummary(state, record, mode),
		PlanState:               planState,
		ProtectedTargetsDigest:  record.TargetsDigest,
		ProtectedTargets:        make([]*ioriv1.FenceTarget, 0, len(record.Targets)),
		MoreWorkloadRetirements: state.MoreWorkloadRetirements,
	}
	if policy := state.TrustedBuild; policy.Mode != "" {
		result.TrustedBuildState = &ioriv1.TrustedBuildState{
			PolicyId: policy.Policy.ID, PolicyRevision: policy.Policy.Revision, Generation: policy.Generation,
			PolicyDigest: policy.Digest, Mode: policy.Mode, AssignmentGeneration: record.Generation,
			RequiredPlatforms: slices.Clone(policy.RequiredPlatforms), TransitionOpen: proto.Bool(policy.TransitionOpen),
		}
		if transition := policy.Transition; transition != nil {
			toPolicyEpoch := func(epoch store.TrustedBuildPolicyEpoch) *ioriv1.TrustedBuildPolicyEpoch {
				return &ioriv1.TrustedBuildPolicyEpoch{
					PolicyId: epoch.Policy.ID, PolicyRevision: epoch.Policy.Revision,
					PolicyDigest: epoch.Digest, Generation: epoch.Generation,
				}
			}
			result.TrustedBuildState.Transition = &ioriv1.TrustedBuildTransition{
				PreviousPolicy: toPolicyEpoch(transition.PreviousPolicy), NextPolicy: toPolicyEpoch(transition.NextPolicy),
				PredecessorAssignmentGeneration: transition.PreviousAssignmentGeneration,
				SuccessorAssignmentGeneration:   transition.SuccessorGeneration, Revision: transition.Revision,
				ProtectedTargetsDigest: transition.TargetsDigest, ControllerSubjectId: transition.ControllerSubjectID,
				AssignmentOperationId: transition.AssignmentOperationID,
			}
		}
		if mode == "active" && policy.Transition != nil && !policy.TransitionOpen {
			activation := policy.Activation
			if activation == nil || !jwsv1.ValidID(activation.OperationID) || !sha256DigestPattern.MatchString(activation.BundleDigest) ||
				activation.ExpiresEpoch <= 0 {
				return nil, apierror.Dependency()
			}
			expires := timestamppb.New(time.Unix(activation.ExpiresEpoch, 0))
			if expires.CheckValid() != nil {
				return nil, apierror.Dependency()
			}
			result.ActiveTrustedBuildBarrier = &ioriv1.TrustedBuildBarrierActivation{
				OperationId: activation.OperationID, BundleDigest: activation.BundleDigest, ExpiresAt: expires,
			}
		}
	}
	for _, target := range record.Targets {
		result.ProtectedTargets = append(result.ProtectedTargets, &ioriv1.FenceTarget{Kind: target.Kind, TargetId: target.TargetID})
	}
	for _, retirement := range state.RouteRetirements {
		if !kanameIDPattern.MatchString(retirement.RouteID) || !kanameIDPattern.MatchString(retirement.RouteVersion) ||
			retirement.RemovedAtRevision <= 0 || retirement.RemovedAtRevision > assignmentRevision(state) {
			return nil, apierror.Dependency()
		}
		result.RouteRetirements = append(result.RouteRetirements, &ioriv1.RouteRetirement{
			Ref: &ioriv1.ExternalRef{Id: retirement.RouteID, Version: retirement.RouteVersion}, RemovedAtRevision: retirement.RemovedAtRevision,
		})
	}
	for _, retirement := range state.WorkloadRetirements {
		result.WorkloadRetirements = append(result.WorkloadRetirements, &ioriv1.WorkloadRetirement{
			ComponentId: retirement.ComponentID, ComponentKind: retirement.ComponentKind, RemovedAtRevision: retirement.RemovedAtRevision,
		})
	}
	if state.Current != nil {
		var err error
		result.Current, err = snapshotMessage(state.Current)
		if err != nil {
			return nil, apierror.Internal()
		}
	}
	return result, nil
}
