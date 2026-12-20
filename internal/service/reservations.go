// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const reservationRuleVersion int64 = 1

var (
	kanameIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	applicationIDPattern = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	resourceNamePattern  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ReservationRepository stores metadata and reserves resources and their receipts atomically.
type ReservationRepository interface {
	GetApplication(context.Context, string) (store.Application, error)
	ReserveApplication(context.Context, store.ReservationRequest) (*store.Receipt, error)
	ReserveEnvironment(context.Context, store.ReservationRequest) (*store.Receipt, error)
	DeleteEnvironmentReservation(context.Context, store.ReservationRequest) (*store.Receipt, error)
}

// ProjectReference is the canonical address of a Kaname Project.
type ProjectReference struct {
	AccountID string
	ProjectID string
}

// ReservationAuthority supplies fresh facts about the original Kaname Project
// and the exact registration of a confirmed Application and its parents.
type ReservationAuthority interface {
	ResolveProject(context.Context, string) (ProjectReference, bool, error)
	ApplicationConfirmed(context.Context, store.Address) (bool, error)
}

type reservations struct {
	repo      ReservationRepository
	authority ReservationAuthority
}

// WithReservations builds a service with its reservation dependencies at startup.
func (s *Service) WithReservations(repo ReservationRepository, authority ReservationAuthority) (*Service, error) {
	if repo == nil || authority == nil {
		return nil, errors.New("resource reservations require their repository and registration authority")
	}
	enabled := *s
	enabled.reservations = &reservations{repo: repo, authority: authority}
	return &enabled, nil
}

type Applications struct {
	ioriv1.UnimplementedApplicationServiceServer
	service *Service
}

func (s *Service) Applications() *Applications {
	if s.reservations == nil {
		return nil
	}
	return &Applications{service: s}
}

func (a *Applications) Create(ctx context.Context, request *ioriv1.CreateApplicationRequest) (*operation.Operation, error) {
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	s := a.service
	project, err := s.authorizedProjectReservation(ctx, caller, request.GetProjectId(), "viewer")
	if err != nil {
		return nil, err
	}
	appID, environmentID := ids.NewHyphenID("iap"), ids.NewHyphenID("ien")
	if err := validateReservationRecovery(caller, request.RecoveryProfile); err != nil {
		return nil, err
	}
	name, err := reservationName(request.Name, appID, "/name")
	if err != nil {
		return nil, err
	}
	environmentName, err := reservationName(request.InitialEnvironmentName, environmentID, "/initialEnvironmentName")
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, store.Address{AccountID: project.AccountID, ProjectID: project.ProjectID}, true); err != nil {
		return nil, err
	}
	mutation := newReservation(caller, store.Address{
		AccountID: project.AccountID, ProjectID: project.ProjectID,
		ApplicationID: appID, EnvironmentID: environmentID,
	}, request.Name, request.InitialEnvironmentName)
	mutation.ApplicationName, mutation.EnvironmentName = name, environmentName
	mutation.RecoveryProfile = request.GetRecoveryProfile()
	receipt, err := s.reservations.repo.ReserveApplication(ctx, mutation)
	if err != nil {
		return nil, reservationError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) Create(ctx context.Context, request *ioriv1.CreateEnvironmentRequest) (*operation.Operation, error) {
	if s.reservations == nil {
		return s.UnimplementedEnvironmentServiceServer.Create(ctx, request)
	}
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	address, err := s.authorizedEnvironmentReservation(ctx, caller, request.GetApplicationId(), "v_readapplication")
	if err != nil {
		return nil, err
	}
	address.EnvironmentID = ids.NewHyphenID("ien")
	if err := validateReservationRecovery(caller, request.RecoveryProfile); err != nil {
		return nil, err
	}
	name, err := reservationName(request.Name, address.EnvironmentID, "/name")
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, address, true); err != nil {
		return nil, err
	}
	mutation := newReservation(caller, address, request.Name)
	mutation.EnvironmentName = name
	mutation.RecoveryProfile = request.GetRecoveryProfile()
	receipt, err := s.reservations.repo.ReserveEnvironment(ctx, mutation)
	if err != nil {
		return nil, reservationError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) authorizedProjectReservation(ctx context.Context, caller attempt, id, visibleRelation string) (ProjectReference, error) {
	if !kanameIDPattern.MatchString(id) {
		return ProjectReference{}, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/projectId", "FORMAT", "invalid project ID")
	}
	decision := s.checkAccess(ctx, caller, "project:"+id, "editor", visibleRelation)
	if decision != nil && status.Code(decision) != codes.PermissionDenied {
		return ProjectReference{}, decision
	}
	project, found, err := s.reservations.authority.ResolveProject(ctx, id)
	if err != nil {
		return ProjectReference{}, authorityError(err)
	}
	if !found {
		return ProjectReference{}, apierror.NotFound()
	}
	if project.ProjectID != id || !kanameIDPattern.MatchString(project.AccountID) {
		return ProjectReference{}, apierror.Dependency()
	}
	return project, decision
}

func (s *Service) authorizedEnvironmentReservation(ctx context.Context, caller attempt, id, visibleRelation string) (store.Address, error) {
	if !applicationIDPattern.MatchString(id) {
		return store.Address{}, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/applicationId", "FORMAT", "invalid application ID")
	}
	decision := s.checkAccess(ctx, caller, "iori_application:"+id, "v_reserveenvironment", visibleRelation)
	if decision != nil && status.Code(decision) != codes.PermissionDenied {
		return store.Address{}, decision
	}
	app, err := s.reservations.repo.GetApplication(ctx, id)
	if err != nil {
		return store.Address{}, storageError(err)
	}
	if !app.Confirmed || app.Address.ApplicationID != id {
		return store.Address{}, apierror.NotFound()
	}
	confirmed, err := s.reservations.authority.ApplicationConfirmed(ctx, app.Address)
	if err != nil {
		return store.Address{}, authorityError(err)
	}
	if !confirmed {
		return store.Address{}, apierror.NotFound()
	}
	return app.Address, decision
}

func reservationName(name *string, id, field string) (string, error) {
	if name == nil || *name == "" {
		return id, nil
	}
	if !resourceNamePattern.MatchString(*name) {
		return "", apierror.Field(codes.InvalidArgument, "BAD_REQUEST", field, "FORMAT", "use a valid resource name")
	}
	return *name, nil
}

func newReservation(caller attempt, address store.Address, names ...*string) store.ReservationRequest {
	// The NUL delimiter is outside the allowed name alphabet. An omitted name
	// contributes an empty segment independent of an ID proposed for this attempt.
	hash := sha256.New()
	for _, name := range names {
		if name != nil {
			_, _ = hash.Write([]byte(*name))
		}
		_, _ = hash.Write([]byte{0})
	}
	kind, _, _ := strings.Cut(caller.actor.SubjectID, ":")
	return store.ReservationRequest{
		Address: address, SubjectID: caller.actor.SubjectID, SubjectKind: kind, ClientID: caller.actor.ClientID,
		OwnerAccountID: caller.ownerAccount(address.AccountID),
		Key:            caller.idempotencyKey, OperationID: ids.NewID("ior"), RequestID: caller.requestID,
		RequestHash: hash.Sum(nil), RuleVersion: reservationRuleVersion,
	}
}

func reservationError(err error) error {
	switch {
	case errors.Is(err, store.ErrNameConflict):
		return apierror.Detail(codes.AlreadyExists, "NAME_CONFLICT", "resource name is already in use", "fix_input", false)
	case errors.Is(err, store.ErrResourceLimit):
		return apierror.Detail(codes.ResourceExhausted, "RESOURCE_LIMIT", "resource limit reached", "contact_operator", false)
	case errors.Is(err, store.ErrIdempotencyConflict):
		return apierror.Detail(codes.Aborted, "IDEMPOTENCY_CONFLICT", "idempotency key refers to another request", "use_new_key", false)
	default:
		return storageError(err)
	}
}
