// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"
	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type WorkloadEnrollmentConfig struct {
	ClusterID    string
	Audience     string
	Authenticate func(context.Context, string) (access.Actor, error)
	Verify       func(context.Context, store.WorkloadEnrollment, access.Actor, string) error
	Observe      func(context.Context, store.Receipt, access.Actor, string, WorkloadObservationQuery) (*ioriv1.RegistrationWorkloadObservation, error)
}

type workloadEnrollmentRepository interface {
	FindWorkloadEnrollmentReceipt(context.Context, store.WorkloadEnrollmentRequest) (*store.Receipt, error)
	EnrollWorkloadIdentity(context.Context, store.WorkloadEnrollmentRequest) (*store.Receipt, error)
	ReadWorkloadEnrollment(context.Context, store.Address, string) (*store.WorkloadEnrollment, error)
	ReadCurrentOwnedWorkloadEnrollment(context.Context, store.Address, string, store.Creator) (*store.WorkloadEnrollment, string, error)
	ReadOwnedWorkloadEnrollment(context.Context, store.Address, string, string, store.Creator) (*store.WorkloadEnrollment, error)
}

type workloadEnrollmentService struct {
	config WorkloadEnrollmentConfig
	repo   workloadEnrollmentRepository
}

var ErrWorkloadIssuanceRejected = errors.New("Kaname issuance does not match this workload enrollment")

func (s *Service) WithWorkloadEnrollment(config WorkloadEnrollmentConfig) (*Service, error) {
	repo, ok := s.repo.(workloadEnrollmentRepository)
	if !ok || s.reservations == nil || s.confirmation == nil || !jwsv1.ValidID(config.ClusterID) ||
		!workloaddelivery.ValidSubjectTokenAudience(config.Audience) || config.Authenticate == nil || config.Verify == nil {
		return nil, errors.New("workload enrollment requires native registration, scoped storage and a Kaname issuance verifier")
	}
	enabled := *s
	enabled.workloadEnrollment = &workloadEnrollmentService{config: config, repo: repo}
	return &enabled, nil
}

func (s *Service) WorkloadEnrollmentEnabled() bool { return s.workloadEnrollment != nil }

// A receipt identifies a particular generation. An old receipt must never
// resolve to the replacement workload identity, even for the same creator.
func (s *Service) ownedWorkloadEnrollment(ctx context.Context, caller attempt, app store.Application, operationID string, current bool) (*ioriv1.WorkloadEnrollment, error) {
	if (current && operationID != "") || (!current && !ids.IsValid(operationID, "ior")) {
		return nil, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "invalid workload enrollment operation", "fix_input", false)
	}
	if !s.WorkloadEnrollmentEnabled() || !app.Confirmed || !strings.HasPrefix(caller.actor.SubjectID, "user:") ||
		caller.ownerAccount(app.Address.AccountID) != app.Address.AccountID {
		return nil, apierror.NotFound()
	}
	if caller.actor.Level < acrlevel.Rank("2") {
		return nil, apierror.InsufficientAuthentication()
	}
	row, err := s.authorizeWorkloadEnrollment(ctx, caller, app.Address.ApplicationID)
	if err != nil {
		return nil, err
	}
	if row.Address != app.Address || row.Creator == nil {
		return nil, apierror.NotFound()
	}
	e := s.workloadEnrollment
	var selected *store.WorkloadEnrollment
	if current {
		selected, operationID, err = e.repo.ReadCurrentOwnedWorkloadEnrollment(ctx, app.Address, e.config.ClusterID, *row.Creator)
	} else {
		selected, err = e.repo.ReadOwnedWorkloadEnrollment(ctx, app.Address, e.config.ClusterID, operationID, *row.Creator)
	}
	if err != nil {
		return nil, storageError(err)
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if selected == nil || !selected.NativeSourceVersion.Equal(row.NativeSourceVersion) || !time.Now().Before(selected.ExpiresAt) {
		return nil, apierror.NotFound()
	}
	if selected.Address != app.Address || selected.ClusterID != e.config.ClusterID || selected.Audience != e.config.Audience ||
		!ids.IsValid(selected.ServiceAccountID, "sva") || !ids.IsValid(selected.ClientID, "soc") ||
		!ids.IsValid(operationID, "ior") || !ids.IsValid(selected.ServiceAccountOperationID, "iop") ||
		!ids.IsValid(selected.KanameOperationID, "iop") || selected.KanameOperationID == selected.ServiceAccountOperationID ||
		!registrationversion.Valid(selected.ExpiresAt) {
		return nil, apierror.Dependency()
	}
	return &ioriv1.WorkloadEnrollment{
		ClusterId: selected.ClusterID, ServiceAccountId: selected.ServiceAccountID,
		ServiceAccountOperationId: selected.ServiceAccountOperationID,
		ClientId:                  selected.ClientID, KanameOperationId: selected.KanameOperationID,
		ExpiresAt: timestamppb.New(selected.ExpiresAt), Audience: selected.Audience, OperationId: operationID,
	}, nil
}

type workloadEnrollmentCredentialKey struct{}

// WithWorkloadEnrollmentCredential binds a credential to an enrollment or
// first-workload claim request.
// The original human credential stays in this request and outside its wire body.
func WithWorkloadEnrollmentCredential(ctx context.Context, bearer string) context.Context {
	return context.WithValue(ctx, workloadEnrollmentCredentialKey{}, bearer)
}

func (a *Applications) EnrollWorkloadIdentity(ctx context.Context, request *ioriv1.EnrollWorkloadIdentityRequest) (*operation.Operation, error) {
	s := a.service
	if !s.WorkloadEnrollmentEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	config := s.workloadEnrollment.config
	input := request.GetInput()
	expires := input.GetExpiresAt()
	if !applicationIDPattern.MatchString(request.GetApplicationId()) || input.GetClusterId() != config.ClusterID ||
		!ids.IsValid(input.GetServiceAccountId(), "sva") || !ids.IsValid(input.GetClientId(), "soc") ||
		!ids.IsValid(input.GetServiceAccountOperationId(), "iop") || input.GetServiceAccountOperationId() == input.GetKanameOperationId() ||
		!ids.IsValid(input.GetKanameOperationId(), "iop") || input.GetExpectedClientId() == input.GetClientId() ||
		(input.GetExpectedClientId() != "" && !ids.IsValid(input.GetExpectedClientId(), "soc")) ||
		expires == nil || expires.CheckValid() != nil || !registrationversion.Valid(expires.AsTime()) {
		return nil, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "invalid workload identity enrollment", "fix_input", false)
	}
	bearer, _ := ctx.Value(workloadEnrollmentCredentialKey{}).(string)
	if bearer == "" || !strings.HasPrefix(caller.actor.SubjectID, "user:") {
		return nil, apierror.Authentication()
	}
	registrationActor, err := config.Authenticate(ctx, bearer)
	if errors.Is(err, access.ErrUnauthenticated) || (err == nil && (registrationActor.SubjectID != caller.actor.SubjectID ||
		registrationActor.Level < acrlevel.Rank("2") || registrationActor.ExpiresAt.IsZero())) {
		return nil, apierror.Authentication()
	}
	if err != nil {
		return nil, apierror.DependencyFor(apierror.SourceKaname, err)
	}
	ctx, cancel := context.WithDeadline(ctx, registrationActor.ExpiresAt)
	defer cancel()
	row, err := s.authorizeWorkloadEnrollment(ctx, caller, request.GetApplicationId())
	if err != nil {
		return nil, err
	}
	if registrationActor.AccountID != "" && registrationActor.AccountID != row.Address.AccountID {
		return nil, apierror.Authentication()
	}
	if err := s.chargeRequest(ctx, caller, row.Address, true); err != nil {
		return nil, err
	}
	mutation := store.WorkloadEnrollmentRequest{
		Enrollment: store.WorkloadEnrollment{Address: row.Address, ClusterID: config.ClusterID,
			ServiceAccountOperationID: input.GetServiceAccountOperationId(),
			ServiceAccountID:          input.GetServiceAccountId(), ClientID: input.GetClientId(), KanameOperationID: input.GetKanameOperationId(),
			Audience: config.Audience, ExpiresAt: expires.AsTime(), NativeSourceVersion: row.NativeSourceVersion},
		ExpectedClientID: input.GetExpectedClientId(), Creator: *row.Creator,
		OwnerAccountID: caller.ownerAccount(row.Address.AccountID), Key: caller.idempotencyKey,
		OperationID: ids.NewID("ior"), RequestID: caller.requestID,
	}
	repo := s.workloadEnrollment.repo
	receipt, err := repo.FindWorkloadEnrollmentReceipt(ctx, mutation)
	if err != nil {
		return nil, workloadEnrollmentError(err)
	}
	if receipt != nil {
		return operationMessage(receipt)
	}
	if err := config.Verify(ctx, mutation.Enrollment, registrationActor, bearer); err != nil {
		if errors.Is(err, access.ErrUnauthenticated) {
			return nil, apierror.Authentication()
		}
		if errors.Is(err, ErrWorkloadIssuanceRejected) {
			return nil, apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/kanameOperationId", "FORMAT", "Kaname issuance does not match this enrollment")
		}
		return nil, apierror.DependencyFor(apierror.SourceKaname, err)
	}
	latest, err := s.authorizeWorkloadEnrollment(ctx, caller, request.GetApplicationId())
	if err != nil {
		return nil, err
	}
	if latest.Address != row.Address || !latest.NativeSourceVersion.Equal(row.NativeSourceVersion) {
		return nil, provisioningIncomplete()
	}
	receipt, err = repo.EnrollWorkloadIdentity(ctx, mutation)
	if err != nil {
		return nil, workloadEnrollmentError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) authorizeWorkloadEnrollment(ctx context.Context, caller attempt, applicationID string) (store.Registration, error) {
	cfg := s.confirmation
	row, err := cfg.repo.GetRegistration(ctx, store.ConfirmApplicationRPC, applicationID)
	if err != nil {
		return store.Registration{}, storageError(err)
	}
	if !validApplicationAddress(row.Address, applicationID) || row.Address.EnvironmentID != "" || !row.Confirmed ||
		!row.ParentConfirmed || !registrationversion.Valid(row.NativeSourceVersion) {
		return store.Registration{}, apierror.NotFound()
	}
	if err := s.authorizeNativeConfirmation(ctx, caller, store.ConfirmApplicationRPC, row); err != nil {
		return store.Registration{}, err
	}
	query := cfg.nativeRegistrationQuery(caller, store.ConfirmApplicationRPC, row, row.NativeSourceVersion)
	if err := registrationReadError(cfg.checkRegistry(ctx, query), true); err != nil {
		return store.Registration{}, err
	}
	return row, nil
}

func workloadEnrollmentError(err error) error {
	switch {
	case errors.Is(err, store.ErrWorkloadEnrollmentInvalid):
		return apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "invalid workload identity enrollment", "fix_input", false)
	case errors.Is(err, store.ErrWorkloadEnrollmentConflict):
		return apierror.Detail(codes.Aborted, "WORKLOAD_ENROLLMENT_CONFLICT", "workload identity enrollment has changed or is already bound", "fix_input", false)
	case errors.Is(err, store.ErrIdempotencyConflict):
		return reservationError(err)
	case errors.Is(err, store.ErrRegistrationParentUnconfirmed), errors.Is(err, store.ErrProofConflict):
		return provisioningIncomplete()
	default:
		return storageError(err)
	}
}
