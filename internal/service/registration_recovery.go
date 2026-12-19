// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type registrationRecoveryRepository interface {
	ReadNativeRegistrationConfirmation(context.Context, string, string, store.Registration) (*store.Receipt, error)
	ClaimRegistrationWorkload(context.Context, store.Receipt, string) (bool, error)
}

func validateReservationRecovery(caller attempt, profile *string) error {
	if profile != nil && (!registrationrecovery.ValidProfile(*profile) || !strings.HasPrefix(caller.actor.SubjectID, "user:")) {
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/recoveryProfile", "FORMAT", "invalid registration recovery profile")
	}
	return nil
}

func (a *Applications) RecoverRegistration(ctx context.Context, request *ioriv1.RecoverRegistrationRequest) (*ioriv1.RegistrationRecovery, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	input := request.GetInput()
	if input.GetClaimWorkload() {
		if _, err := publicMutationAttempt(ctx); err != nil {
			return nil, err
		}
	} else if input != nil && (input.ClusterId != nil || input.WorkloadAudience != nil) {
		return nil, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "unexpected workload claim coordinates", "fix_input", false)
	}
	s := a.service
	repo, ok := s.repo.(registrationRecoveryRepository)
	if !ok || s.confirmation == nil {
		return nil, apierror.NotFound()
	}
	id, profile := request.GetOperationId(), input.GetRecoveryProfile()
	if !ids.IsValid(id, "ior") || !registrationrecovery.ValidProfile(profile) {
		return nil, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "invalid registration recovery coordinates", "fix_input", false)
	}
	reservation, err := s.registrationRecoveryReservation(ctx, caller, id, profile, input.GetClaimWorkload())
	if err != nil {
		return nil, err
	}
	address := reservation.Address
	result := &ioriv1.RegistrationRecovery{Address: &ioriv1.EnvironmentAddress{
		AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
	}}
	if reservation.RPC == store.CreateApplicationRPC {
		app := address
		app.EnvironmentID = ""
		result.Application, err = s.readRegistrationRecoveryStage(ctx, repo, caller, reservation, app, store.ConfirmApplicationRPC, app.ApplicationID)
		if err != nil {
			return nil, err
		}
	}
	result.Environment, err = s.readRegistrationRecoveryStage(ctx, repo, caller, reservation, address, store.ConfirmEnvironmentRPC, address.EnvironmentID)
	if err != nil {
		return nil, err
	}
	if input.GetClaimWorkload() {
		if !s.WorkloadEnrollmentEnabled() || result.Application == nil || result.Environment == nil {
			return nil, provisioningIncomplete()
		}
		workload := s.workloadEnrollment.config
		if input.GetClusterId() != workload.ClusterID || input.GetWorkloadAudience() != workload.Audience {
			return nil, apierror.NotFound()
		}
		result.WorkloadClaimed, err = repo.ClaimRegistrationWorkload(ctx, *reservation, caller.idempotencyKey)
		if err != nil {
			return nil, storageError(err)
		}
	}
	return result, nil
}

func (s *Service) registrationRecoveryReservation(ctx context.Context, caller attempt, id, profile string, claim bool) (*store.Receipt, error) {
	scope, err := s.repo.LocateReceipt(ctx, id)
	if err != nil {
		return nil, storageError(err)
	}
	if scope == nil || scope.ID != id || scope.SubjectID != caller.actor.SubjectID || scope.SubjectKind != "user" ||
		!strings.HasPrefix(caller.actor.SubjectID, "user:") || scope.ClientID != caller.actor.ClientID ||
		scope.Audience != caller.surface || scope.OwnerAccountID != caller.ownerAccount(scope.Address.AccountID) ||
		(scope.RPC != store.CreateApplicationRPC && scope.RPC != store.CreateEnvironmentRPC) ||
		(claim && scope.RPC != store.CreateApplicationRPC) {
		return nil, apierror.NotFound()
	}
	reservation, err := s.repo.GetReceipt(ctx, id)
	if err != nil {
		return nil, storageError(err)
	}
	if reservation == nil || reservation.RecoveryProfile != profile || reservation.ID != id ||
		reservation.Address != scope.Address || reservation.RPC != scope.RPC || reservation.Result != store.ResultReserved ||
		reservation.OwnerAccountID != scope.OwnerAccountID || reservation.SubjectID != scope.SubjectID ||
		reservation.SubjectKind != scope.SubjectKind || reservation.ClientID != scope.ClientID {
		return nil, apierror.NotFound()
	}
	if err := s.Operations().authorizeReceipt(ctx, caller, scope); err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, scope.Address, claim); err != nil {
		return nil, err
	}
	return reservation, nil
}

func (s *Service) readRegistrationRecoveryStage(ctx context.Context, repo registrationRecoveryRepository, caller attempt,
	reservation *store.Receipt, address store.Address, rpc, id string,
) (*ioriv1.RegistrationRecoveryStage, error) {
	cfg := s.confirmation
	row, err := cfg.repo.GetRegistration(ctx, rpc, id)
	if err != nil {
		return nil, storageError(err)
	}
	creator := store.Creator{SubjectID: reservation.SubjectID, SubjectKind: reservation.SubjectKind, ClientID: reservation.ClientID}
	if row.Address != address || row.Creator == nil || *row.Creator != creator || !row.CreatedAt.Equal(reservation.CommittedAt) {
		return nil, apierror.NotFound()
	}
	if !row.Confirmed {
		return nil, nil
	}
	if !row.ParentConfirmed || !registrationversion.Valid(row.NativeSourceVersion) {
		return nil, apierror.NotFound()
	}
	if err := s.authorizeNativeConfirmation(ctx, caller, rpc, row); err != nil {
		return nil, err
	}
	query := cfg.nativeRegistrationQuery(caller, rpc, row, row.NativeSourceVersion)
	if err := registrationReadError(cfg.checkRegistry(ctx, query), true); err != nil {
		return nil, err
	}
	confirmed, err := repo.ReadNativeRegistrationConfirmation(ctx, rpc, reservation.OwnerAccountID, row)
	if err != nil {
		return nil, storageError(err)
	}
	if confirmed == nil || !ids.IsValid(confirmed.ID, "ior") || confirmed.CommittedAt.Before(reservation.CommittedAt) {
		return nil, apierror.NotFound()
	}
	return &ioriv1.RegistrationRecoveryStage{
		OperationId: confirmed.ID, KanameSourceVersion: timestamppb.New(row.NativeSourceVersion),
	}, nil
}
