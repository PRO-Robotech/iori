// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type registrationFederationRepository interface {
	ClaimRegistrationFederation(context.Context, store.Receipt, string, string, string) (bool, error)
}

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
	claim := input.GetClaimWorkload()
	bearer, _ := ctx.Value(workloadEnrollmentCredentialKey{}).(string)
	s := a.service
	repo, ok := s.repo.(registrationRecoveryRepository)
	if !ok || s.confirmation == nil {
		return nil, apierror.NotFound()
	}
	var registrationActor access.Actor
	if claim {
		if _, err := publicMutationAttempt(ctx); err != nil {
			return nil, err
		}
		if caller.actor.Level < acrlevel.Rank("2") {
			return nil, apierror.InsufficientAuthentication()
		}
		if !s.WorkloadEnrollmentEnabled() {
			return nil, apierror.NotFound()
		}
		workload := s.workloadEnrollment.config
		if !registrationrecovery.ValidStep(input) {
			return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/workloadStep", "FORMAT", "invalid workload claim step")
		}
		if input.GetClusterId() != workload.ClusterID || input.GetWorkloadAudience() != workload.Audience {
			return nil, apierror.NotFound()
		}
		registrationActor, err = s.authenticateRegistrationClaim(ctx, caller, bearer)
		if err != nil {
			return nil, err
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, registrationActor.ExpiresAt)
		defer cancel()
	} else if bearer != "" || caller.idempotencyKey != "" ||
		(input != nil && (input.ClusterId != nil || input.WorkloadAudience != nil || input.ClaimProfile != nil || !registrationrecovery.ValidStep(input))) {
		return nil, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "unexpected workload claim coordinates or credentials", "fix_input", false)
	}
	id, profile := request.GetOperationId(), input.GetRecoveryProfile()
	if !ids.IsValid(id, "ior") || !registrationrecovery.ValidProfile(profile) {
		return nil, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "invalid registration recovery coordinates", "fix_input", false)
	}
	reservation, err := s.registrationRecoveryReservation(ctx, caller, id, profile, claim)
	if err != nil {
		return nil, err
	}
	address := reservation.Address
	if claim {
		if err := checkRegistrationClaimProfile(caller, registrationActor, reservation, input); err != nil {
			return nil, err
		}
	}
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
	if claim {
		if result.Application == nil || result.Environment == nil {
			return nil, provisioningIncomplete()
		}
		if err := s.authorizeRecoveredWorkloadClaim(ctx, caller, reservation, result, bearer, input); err != nil {
			return nil, err
		}
		if input.WorkloadStep != nil {
			return s.recoverRegistrationFederation(ctx, caller, reservation, result, bearer, input, registrationActor)
		}
		claimed, err := repo.ClaimRegistrationWorkload(ctx, *reservation, caller.idempotencyKey)
		if err != nil {
			return nil, storageError(err)
		}
		result.WorkloadClaimed = proto.Bool(claimed)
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
	if err := s.Operations().authorizeReceipt(ctx, caller, scope); err != nil {
		return nil, err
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
	if err := s.authorizeNativeConfirmation(ctx, caller, rpc, row); err != nil {
		return nil, err
	}
	return &ioriv1.RegistrationRecoveryStage{
		OperationId: confirmed.ID, KanameSourceVersion: timestamppb.New(row.NativeSourceVersion),
	}, nil
}

func (s *Service) authenticateRegistrationClaim(ctx context.Context, caller attempt, bearer string) (access.Actor, error) {
	if bearer == "" || !strings.HasPrefix(caller.actor.SubjectID, "user:") || caller.actor.DirectAudience == "" {
		return access.Actor{}, apierror.Authentication()
	}
	actor, err := s.workloadEnrollment.config.Authenticate(ctx, bearer)
	if errors.Is(err, access.ErrUnauthenticated) {
		return access.Actor{}, apierror.Authentication()
	}
	if err != nil {
		return access.Actor{}, apierror.DependencyFor(apierror.SourceKaname, err)
	}
	if actor.SubjectID != caller.actor.SubjectID || actor.ClientID == "" || actor.ClientID == caller.actor.ClientID ||
		actor.DirectAudience == "" || actor.DirectAudience == caller.actor.DirectAudience ||
		actor.Level < acrlevel.Rank("2") || !time.Now().Before(actor.ExpiresAt) {
		return access.Actor{}, apierror.Authentication()
	}
	return actor, nil
}

func checkRegistrationClaimProfile(caller attempt, registrationActor access.Actor, reservation *store.Receipt,
	input *ioriv1.RecoverRegistrationInput,
) error {
	account := reservation.Address.AccountID
	if caller.ownerAccount(account) != account || reservation.OwnerAccountID != account ||
		(registrationActor.AccountID != "" && registrationActor.AccountID != account) {
		return apierror.NotFound()
	}
	evidence := input.GetClaimProfile()
	profile := registrationrecovery.Profile{
		APIOrigin: evidence.GetApiOrigin(), PrimaryPortalOrigin: evidence.GetPrimaryPortalOrigin(),
		PrimaryAudience: caller.actor.DirectAudience, PrimaryClientID: caller.actor.ClientID,
		RegistrationAudience: registrationActor.DirectAudience, RegistrationPortalOrigin: evidence.GetRegistrationPortalOrigin(),
		RegistrationClientID: registrationActor.ClientID,
		ClusterID:            input.GetClusterId(), WorkloadTrustDigest: evidence.GetWorkloadTrustDigest(),
	}
	if !profile.ValidWorkloadClaim() || profile.Digest() != reservation.RecoveryProfile {
		return apierror.NotFound()
	}
	return nil
}

func (s *Service) authorizeRecoveredWorkloadClaim(ctx context.Context, caller attempt,
	reservation *store.Receipt, state *ioriv1.RegistrationRecovery, bearer string, input *ioriv1.RecoverRegistrationInput,
) error {
	address := reservation.Address
	appAddress := address
	appAddress.EnvironmentID = ""
	app, err := s.authorizeWorkloadEnrollment(ctx, caller, address.ApplicationID)
	if err != nil {
		return err
	}
	if app.Address != appAddress || !app.CreatedAt.Equal(reservation.CommittedAt) ||
		!app.NativeSourceVersion.Equal(state.GetApplication().GetKanameSourceVersion().AsTime()) {
		return provisioningIncomplete()
	}
	env, err := s.confirmation.repo.GetRegistration(ctx, store.ConfirmEnvironmentRPC, address.EnvironmentID)
	if err != nil {
		return storageError(err)
	}
	if env.Address != address || !env.CreatedAt.Equal(reservation.CommittedAt) || !env.Confirmed || !env.ParentConfirmed ||
		!env.NativeSourceVersion.Equal(state.GetEnvironment().GetKanameSourceVersion().AsTime()) {
		return provisioningIncomplete()
	}
	// Recheck both sessions after the readbacks. The store verifies the local
	// confirmed state in the claim transaction.
	registrationActor, err := s.authenticateRegistrationClaim(ctx, caller, bearer)
	if err != nil {
		return err
	}
	if err := checkRegistrationClaimProfile(caller, registrationActor, reservation, input); err != nil {
		return err
	}
	if err := s.authorizeNativeConfirmation(ctx, caller, store.ConfirmApplicationRPC, app); err != nil {
		return err
	}
	if err := s.authorizeNativeConfirmation(ctx, caller, store.ConfirmEnvironmentRPC, env); err != nil {
		return err
	}
	if err := s.checkAccess(ctx, caller, "iori_application:"+address.ApplicationID, "v_readapplication", ""); err != nil {
		return err
	}
	return s.checkAccess(ctx, caller, "iori_environment:"+address.EnvironmentID, readEnvironment, "")
}
