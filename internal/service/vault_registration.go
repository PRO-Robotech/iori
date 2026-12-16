// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type vaultRegistrationRepository interface {
	ConfirmVaultRegistration(context.Context, store.VaultRegistrationReceipt) (*store.VaultRegistrationReceipt, error)
	ReadVaultRegistrationReceipt(context.Context, store.Address, string) (*store.VaultRegistrationReceipt, error)
}

func (a *Secrets) ConfirmRegistration(ctx context.Context, request *ioriv1.ConfirmVaultItemRegistrationRequest) (*operation.Operation, error) {
	return a.service.confirmVaultRegistration(ctx, secretKind, request)
}

func (a *Configs) ConfirmRegistration(ctx context.Context, request *ioriv1.ConfirmVaultItemRegistrationRequest) (*operation.Operation, error) {
	return a.service.confirmVaultRegistration(ctx, configKind, request)
}

func (s *Service) confirmVaultRegistration(ctx context.Context, kind vaultKind, request *ioriv1.ConfirmVaultItemRegistrationRequest) (*operation.Operation, error) {
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	repo, ok := s.vault.repo.(vaultRegistrationRepository)
	if !ok || s.confirmation == nil {
		return nil, apierror.NotFound()
	}
	input := request.GetInput()
	createID := input.GetCreateOperationId()
	if !ids.IsValid(createID, "ior") {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/createOperationId", "FORMAT", "invalid Create operation ID")
	}
	stamp := input.GetKanameSourceVersion()
	if stamp == nil || stamp.CheckValid() != nil || !registrationversion.Valid(stamp.AsTime()) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/kanameSourceVersion", "FORMAT", "invalid native registration version")
	}
	item, err := s.authorizeVaultConfirmation(ctx, caller, kind, request.GetItemId())
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, item.Address, true); err != nil {
		return nil, err
	}
	origin, err := s.vault.repo.ReadVaultReceipt(ctx, item.Address, createID)
	if err != nil {
		return nil, vaultStorageError(err)
	}
	owner := caller.ownerAccount(item.Address.AccountID)
	if origin == nil || origin.ID != createID || origin.State != store.VaultIntentCommitted || origin.Action != "create" ||
		origin.Version != 1 || origin.Kind != kind.name || origin.ItemID != item.ID || origin.Address != item.Address ||
		origin.Actor != *item.Creator || origin.OwnerAccountID != owner {
		return nil, apierror.NotFound()
	}
	version := stamp.AsTime()
	if err := s.checkVaultConfirmation(ctx, caller, kind, item, version); err != nil {
		return nil, registrationReadError(err, false)
	}
	receipt, err := repo.ConfirmVaultRegistration(ctx, store.VaultRegistrationReceipt{
		Address: item.Address, Kind: kind.name, ItemID: item.ID, Actor: *item.Creator, OwnerAccountID: owner,
		ID: ids.NewID("ior"), CreateOperationID: createID, Key: caller.idempotencyKey, RequestID: caller.requestID,
		NativeSourceVersion: version,
	})
	if errors.Is(err, store.ErrProofConflict) {
		return nil, apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/kanameSourceVersion", "FORMAT", "native registration version conflicts with the existing confirmation")
	}
	if err != nil {
		return nil, reservationError(err)
	}
	return vaultRegistrationOperation(receipt)
}

func (s *Service) authorizeVaultConfirmation(ctx context.Context, caller attempt, kind vaultKind, id string) (*store.VaultItem, error) {
	userID, human := strings.CutPrefix(caller.actor.SubjectID, "user:")
	if !human || !kanameIDPattern.MatchString(userID) {
		return nil, apierror.NotFound()
	}
	item, err := s.locateVaultItem(ctx, caller, kind, id, true)
	if err != nil {
		return nil, err
	}
	creator := store.Creator{SubjectID: caller.actor.SubjectID, SubjectKind: "user", ClientID: caller.actor.ClientID}
	if item.Creator == nil || *item.Creator != creator {
		return nil, apierror.NotFound()
	}
	if err := s.checkAccess(ctx, caller, "project:"+item.Address.ProjectID, "admin", ""); err != nil {
		return nil, err
	}
	if err := s.checkAccess(ctx, caller, "iori_environment:"+item.Address.EnvironmentID, kind.create, readEnvironment); err != nil {
		return nil, err
	}
	return item, nil
}

func (s *Service) checkVaultConfirmation(ctx context.Context, caller attempt, kind vaultKind, item *store.VaultItem, version time.Time) error {
	cfg, address := s.confirmation, item.Address
	return cfg.checkRegistry(ctx, RegistrationQuery{
		Object: kind.object(item.ID), Address: address, SourceVersion: registrationversion.Format(version),
		ModelRevision: cfg.config.ModelRevision, ModelDigest: cfg.config.ModelDigest, TraceID: caller.requestID,
		ExpectedNativeCreator: item.Creator.SubjectID,
		Ancestors: []string{"iori_environment:" + address.EnvironmentID, "iori_application:" + address.ApplicationID,
			"project:" + address.ProjectID, "account:" + address.AccountID},
	})
}

func (s *Service) getVaultRegistrationOperation(ctx context.Context, caller attempt, kind vaultKind, scope *store.ReceiptScope) (*operation.Operation, error) {
	repo, ok := s.vault.repo.(vaultRegistrationRepository)
	if !ok || s.confirmation == nil {
		return nil, apierror.NotFound()
	}
	item, err := s.authorizeVaultConfirmation(ctx, caller, kind, scope.VaultItemID)
	if err != nil {
		return nil, err
	}
	if item.Address != scope.Address {
		return nil, apierror.NotFound()
	}
	if err := s.chargeRequest(ctx, caller, scope.Address, false); err != nil {
		return nil, err
	}
	receipt, err := repo.ReadVaultRegistrationReceipt(ctx, scope.Address, scope.ID)
	if err != nil {
		return nil, storageError(err)
	}
	if receipt == nil || receipt.ID != scope.ID || receipt.Address != scope.Address || receipt.Kind != kind.name ||
		receipt.ItemID != item.ID || receipt.Actor != *item.Creator || receipt.OwnerAccountID != scope.OwnerAccountID {
		return nil, apierror.NotFound()
	}
	if err := s.checkVaultConfirmation(ctx, caller, kind, item, receipt.NativeSourceVersion); err != nil {
		return nil, registrationReadError(err, true)
	}
	return vaultRegistrationOperation(receipt)
}

func vaultRegistrationOperation(receipt *store.VaultRegistrationReceipt) (*operation.Operation, error) {
	if receipt == nil {
		return nil, apierror.Dependency()
	}
	addr, at := receipt.Address, timestamppb.New(receipt.CommittedAt)
	body, err := anypb.New(&ioriv1.VaultItemRegistrationReceipt{
		Address: &ioriv1.EnvironmentAddress{AccountId: addr.AccountID, ProjectId: addr.ProjectID,
			ApplicationId: addr.ApplicationID, EnvironmentId: addr.EnvironmentID},
		Kind: receipt.Kind, ItemId: receipt.ItemID, CreateOperationId: receipt.CreateOperationID,
		KanameSourceVersion: timestamppb.New(receipt.NativeSourceVersion), CommittedAt: at,
	})
	if err != nil {
		return nil, apierror.Internal()
	}
	principal, _ := strings.CutPrefix(receipt.Actor.SubjectID, "user:")
	return &operation.Operation{Id: receipt.ID, Description: "Confirm Vault item registration", Done: true,
		CreatedAt: at, ModifiedAt: at, CreatedBy: principal, PrincipalId: principal, PrincipalType: "user",
		Result: &operation.Operation_Response{Response: body}}, nil
}
