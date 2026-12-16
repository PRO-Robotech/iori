// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/validate"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (a *Secrets) Create(ctx context.Context, request *ioriv1.CreateVaultItemRequest) (*operation.Operation, error) {
	return a.service.createVaultItem(ctx, secretKind, ioriv1.SecretService_Create_FullMethodName, request)
}

func (a *Configs) Create(ctx context.Context, request *ioriv1.CreateVaultItemRequest) (*operation.Operation, error) {
	return a.service.createVaultItem(ctx, configKind, ioriv1.ConfigService_Create_FullMethodName, request)
}

func (a *Secrets) Update(ctx context.Context, request *ioriv1.UpdateSecretRequest) (*operation.Operation, error) {
	return a.service.updateVaultItem(ctx, secretKind, ioriv1.SecretService_Update_FullMethodName, request.GetSecretId(), request.GetInput())
}

func (a *Configs) Update(ctx context.Context, request *ioriv1.UpdateConfigRequest) (*operation.Operation, error) {
	return a.service.updateVaultItem(ctx, configKind, ioriv1.ConfigService_Update_FullMethodName, request.GetConfigId(), request.GetInput())
}

func (a *Secrets) Delete(ctx context.Context, request *ioriv1.DeleteSecretRequest) (*operation.Operation, error) {
	return a.service.mutateExistingVaultItem(ctx, secretKind, ioriv1.SecretService_Delete_FullMethodName, vaultinput.Input{
		Operation: "delete", TargetID: request.GetSecretId(), ExpectedVersion: request.GetExpectedVersion(),
	})
}

func (a *Configs) Delete(ctx context.Context, request *ioriv1.DeleteConfigRequest) (*operation.Operation, error) {
	return a.service.mutateExistingVaultItem(ctx, configKind, ioriv1.ConfigService_Delete_FullMethodName, vaultinput.Input{
		Operation: "delete", TargetID: request.GetConfigId(), ExpectedVersion: request.GetExpectedVersion(),
	})
}

func (s *Service) createVaultItem(ctx context.Context, kind vaultKind, rpc string, request *ioriv1.CreateVaultItemRequest) (*operation.Operation, error) {
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	environment, err := s.authorizedEnvironment(ctx, caller, request.GetEnvironmentId(), kind.create, true)
	if err != nil {
		return nil, err
	}
	if !vaultAddressMatches(caller, environment.Address) || environment.Address.EnvironmentID != request.GetEnvironmentId() {
		return nil, apierror.NotFound()
	}
	itemID := ids.NewHyphenID(kind.prefix)
	input := vaultinput.Input{Kind: kind.name, Operation: "create", TargetID: environment.Address.EnvironmentID,
		Name: request.GetName(), Values: request.GetValues()}
	return s.writeVaultItem(ctx, caller, kind, environment.Address, itemID, validate.NameOrDefault(request.GetName(), itemID), rpc,
		vaultEnvironmentRegistrationVersion(environment), input)
}

func vaultEnvironmentRegistrationVersion(environment store.Environment) string {
	if !environment.NativeSourceVersion.IsZero() {
		return registrationversion.Format(environment.NativeSourceVersion)
	}
	return environment.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func (s *Service) updateVaultItem(ctx context.Context, kind vaultKind, rpc, id string, request *ioriv1.UpdateVaultItemInput) (*operation.Operation, error) {
	return s.mutateExistingVaultItem(ctx, kind, rpc, vaultinput.Input{
		Operation: "update", TargetID: id, ExpectedVersion: request.GetExpectedVersion(), Values: request.GetValues(),
	})
}

func (s *Service) mutateExistingVaultItem(ctx context.Context, kind vaultKind, rpc string, input vaultinput.Input) (*operation.Operation, error) {
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	// An exact previously accepted retry still needs authorization after an
	// item has been retired. The store closes new writes to a tombstone.
	item, err := s.locateVaultItem(ctx, caller, kind, input.TargetID, true)
	if err != nil {
		return nil, err
	}
	if err := s.admitVaultItemMutation(ctx, caller, kind, *item, input.Operation); err != nil {
		return nil, err
	}
	input.Kind = kind.name
	return s.writeVaultItem(ctx, caller, kind, item.Address, item.ID, item.Name, rpc, item.SourceVersion, input)
}

func (s *Service) admitVaultItemMutation(ctx context.Context, caller attempt, kind vaultKind, item store.VaultItem, action string) error {
	switch action {
	case "update":
		return s.admitVaultItem(ctx, caller, kind, item, kind.update)
	case "delete":
		return s.admitVaultItem(ctx, caller, kind, item, kind.delete)
	default:
		return apierror.Dependency()
	}
}

func (s *Service) writeVaultItem(ctx context.Context, caller attempt, kind vaultKind, address store.Address,
	itemID, name, rpc, registrationVersion string, input vaultinput.Input) (*operation.Operation, error) {
	vault := s.vault
	digest, err := vault.keys.Digest(input)
	if err != nil {
		var violation *vaultinput.Violation
		if errors.As(err, &violation) {
			return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", violation.Field, violation.Reason, violation.Description)
		}
		return nil, apierror.Dependency()
	}
	if err := s.chargeRequest(ctx, caller, address, true); err != nil {
		return nil, err
	}
	actorKind, _, _ := strings.Cut(caller.actor.SubjectID, ":")
	actor := store.Creator{SubjectID: caller.actor.SubjectID, SubjectKind: actorKind, ClientID: caller.actor.ClientID}
	var nonce [32]byte
	rand.Read(nonce[:])
	targetAt := func(id string, version int64, operationID string) vaultkv.Target {
		target := vaultTarget(address, kind.name, id, version)
		if input.Operation == "delete" {
			target.RetireOperationID = operationID
		}
		return target
	}
	request := store.VaultIntentRequest{
		Address: address, Kind: kind.name, Action: input.Operation, ItemID: itemID, Name: name,
		OperationID: ids.NewID("ior"), Nonce: base64.RawURLEncoding.EncodeToString(nonce[:]), RequestID: caller.requestID,
		ExpectedVersion: input.ExpectedVersion, Actor: actor, OwnerAccountID: caller.ownerAccount(address.AccountID), Key: caller.idempotencyKey,
		Keys: digest.Keys, Fingerprint: store.VaultFingerprint{KeyID: digest.KeyID, RuleVersion: digest.RuleVersion, MAC: digest.MAC},
		MatchFingerprint: func(ruleVersion int64, keyID string) ([32]byte, error) {
			return vault.keys.MAC(input, ruleVersion, keyID)
		},
		Path: func(id string, version int64, operationID string) (string, error) {
			return vault.transport.Path(targetAt(id, version, operationID))
		},
	}
	intent, err := vault.repo.ReserveVaultIntent(ctx, request)
	if err != nil {
		return nil, vaultStorageError(err)
	}
	if intent == nil || intent.Address != address || intent.Kind != kind.name || intent.Action != input.Operation ||
		intent.Actor != actor || intent.OwnerAccountID != request.OwnerAccountID || intent.ExpectedVersion != input.ExpectedVersion ||
		!vaultinput.ValidItemID(kind.name, intent.ItemID) || (input.Operation != "create" && intent.ItemID != itemID) {
		return nil, apierror.Dependency()
	}
	switch intent.State {
	case store.VaultIntentCommitted:
		return vaultMutationOperation(intent)
	case store.VaultIntentPending:
	case store.VaultIntentClosed:
		return nil, vaultStorageError(store.ErrVaultIntentTerminal)
	default:
		return nil, apierror.Dependency()
	}
	sourceVersion, err := parseVaultSourceVersion(registrationVersion)
	if err != nil {
		return nil, err
	}
	target := targetAt(intent.ItemID, intent.Version, intent.ID)
	path, err := vault.transport.Path(target)
	if err != nil || path == "" || path != intent.Path {
		return nil, apierror.Dependency()
	}
	access := vaultkv.Access{Actor: caller.actor, RPC: rpc, IntentID: intent.ID, ExpectedVersion: input.ExpectedVersion,
		RegistrationSourceVersion: sourceVersion}
	admit := func() error { return s.readmitVaultIntent(ctx, caller, kind, intent, registrationVersion) }
	if err := vault.resumeWrite(ctx, access, target, intent, input.Values, admit); err != nil {
		return nil, err
	}
	if err := admit(); err != nil {
		return nil, err
	}
	intent.RequestID = caller.requestID
	committed, err := vault.repo.CommitVaultIntent(ctx, *intent)
	if err != nil {
		return nil, vaultStorageError(err)
	}
	return vaultMutationOperation(committed)
}

func (s *Service) readmitVaultIntent(ctx context.Context, caller attempt, kind vaultKind, intent *store.VaultIntent, registrationVersion string) error {
	if intent.Action == "create" {
		environment, err := s.authorizedEnvironment(ctx, caller, intent.Address.EnvironmentID, kind.create, true)
		if err != nil {
			return err
		}
		if environment.Address != intent.Address || vaultEnvironmentRegistrationVersion(environment) != registrationVersion {
			return apierror.NotFound()
		}
		return nil
	}
	item, err := s.locateVaultItem(ctx, caller, kind, intent.ItemID, true)
	if err != nil {
		return err
	}
	if item.Address != intent.Address || item.SourceVersion != intent.SourceVersion || item.SourceVersion != registrationVersion {
		return apierror.NotFound()
	}
	return s.admitVaultItemMutation(ctx, caller, kind, *item, intent.Action)
}

func (v *vaultResources) resumeWrite(ctx context.Context, scope vaultkv.Access, target vaultkv.Target,
	intent *store.VaultIntent, values map[string]string, admit func() error) error {
	confirm := func() error {
		if err := admit(); err != nil {
			return err
		}
		err := v.transport.Confirm(ctx, scope, target, intent.Nonce, intent.Keys)
		if errors.Is(err, vaultkv.ErrNotFound) {
			return vaultkv.ErrNotFound
		}
		return vaultOperationError(err)
	}
	if !intent.ReservedNow {
		err := confirm()
		if !errors.Is(err, vaultkv.ErrNotFound) {
			return err
		}
	}
	if err := admit(); err != nil {
		return err
	}
	if err := v.transport.Write(ctx, scope, target, intent.Nonce, values); err != nil {
		if errors.Is(err, access.ErrUnauthenticated) || errors.Is(err, vaultkv.ErrPermissionDenied) || errors.Is(err, vaultkv.ErrInvalid) || ctx.Err() != nil {
			return vaultOperationError(err)
		}
		// A transport error, CAS conflict or Vault denial on an occupied path
		// does not identify the writer. Recover using a fresh subkeys grant.
		err := confirm()
		if errors.Is(err, vaultkv.ErrNotFound) {
			return apierror.Dependency()
		}
		return err
	}
	return nil
}

func vaultOperationError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, vaultkv.ErrPermissionDenied) {
		return apierror.NotFound()
	}
	return authorityError(err)
}

func vaultMutationOperation(intent *store.VaultIntent) (*operation.Operation, error) {
	if intent == nil || intent.State != store.VaultIntentCommitted || intent.Item == nil || intent.Item.ID != intent.ItemID ||
		intent.Item.Address != intent.Address || intent.Item.Kind != intent.Kind || intent.Actor.SubjectID == "" ||
		intent.ID == "" || intent.CommittedAt.IsZero() {
		return nil, apierror.Dependency()
	}
	result, registration := "updated", "registered"
	switch intent.Action {
	case "create":
		result, registration = "created", "pending"
	case "delete":
		result = "deleted"
	case "update":
	default:
		return nil, apierror.Dependency()
	}
	at := timestamppb.New(intent.CommittedAt)
	body, err := anypb.New(&ioriv1.VaultItemMutationReceipt{Item: vaultMetadata(*intent.Item, registration), Result: result, CommittedAt: at})
	if err != nil {
		return nil, apierror.Internal()
	}
	_, principal, _ := strings.Cut(intent.Actor.SubjectID, ":")
	return &operation.Operation{Id: intent.ID, Description: "Write Vault item", Done: true, CreatedAt: at, ModifiedAt: at,
		CreatedBy: principal, PrincipalId: principal, PrincipalType: intent.Actor.SubjectKind,
		Result: &operation.Operation_Response{Response: body}}, nil
}

func (s *Service) getVaultOperation(ctx context.Context, caller attempt, scope *store.ReceiptScope) (*operation.Operation, error) {
	if s.vault == nil || scope.ClientID != caller.actor.ClientID || !vaultAddressMatches(caller, scope.Address) {
		return nil, apierror.NotFound()
	}
	kind := secretKind
	if scope.VaultKind == "config" {
		kind = configKind
	}
	if kind.name != scope.VaultKind || !vaultinput.ValidItemID(kind.name, scope.VaultItemID) {
		return nil, apierror.NotFound()
	}
	switch scope.RPC {
	case store.VaultRPC(kind.name, "confirm-registration"):
		return s.getVaultRegistrationOperation(ctx, caller, kind, scope)
	case store.VaultRPC(kind.name, "create"):
		environment, err := s.authorizedEnvironment(ctx, caller, scope.Address.EnvironmentID, kind.create, false)
		if err != nil {
			return nil, err
		}
		if environment.Address != scope.Address {
			return nil, apierror.NotFound()
		}
	case store.VaultRPC(kind.name, "update"), store.VaultRPC(kind.name, "delete"):
		item, err := s.locateVaultItem(ctx, caller, kind, scope.VaultItemID, true)
		if err != nil {
			return nil, err
		}
		if item.Address != scope.Address {
			return nil, apierror.NotFound()
		}
		relation := kind.update
		if scope.RPC == store.VaultRPC(kind.name, "delete") {
			relation = kind.delete
		}
		if err := s.admitVaultItem(ctx, caller, kind, *item, relation); err != nil {
			return nil, err
		}
	default:
		return nil, apierror.NotFound()
	}
	intent, err := s.vault.repo.ReadVaultReceipt(ctx, scope.Address, scope.ID)
	if err != nil {
		return nil, vaultStorageError(err)
	}
	if intent == nil || intent.ID != scope.ID || intent.Address != scope.Address || intent.Kind != kind.name ||
		intent.ItemID != scope.VaultItemID || store.VaultRPC(kind.name, intent.Action) != scope.RPC || intent.Actor.SubjectID != scope.SubjectID ||
		intent.Actor.ClientID != scope.ClientID || intent.OwnerAccountID != scope.OwnerAccountID {
		return nil, apierror.NotFound()
	}
	if err := s.chargeRequest(ctx, caller, scope.Address, false); err != nil {
		return nil, err
	}
	return vaultMutationOperation(intent)
}
