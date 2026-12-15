// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// resourceVerification compares claims to the independent registration owner
// and to PostgreSQL snapshots confirmed after the WAL boundary.
type resourceVerification struct {
	store         SnapshotStore
	model         ModelReader
	modelRevision string
	modelDigest   string
}

func scopeAddress(scope Scope) store.Address {
	return store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
		ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
}

func (c *resourceVerification) checkModel(ctx context.Context, scope Scope) error {
	registered, err := c.readRegistration(ctx, scopeAddress(scope), scope.AuthzObject, scope.RegistrationSourceVersion)
	if err != nil {
		return err
	}
	if !registered {
		return vaultkv.ErrPermissionDenied
	}
	return nil
}

func (c *resourceVerification) readRegistration(ctx context.Context, address store.Address, object, sourceVersion string) (bool, error) {
	query := RegistrationQuery{Address: address, Object: object, SourceVersion: sourceVersion,
		ModelRevision: c.modelRevision, ModelDigest: c.modelDigest}
	fact, err := c.model.CheckRegistration(ctx, query)
	if err != nil || ctx.Err() != nil || fact.Query != query ||
		fact.ModelRevision != query.ModelRevision || fact.ModelDigest != query.ModelDigest {
		return false, vaultkv.ErrUnavailable
	}
	return fact.Registered, nil
}

func (c *resourceVerification) checkSnapshot(ctx context.Context, request vaultkv.GrantRequest, scope Scope) error {
	address := scopeAddress(scope)
	if scope.IntentID != "" {
		_, err := c.readPendingIntent(ctx, request, scope, address)
		return err
	}
	version := request.Target.Version
	// Config.Get requests the current values; a reference or an explicit
	// Secret.ReadValue can still name a live historical version.
	if scope.RPC == ioriv1.ConfigService_Get_FullMethodName {
		version = 0
	}
	item, err := c.store.ReadVaultGrantItem(ctx, address, scope.Kind, scope.ResourceID, version)
	if err != nil || ctx.Err() != nil || item == nil || item.Address != address || item.Kind != scope.Kind ||
		item.ID != scope.ResourceID || item.Path != scope.VaultPath || item.Version != request.Target.Version ||
		item.SourceVersion != scope.RegistrationSourceVersion || item.DeletedAt != nil {
		return vaultkv.ErrUnavailable
	}
	return nil
}

func (c *resourceVerification) readPendingIntent(ctx context.Context, request vaultkv.GrantRequest, scope Scope, address store.Address) (store.VaultGrantIntent, error) {
	fact, err := c.store.ReadVaultGrantIntent(ctx, address, scope.Kind, scope.ResourceID, scope.IntentID)
	if err != nil || ctx.Err() != nil || fact.State != store.VaultIntentPending || fact.Pending == nil ||
		fact.RegistrationSourceVersion != scope.RegistrationSourceVersion {
		return store.VaultGrantIntent{}, vaultkv.ErrUnavailable
	}
	pending := fact.Pending
	mutation := scopeMutations[scope.RPC]
	subjectKind, _, _ := strings.Cut(scope.SubjectID, ":")
	ownerAccount := request.Access.Actor.AccountID
	if ownerAccount == "" {
		ownerAccount = address.AccountID
	}
	creator := store.Creator{SubjectID: scope.SubjectID, SubjectKind: subjectKind, ClientID: scope.ClientID}
	if pending.State != store.VaultIntentPending || pending.Address != address || pending.Kind != scope.Kind ||
		pending.ItemID != scope.ResourceID || pending.ID != scope.IntentID || pending.Action != mutation.Action ||
		pending.Path != scope.VaultPath || pending.Version != request.Target.Version ||
		pending.ExpectedVersion != request.Access.ExpectedVersion || pending.Actor != creator || pending.OwnerAccountID != ownerAccount {
		return store.VaultGrantIntent{}, vaultkv.ErrUnavailable
	}
	marker, err := vaultkv.MarkerName(pending.Nonce)
	if err != nil || taggedSHA256([]byte(marker)) != scope.MarkerDigest {
		return store.VaultGrantIntent{}, vaultkv.ErrUnavailable
	}
	return fact, nil
}
