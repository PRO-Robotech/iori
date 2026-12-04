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

func scopeAddress(scope Scope) store.Address {
	return store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
		ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
}

func (c *Issuer) checkModel(ctx context.Context, scope Scope) error {
	query := RegistrationQuery{Address: scopeAddress(scope), Object: scope.AuthzObject,
		SourceVersion: scope.RegistrationSourceVersion, ModelRevision: c.config.ModelRevision, ModelDigest: c.config.ModelDigest}
	fact, err := c.model.CheckRegistration(ctx, query)
	if err != nil || ctx.Err() != nil || fact.Query != query ||
		fact.ModelRevision != query.ModelRevision || fact.ModelDigest != query.ModelDigest {
		return vaultkv.ErrUnavailable
	}
	if !fact.Registered {
		return vaultkv.ErrPermissionDenied
	}
	return nil
}

func (c *Issuer) checkSnapshot(ctx context.Context, request vaultkv.GrantRequest, scope Scope) error {
	address := scopeAddress(scope)
	if scope.IntentID != "" {
		return c.checkPendingIntent(ctx, request, scope, address)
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

func (c *Issuer) checkPendingIntent(ctx context.Context, request vaultkv.GrantRequest, scope Scope, address store.Address) error {
	fact, err := c.store.ReadVaultGrantIntent(ctx, address, scope.Kind, scope.ResourceID, scope.IntentID)
	if err != nil || ctx.Err() != nil || fact.State != store.VaultIntentPending || fact.Pending == nil ||
		fact.RegistrationSourceVersion != scope.RegistrationSourceVersion {
		return vaultkv.ErrUnavailable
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
		return vaultkv.ErrUnavailable
	}
	marker, err := vaultkv.MarkerName(pending.Nonce)
	if err != nil || taggedSHA256([]byte(marker)) != scope.MarkerDigest {
		return vaultkv.ErrUnavailable
	}
	return nil
}
