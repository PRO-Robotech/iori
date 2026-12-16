// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// retainHumanReadProjection enrolls a read-only participant before asking
// for an applied policy. Execute already bound both OAuth credentials and
// confirmed the canonical resource, source version and path with WAL.
func (e *ProtectedExecutor) retainHumanReadProjection(ctx context.Context, actor access.Actor, scope Scope, request vaultkv.GrantRequest) error {
	if e.humanProjectionReads == nil || actor.ClientID != e.humanProjectionPrimaryClientID || !isHumanProjectionSubject(actor.SubjectID) ||
		(scope.Purpose != vaultkv.PurposeRead && scope.Purpose != vaultkv.PurposeReference) {
		return nil
	}
	enrollment := store.VaultHumanProjectionScope{Address: scopeAddress(scope), SubjectID: actor.SubjectID}
	exists, err := e.humanProjectionReads.ReadVaultHumanProjectionScope(ctx, actor.ClientID, enrollment)
	if err != nil || exists {
		return err
	}
	if err := e.checkModel(ctx, scope); err != nil {
		return err
	}
	for _, decision := range scope.Authorizations {
		allowed, err := e.primary.Check(ctx, actor, decision.Object, decision.Relation)
		if err != nil {
			return err
		}
		if !allowed {
			return vaultkv.ErrPermissionDenied
		}
	}
	err = e.humanProjectionReads.RecordVaultHumanProjectionRead(ctx, store.VaultHumanProjectionRead{
		Scope: enrollment, PrimaryClientID: actor.ClientID,
		Kind: scope.Kind, ItemID: scope.ResourceID, Version: request.Target.Version,
		RegistrationSource: request.Access.RegistrationSourceVersion,
		RequireHead:        scope.RPC == ioriv1.ConfigService_Get_FullMethodName,
	})
	if errors.Is(err, store.ErrNotFound) {
		return vaultkv.ErrPermissionDenied
	}
	return err
}
