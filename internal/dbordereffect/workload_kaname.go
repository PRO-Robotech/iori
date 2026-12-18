// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// NewRegisteredDatabaseWorkloadApprover requires both the pre-launch and
// sealed-plan readers. Neither stage accepts caller-provided permissions.
func NewRegisteredDatabaseWorkloadApprover(cfg DatabaseWorkloadApprovalConfig, check dborderowner.DatabaseSubjectCheck) (dborderowner.ApproveDatabaseWorkload, error) {
	if cfg.Authorize != nil || cfg.AuthorizePreparation != nil || cfg.Launch == nil || cfg.PreparationIdentity == nil || cfg.Material == nil ||
		check == nil || !ids.IsValid(cfg.ServiceAccountID, "sva") || !ids.IsValid(cfg.ClientID, "soc") {
		return nil, dborderowner.ErrInvalid
	}
	cfg.registered = true
	decide := func(ctx context.Context, selectors []referencemeta.DatabaseWorkloadSelector) (bool, time.Time, error) {
		expires, ok := ctx.Deadline()
		if !ok {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		allowed, err := dborderowner.CheckDatabaseUse(ctx, check, cfg.ServiceAccountID, selectors)
		return allowed, expires, err
	}
	cfg.AuthorizePreparation = func(ctx context.Context, grant DatabaseWorkloadPreparationGrant) (bool, time.Time, error) {
		return decide(ctx, grant.Selectors)
	}
	cfg.Authorize = func(ctx context.Context, grant DatabaseWorkloadGrant) (bool, time.Time, error) {
		return decide(ctx, databaseSlotSelectors(grant.Slots))
	}
	return NewDatabaseWorkloadApprover(cfg)
}

func (cfg DatabaseWorkloadApprovalConfig) enrollmentExpiry(target *ioriv1.ControllerTarget) time.Time {
	enrollment := target.GetLiveWorkloadIdentity()
	expires := enrollment.GetExpiresAt()
	if enrollment == nil || len(enrollment.ProtoReflect().GetUnknown()) != 0 || expires == nil || expires.CheckValid() != nil ||
		enrollment.GetClusterId() != cfg.ClusterID || enrollment.GetAudience() != cfg.VaultAudience ||
		!ids.IsValid(cfg.ServiceAccountID, "sva") || !ids.IsValid(cfg.ClientID, "soc") ||
		enrollment.GetServiceAccountId() != cfg.ServiceAccountID || enrollment.GetClientId() != cfg.ClientID ||
		!time.Now().Before(expires.AsTime()) {
		return time.Time{}
	}
	return expires.AsTime()
}

// declaredOrderSelectors accepts only this component's database declarations
// whose orders were accepted in the exact Environment.
func (cfg DatabaseWorkloadApprovalConfig) declaredOrderSelectors(target *ioriv1.ControllerTarget) []referencemeta.DatabaseWorkloadSelector {
	current := target.GetCurrent().GetSpec()
	orders := current.GetDatabaseRequests()
	if current.GetSchemaVersion() != "2" || len(orders) == 0 || len(orders) > spec.MaxDatabaseRequests {
		return nil
	}
	address := cfg.Key.Address
	sources := make(map[string]struct{}, len(orders))
	for _, order := range orders {
		source := databaseidentity.SourceID(cfg.Key.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID,
			address.EnvironmentID, order.GetId())
		if _, duplicate := sources[source]; duplicate || source == "" || order.GetClass() != spec.DatabaseClassPostgresSmall {
			return nil
		}
		sources[source] = struct{}{}
	}
	selectors, err := deploymentrender.NativeDatabaseSelectors(target, cfg.ComponentID)
	if err != nil {
		return nil
	}
	for _, selector := range selectors {
		if _, accepted := sources[selector.SourceID]; !accepted {
			return nil
		}
	}
	return selectors
}
