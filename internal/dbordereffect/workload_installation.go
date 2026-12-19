// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// DatabaseComponentProfile pins the installed readers and placement for a
// component. No tenant Kubernetes UID, Kaname credential or Pod is enrolled
// in installation values.
type DatabaseComponentProfile struct {
	OwnerID, TargetID, ComponentID    string
	ProfileID, ProfileDigest          string
	VaultAudience, FederationAudience string
	Targets                           workloadfederation.ActiveTargetReader
	Launch                            workloadfederation.ActiveLaunchReader
	Material                          DatabaseWorkloadMaterialReader
	PreparationIdentity               DatabaseWorkloadIdentityReader
}

// NewInstalledDatabaseApprover dispatches both phases through the same
// per-component policy. The database resources can live outside the
// workload Namespace. Their UID cannot authorize a tenant ServiceAccount.
func NewInstalledDatabaseApprover(registry dborderowner.Config, profiles []DatabaseComponentProfile,
	check dborderowner.DatabaseSubjectCheck,
) (dborderowner.ApproveDatabaseWorkload, error) {
	if check == nil || !jwsv1.ValidID(registry.ClusterID) || len(profiles) == 0 || len(profiles) > spec.MaxComponents {
		return nil, dborderowner.ErrInvalid
	}
	templates := make(map[string]DatabaseWorkloadApprovalConfig, len(profiles))
	for _, p := range profiles {
		cfg := DatabaseWorkloadApprovalConfig{
			Key:           workloadfence.Key{InstallationID: registry.Scope.InstallationID, Address: registry.Scope.Address, OwnerID: p.OwnerID, TargetID: p.TargetID},
			DatabaseVault: registry.Vault, environmentScoped: registry.EnvironmentScoped, ClusterID: registry.ClusterID, ComponentID: p.ComponentID,
			ProfileID: p.ProfileID, ProfileDigest: p.ProfileDigest, VaultAudience: p.VaultAudience,
			FederationAudience: p.FederationAudience, Targets: p.Targets, Launch: p.Launch, Material: p.Material,
			PreparationIdentity: p.PreparationIdentity,
		}
		if _, duplicate := templates[p.ComponentID]; duplicate || !spec.ValidComponentID(p.ComponentID) || !cfg.validProfile() ||
			p.Targets == nil || p.Launch == nil || p.Material == nil || p.PreparationIdentity == nil {
			return nil, dborderowner.ErrInvalid
		}
		templates[p.ComponentID] = cfg
	}
	return func(ctx context.Context, request referencemeta.DatabaseWorkloadCheck) (dborderowner.DatabaseWorkloadApproval, error) {
		if ctx == nil || ctx.Err() != nil {
			return dborderowner.DatabaseWorkloadApproval{}, dborderowner.ErrUnavailable
		}
		q := request.Query
		cfg, ok := templates[q.Scope.ComponentID]
		if !ok || !ids.IsValid(q.ServiceAccountID, "sva") || !ids.IsValid(q.ClientID, "soc") ||
			!jwsv1.ValidJTI(q.Scope.NamespaceUID) || !jwsv1.ValidJTI(q.Scope.ServiceAccountUID) {
			now := time.Now().UTC()
			return dborderowner.DatabaseWorkloadApproval{
				Scope: q.Scope, ServiceAccountID: q.ServiceAccountID, ClientID: q.ClientID, PrepareSpecDigest: q.PrepareSpecDigest,
				MeasuredAt: now, ExpiresAt: now.Add(time.Second),
			}, nil
		}
		// These identifiers are comparison predicates only. Both phases
		// match the live federation enrollment before IAM. Preparation
		// checks Kubernetes UIDs on each side of the grant. Sealed reads
		// also require matching independent Plan and delivery material.
		cfg.ServiceAccountID, cfg.ClientID = q.ServiceAccountID, q.ClientID
		cfg.NamespaceUID, cfg.ServiceAccountUID = q.Scope.NamespaceUID, q.Scope.ServiceAccountUID
		approve, err := NewRegisteredDatabaseWorkloadApprover(cfg, check)
		if err != nil {
			return dborderowner.DatabaseWorkloadApproval{}, dborderowner.ErrUnavailable
		}
		return approve(ctx, request)
	}, nil
}
