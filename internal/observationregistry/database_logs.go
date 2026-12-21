// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"maps"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	DatabaseLogRefreshInterval = 20 * time.Second
	maxDatabaseLogBindings     = 256
)

type databaseLogSlot struct {
	InstallationID string
	Address        kubeobserve.RouteReferenceAddress
	RequestID      string
}

// DatabaseLogBinding associates a current PostgreSQL primary with an exact
// published order. The two millisecond timestamps delimit a proven interval.
type DatabaseLogBinding struct {
	InstallationID  string                            `json:"installation_id"`
	Address         kubeobserve.RouteReferenceAddress `json:"address"`
	RequestID       string                            `json:"request_id"`
	DecisionID      string                            `json:"decision_id"`
	ClusterID       string                            `json:"cluster_id"`
	ClusterName     string                            `json:"cnpg_cluster"`
	ClusterUID      string                            `json:"cnpg_cluster_uid"`
	DatabaseUID     string                            `json:"cnpg_database_uid"`
	PodName         string                            `json:"pod_name"`
	PodUID          string                            `json:"pod_uid"`
	Since           int64                             `json:"since"`
	ObservedThrough int64                             `json:"observed_through"`
}

func (b DatabaseLogBinding) valid() bool {
	a := b.Address
	return jwsv1.ValidID(b.InstallationID) && jwsv1.ValidID(b.ClusterID) && ids.IsValid(a.AccountID, "acc") &&
		jwsv1.ValidID(a.ProjectID) && jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID) &&
		databaseidentity.ValidRequestID(b.RequestID) && jwsv1.ValidJTI(b.DecisionID) && contract.ValidPodName(b.ClusterName, b.PodName) &&
		jwsv1.ValidJTI(b.ClusterUID) && jwsv1.ValidJTI(b.DatabaseUID) && jwsv1.ValidJTI(b.PodUID) && b.ClusterUID != b.DatabaseUID &&
		b.PodUID != b.ClusterUID && b.PodUID != b.DatabaseUID && b.Since > 0 && b.Since < b.ObservedThrough &&
		b.ObservedThrough <= time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
}

func (b DatabaseLogBinding) slot() databaseLogSlot {
	return databaseLogSlot{b.InstallationID, b.Address, b.RequestID}
}

func (b DatabaseLogBinding) expiresAt() int64 {
	return b.ObservedThrough + WorkloadProofLifetime.Milliseconds()
}

func (d document) validateDatabaseLogs() error {
	if len(d.DatabaseLogs) > maxDatabaseLogBindings {
		return ErrTooLarge
	}
	seen := make(map[databaseLogSlot]struct{}, len(d.DatabaseLogs))
	for uid, binding := range d.DatabaseLogs {
		a := binding.Address
		if _, duplicate := seen[binding.slot()]; duplicate || uid != binding.PodUID || !binding.valid() ||
			d.Tenants[tenantKey(a.AccountID, a.ApplicationID)].ProjectID != a.ProjectID {
			return ErrInvalid
		}
		seen[binding.slot()] = struct{}{}
	}
	return nil
}

// PublishDatabaseLogs uses the same tenant reservation as the other log
// sources. Confirm must close the WAL and order checks at each CAS.
func PublishDatabaseLogs(ctx context.Context, store Store, binding DatabaseLogBinding, confirm func(context.Context) error) error {
	return publishRegistry(ctx, store, func(registry *Registry) (*Registry, error) {
		return registry.mergeDatabaseLogs(binding, time.Now().UnixMilli())
	}, confirm)
}

func (r *Registry) mergeDatabaseLogs(binding DatabaseLogBinding, now int64) (*Registry, error) {
	if !binding.valid() || binding.ObservedThrough > now || now >= binding.expiresAt() {
		return nil, ErrInvalid
	}
	if old, found := r.data.DatabaseLogs[binding.PodUID]; found && old.slot() != binding.slot() {
		return nil, ErrConflict
	}
	next := &Registry{data: r.data}
	next.data.DatabaseLogs = make(map[string]DatabaseLogBinding, len(r.data.DatabaseLogs)+1)
	for uid, old := range r.data.DatabaseLogs {
		if old.slot() == binding.slot() {
			if old == binding {
				return r, nil
			}
			same := old
			same.ObservedThrough = binding.ObservedThrough
			if binding.ObservedThrough <= old.ObservedThrough || (same != binding && binding.Since <= old.Since) {
				return nil, ErrStale
			}
			continue
		}
		if now < old.expiresAt() {
			next.data.DatabaseLogs[uid] = old
		}
	}
	tenant, err := r.tenantFor(binding.Address)
	if err != nil {
		return nil, err
	}
	a := binding.Address
	next.data.Tenants = maps.Clone(r.data.Tenants)
	next.data.Tenants[tenantKey(a.AccountID, a.ApplicationID)] = reservation{ProjectID: a.ProjectID, Tenant: tenant}
	next.data.DatabaseLogs[binding.PodUID] = binding
	return checked(next.data)
}

type DatabaseLogRoute struct {
	WorkloadRoute
	RequestID       string `json:"database_id"`
	ClusterName     string `json:"cnpg_cluster"`
	ClusterUID      string `json:"cnpg_cluster_uid"`
	DatabaseUID     string `json:"cnpg_database_uid"`
	ObservedThrough int64  `json:"observed_through"`
}

func (r *Registry) DatabaseLogRoutes(now time.Time) map[string]DatabaseLogRoute {
	routes := make(map[string]DatabaseLogRoute)
	for uid, b := range r.data.DatabaseLogs {
		if at := now.UnixMilli(); at < b.ObservedThrough || at >= b.expiresAt() {
			continue
		}
		a := b.Address
		routes[uid] = DatabaseLogRoute{
			WorkloadRoute: WorkloadRoute{Tenant: r.data.Tenants[tenantKey(a.AccountID, a.ApplicationID)].Tenant,
				ClusterID: b.ClusterID, AccountID: a.AccountID, ProjectID: a.ProjectID, ApplicationID: a.ApplicationID,
				EnvironmentID: a.EnvironmentID, PodName: b.PodName, CreatedAt: b.Since, ExpiresAt: b.expiresAt()},
			RequestID: b.RequestID, ClusterName: b.ClusterName, ClusterUID: b.ClusterUID,
			DatabaseUID: b.DatabaseUID, ObservedThrough: b.ObservedThrough,
		}
	}
	return routes
}
