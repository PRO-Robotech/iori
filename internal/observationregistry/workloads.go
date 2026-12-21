// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	WorkloadProofLifetime = 2 * time.Minute
	maxWorkloadBindings   = 256
)

var (
	accountNamespace = regexp.MustCompile(`^acc[0-9a-hjkmnp-tv-z]{17}$`)
	workloadPodName  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`)
)

// WorkloadBinding is a short observation of the container called app in a
// persisted, independently authorized Pod. All times are Unix milliseconds.
type WorkloadBinding struct {
	InstallationID string                            `json:"installation_id"`
	ClusterID      string                            `json:"cluster_id"`
	Address        kubeobserve.RouteReferenceAddress `json:"address"`
	Pair           workloadfence.Pair                `json:"pair"`
	NamespaceUID   string                            `json:"namespace_uid"`
	DeploymentUID  string                            `json:"deployment_uid,omitempty"`
	JobUID         string                            `json:"job_uid,omitempty"`
	PodName        string                            `json:"pod_name"`
	PodUID         string                            `json:"pod_uid"`
	CreatedAt      int64                             `json:"created_at"`
	ObservedAt     int64                             `json:"observed_at"`
}

func (b WorkloadBinding) valid() bool {
	if (b.DeploymentUID == "") == (b.JobUID == "") {
		return false
	}
	ownerUID := b.DeploymentUID + b.JobUID
	a := b.Address
	return jwsv1.ValidID(b.InstallationID) && jwsv1.ValidID(b.ClusterID) && accountNamespace.MatchString(a.AccountID) &&
		jwsv1.ValidID(a.ProjectID) && jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID) &&
		revision(b.Pair).valid() && validUID(b.NamespaceUID) && validUID(ownerUID) && validUID(b.PodUID) &&
		b.NamespaceUID != ownerUID && b.NamespaceUID != b.PodUID && ownerUID != b.PodUID &&
		len(b.PodName) <= 253 && workloadPodName.MatchString(b.PodName) &&
		b.CreatedAt > 0 && b.CreatedAt <= b.ObservedAt && b.ObservedAt <= time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
}

func (b WorkloadBinding) samePod(previous WorkloadBinding) bool {
	b.ObservedAt = previous.ObservedAt
	return b == previous
}

func (b WorkloadBinding) expiresAt() int64 {
	return b.ObservedAt + WorkloadProofLifetime.Milliseconds()
}

func (d document) validateWorkloads() error {
	if len(d.Workloads) > maxWorkloadBindings {
		return ErrTooLarge
	}
	for uid, binding := range d.Workloads {
		a := binding.Address
		if uid != binding.PodUID || !binding.valid() || d.Tenants[tenantKey(a.AccountID, a.ApplicationID)].ProjectID != a.ProjectID {
			return ErrInvalid
		}
	}
	return nil
}

// PublishWorkloads reserves the same tenant used by ingress and publishes a
// bounded page of Pod observations in one CAS. The controller reconfirms the
// active revision immediately before every attempt, including CAS retries.
func PublishWorkloads(ctx context.Context, store Store, bindings []WorkloadBinding, confirm func(context.Context) error) error {
	if len(bindings) == 0 || len(bindings) > maxWorkloadBindings {
		return ErrInvalid
	}
	bindings = slices.Clone(bindings)
	return publishRegistry(ctx, store, func(registry *Registry) (*Registry, error) {
		return registry.mergeWorkloads(bindings, time.Now().UnixMilli())
	}, confirm)
}

func (r *Registry) mergeWorkloads(bindings []WorkloadBinding, now int64) (*Registry, error) {
	next := &Registry{data: r.data}
	next.data.Workloads = maps.Clone(r.data.Workloads)
	if next.data.Workloads == nil {
		next.data.Workloads = make(map[string]WorkloadBinding, len(bindings))
	}
	maps.DeleteFunc(next.data.Workloads, func(_ string, b WorkloadBinding) bool { return now >= b.expiresAt() })
	next.data.Tenants = maps.Clone(r.data.Tenants)
	seen := make(map[string]struct{}, len(bindings))
	for _, binding := range bindings {
		if !binding.valid() || binding.ObservedAt > now || now >= binding.expiresAt() {
			return nil, ErrInvalid
		}
		if _, duplicate := seen[binding.PodUID]; duplicate {
			return nil, ErrConflict
		}
		seen[binding.PodUID] = struct{}{}
		if old, found := r.data.Workloads[binding.PodUID]; found {
			if !binding.samePod(old) {
				return nil, ErrConflict
			}
			if binding.ObservedAt < old.ObservedAt {
				return nil, ErrStale
			}
			if binding.ObservedAt-old.ObservedAt < (WorkloadProofLifetime / 2).Milliseconds() {
				continue
			}
		}
		a := binding.Address
		tenant, err := next.tenantFor(a)
		if err != nil {
			return nil, err
		}
		next.data.Tenants[tenantKey(a.AccountID, a.ApplicationID)] = reservation{ProjectID: a.ProjectID, Tenant: tenant}
		next.data.Workloads[binding.PodUID] = binding
	}
	if maps.Equal(next.data.Workloads, r.data.Workloads) {
		return r, nil
	}
	return checked(next.data)
}

// WorkloadRoute supplies the co-located Vector process with the registry's
// tenant reservation and the exact Pod ownership window.
type WorkloadRoute struct {
	Tenant
	ClusterID     string `json:"cluster_id"`
	AccountID     string `json:"account_id"`
	ProjectID     string `json:"project_id"`
	ApplicationID string `json:"application_id"`
	EnvironmentID string `json:"environment_id"`
	PodName       string `json:"pod_name"`
	CreatedAt     int64  `json:"created_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

func (r *Registry) WorkloadRoutes(now time.Time) map[string]WorkloadRoute {
	routes := make(map[string]WorkloadRoute)
	for uid, binding := range r.data.Workloads {
		if at := now.UnixMilli(); at < binding.ObservedAt || at >= binding.expiresAt() {
			continue
		}
		a := binding.Address
		routes[uid] = WorkloadRoute{Tenant: r.data.Tenants[tenantKey(a.AccountID, a.ApplicationID)].Tenant,
			ClusterID: binding.ClusterID, AccountID: a.AccountID, ProjectID: a.ProjectID, ApplicationID: a.ApplicationID,
			EnvironmentID: a.EnvironmentID, PodName: binding.PodName, CreatedAt: binding.CreatedAt, ExpiresAt: binding.expiresAt()}
	}
	return routes
}
