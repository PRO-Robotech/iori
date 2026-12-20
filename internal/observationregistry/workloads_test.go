// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestWorkloadRegistryAllocatesWithoutIngressAndSharesOnlySameApplicationTenant(t *testing.T) {
	now := time.Now()
	a, b := workloadBinding(1, now), workloadBinding(2, now)
	r, err := New().mergeWorkloads([]WorkloadBinding{a, b}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	r = roundTrip(t, r)
	first, second := r.WorkloadRoutes(now)[a.PodUID], r.WorkloadRoutes(now)[b.PodUID]
	if first.AccountID != a.Address.AccountID || second.AccountID != b.Address.AccountID || first.Tenant.AccountID == second.Tenant.AccountID ||
		len(r.data.Routes) != 0 || first.Tenant.AccountID == 0 || first.Tenant.ProjectID == 0 {
		t.Fatalf("separate workload tenants were not allocated: %+v %+v", first, second)
	}
	otherEnvironment := a
	otherEnvironment.PodUID, otherEnvironment.Address.EnvironmentID = fixtureUID(1540), b.Address.EnvironmentID
	next, err := r.mergeWorkloads([]WorkloadBinding{otherEnvironment}, now.UnixMilli())
	if err != nil || next.WorkloadRoutes(now)[otherEnvironment.PodUID].Tenant != first.Tenant {
		t.Fatalf("an Environment of the same Application changed the tenant: %v", err)
	}
	ingress := fixtureBinding(1)
	ingress.Address = a.Address
	ingress.Gateway.Namespace, ingress.HTTPRoute.Namespace = a.Address.AccountID, a.Address.AccountID
	if tenant, err := r.TenantForVerified(ingress); err != nil || tenant != first.Tenant {
		t.Fatalf("workload and ingress used different reservations: %+v %v", tenant, err)
	}
	if _, ok, _ := r.LookupScopedTenant(a.Address.AccountID, b.Address.ProjectID, a.Address.ApplicationID); ok {
		t.Fatal("different Project was allowed to read the tenant")
	}
}

func TestWorkloadRegistryCannotRedirectOrExtendUnobservedPodOwnership(t *testing.T) {
	now := time.Now()
	binding := workloadBinding(1, now)
	registry, err := New().mergeWorkloads([]WorkloadBinding{binding}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	wrong := binding
	wrong.Address.EnvironmentID = workloadBinding(2, now).Address.EnvironmentID
	if _, err := registry.mergeWorkloads([]WorkloadBinding{wrong}, now.UnixMilli()); !errors.Is(err, ErrConflict) {
		t.Fatalf("existing Pod UID may be reassigned: %v", err)
	}
	if _, err := New().mergeWorkloads([]WorkloadBinding{binding, wrong}, now.UnixMilli()); !errors.Is(err, ErrConflict) {
		t.Fatalf("one batch can reassign a new Pod UID: %v", err)
	}
	if got := registry.WorkloadRoutes(now.Add(WorkloadProofLifetime)); len(got) != 0 {
		t.Fatalf("expired authorization was served: %+v", got)
	}
	if _, err := registry.mergeWorkloads([]WorkloadBinding{binding}, now.Add(WorkloadProofLifetime).UnixMilli()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a delayed observation prolonged the authorization: %v", err)
	}
	if tenant, ok := registry.LookupTenant(binding.Address.AccountID, binding.Address.ApplicationID); !ok || tenant.AccountID == 0 {
		t.Fatal("the numeric reservation must outlive the Pod for historical queries")
	}
}

func workloadBinding(index int, now time.Time) WorkloadBinding {
	ingress := fixtureBinding(index)
	ingress.Address.AccountID = fmt.Sprintf("acc%017d", index)
	return WorkloadBinding{
		InstallationID: ingress.InstallationID, ClusterID: ingress.ClusterID, Address: ingress.Address,
		Pair: workloadfence.Pair(ingress.Revision), NamespaceUID: ingress.NamespaceUID, DeploymentUID: ingress.DeploymentUID,
		PodName: "app-env-123", PodUID: fixtureUID(1000 + index), ObservedAt: now.UnixMilli(), CreatedAt: now.Add(-time.Minute).UnixMilli(),
	}
}
