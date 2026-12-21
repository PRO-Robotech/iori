// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"bytes"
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
	otherEnvironment.DeploymentUID, otherEnvironment.JobUID = "", fixtureUID(1541)
	next, err := r.mergeWorkloads([]WorkloadBinding{otherEnvironment}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	next = roundTrip(t, next)
	jobRoute := next.WorkloadRoutes(now)[otherEnvironment.PodUID]
	if jobRoute.Tenant != first.Tenant || jobRoute.EnvironmentID != otherEnvironment.Address.EnvironmentID {
		t.Fatalf("Job environment did not keep its scope and share the Application tenant: %+v", jobRoute)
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

func TestWorkloadRegistryRequiresExactlyOneTypedOwner(t *testing.T) {
	now := time.Now()
	job := workloadBinding(1, now)
	job.DeploymentUID, job.JobUID = "", fixtureUID(1541)
	registry, err := New().mergeWorkloads([]WorkloadBinding{job}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := registry.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"job_uid":`)) || bytes.Contains(raw, []byte(`"deployment_uid":`)) {
		t.Fatalf("Job binding didn't encode its typed owner: %s", raw)
	}
	for _, field := range []string{`"deployment_uid":null,`, `"deployment_uid":"",`, `"deployment_uid":"` + fixtureUID(1542) + `",`} {
		malformed := bytes.Replace(raw, []byte(`"job_uid":`), []byte(field+`"job_uid":`), 1)
		if _, err := Decode(malformed); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted two owner fields with %s: %v", field, err)
		}
	}
	tests := []struct {
		name   string
		change func(*WorkloadBinding)
	}{
		{"missing owner", func(b *WorkloadBinding) { b.JobUID = "" }},
		{"both owners", func(b *WorkloadBinding) { b.DeploymentUID = fixtureUID(1542) }},
		{"malformed UID", func(b *WorkloadBinding) { b.JobUID = "job" }},
		{"zero UID", func(b *WorkloadBinding) { b.JobUID = "00000000-0000-0000-0000-000000000000" }},
		{"namespace UID", func(b *WorkloadBinding) { b.JobUID = b.NamespaceUID }},
		{"Pod UID", func(b *WorkloadBinding) { b.JobUID = b.PodUID }},
		{"missing revision", func(b *WorkloadBinding) { b.Pair.Revision = 0 }},
		{"before creation", func(b *WorkloadBinding) { b.ObservedAt = b.CreatedAt - 1 }},
		{"future observation", func(b *WorkloadBinding) { b.ObservedAt++ }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wrong := job
			tc.change(&wrong)
			if _, err := New().mergeWorkloads([]WorkloadBinding{wrong}, now.UnixMilli()); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted invalid Job binding: %v", err)
			}
		})
	}
}

func TestObservationRegistryAccountIDBoundaries(t *testing.T) {
	now := time.Now()
	workload, database := workloadBinding(1, now), databaseLogBinding(now)
	for _, tc := range []struct {
		accountID string
		valid     bool
	}{
		{"acchjkmnpqrstvwxyz00", true},
		{"prj0123456789abcdefg", false},
		{"acc-0123456789abcdef", false},
		{"acc0123456789abcdefo", false},
		{"acc0123456789abcdefg\n", false},
	} {
		workload.Address.AccountID, database.Address.AccountID = tc.accountID, tc.accountID
		_, workloadErr := New().mergeWorkloads([]WorkloadBinding{workload}, now.UnixMilli())
		_, databaseErr := New().mergeDatabaseLogs(database, now.UnixMilli())
		for route, err := range map[string]error{"workload": workloadErr, "database": databaseErr} {
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrInvalid) {
				t.Errorf("%s account ID %q, valid = %t: %v", route, tc.accountID, tc.valid, err)
			}
		}
	}
}

func TestWorkloadRegistryRejectsJobOwnerChangeAndObservationRollback(t *testing.T) {
	now := time.Now()
	job := workloadBinding(1, now)
	job.DeploymentUID, job.JobUID = "", fixtureUID(1541)
	registry, err := New().mergeWorkloads([]WorkloadBinding{job}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(WorkloadProofLifetime / 2)
	observed := job
	observed.ObservedAt = later.UnixMilli()
	updated, err := registry.mergeWorkloads([]WorkloadBinding{observed}, later.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if !updated.follows(registry) || registry.follows(updated) {
		t.Fatal("projected snapshots must advance the observed time")
	}
	if _, err := updated.mergeWorkloads([]WorkloadBinding{job}, later.UnixMilli()); !errors.Is(err, ErrStale) {
		t.Fatalf("accepted an older observation: %v", err)
	}
	newJob, deployment := observed, observed
	newJob.JobUID = fixtureUID(1542)
	deployment.DeploymentUID, deployment.JobUID = deployment.JobUID, ""
	for _, wrong := range []WorkloadBinding{newJob, deployment} {
		if _, err := registry.mergeWorkloads([]WorkloadBinding{wrong}, later.UnixMilli()); !errors.Is(err, ErrConflict) {
			t.Fatalf("accepted a different owner for the same Pod: %v", err)
		}
		replacement, err := New().mergeWorkloads([]WorkloadBinding{wrong}, later.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		if replacement.follows(registry) {
			t.Fatal("accepted an owner change in the projected snapshot")
		}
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
