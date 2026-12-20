// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func databaseLogBinding(now time.Time) DatabaseLogBinding {
	a := workloadBinding(1, now)
	const cluster = "iori-000000000000000000000000-pg"
	return DatabaseLogBinding{InstallationID: a.InstallationID, ClusterID: a.ClusterID, Address: a.Address,
		RequestID: "primary", DecisionID: fixtureUID(1801), ClusterName: cluster, ClusterUID: fixtureUID(1802),
		DatabaseUID: fixtureUID(1803), PodName: cluster + "-1", PodUID: fixtureUID(1804),
		Since: now.Add(-time.Minute).UnixMilli(), ObservedThrough: now.UnixMilli()}
}

func TestDatabaseLogRegistryFencesReusedOrderAndPodNames(t *testing.T) {
	now := time.Now()
	old := databaseLogBinding(now.Add(-10 * time.Second))
	registry, err := New().mergeWorkloads([]WorkloadBinding{workloadBinding(1, now)}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	registry, err = registry.mergeDatabaseLogs(old, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	registry = roundTrip(t, registry)
	oldRoute := registry.DatabaseLogRoutes(now)[old.PodUID]
	app := workloadBinding(1, now)
	if oldRoute.Tenant != registry.WorkloadRoutes(now)[app.PodUID].Tenant || oldRoute.ObservedThrough != old.ObservedThrough ||
		oldRoute.ExpiresAt == oldRoute.ObservedThrough || oldRoute.ExpiresAt != old.expiresAt() {
		t.Fatalf("tenant or time bounds changed: %+v", oldRoute)
	}
	other := old
	other.Address = workloadBinding(2, now).Address
	if _, err := registry.mergeDatabaseLogs(other, now.UnixMilli()); !errors.Is(err, ErrConflict) {
		t.Fatalf("neighbour was allowed to claim a live Pod UID: %v", err)
	}
	current := old
	current.DecisionID, current.ClusterUID, current.DatabaseUID, current.PodUID = fixtureUID(1811), fixtureUID(1812), fixtureUID(1813), fixtureUID(1814)
	current.Since, current.ObservedThrough = now.Add(-time.Second).UnixMilli(), now.UnixMilli()
	registry, err = registry.mergeDatabaseLogs(current, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	routes := roundTrip(t, registry).DatabaseLogRoutes(now)
	if got := routes[current.PodUID]; len(routes) != 1 || got.Tenant != oldRoute.Tenant || got.DatabaseUID != current.DatabaseUID || got.RequestID != "primary" {
		t.Fatalf("same names did not select the current UID: %+v", routes)
	}
	if _, err := registry.mergeDatabaseLogs(old, now.UnixMilli()); !errors.Is(err, ErrStale) {
		t.Fatalf("delayed observation restored the lifetime of a previous order: %v", err)
	}
	if expired := registry.DatabaseLogRoutes(now.Add(WorkloadProofLifetime)); len(expired) != 0 {
		t.Fatal("expired database route was published")
	}
}

func TestDatabaseLogPublishRechecksBeforeRetryingCAS(t *testing.T) {
	var attempts, reads, confirmations int
	record := kubeobserve.ObservationRegistryRecord{UID: kubeobserve.UID(fixtureUID(1800)), ResourceVersion: "first", JSON: string(encode(t, New()))}
	closed := errors.New("order withdrawn")
	store := registryStoreFixture{
		read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
			reads++
			return record, nil
		},
		cas: func(context.Context, kubeobserve.ObservationRegistryRecord, string) error {
			attempts++
			record.ResourceVersion = "next"
			return kubeobserve.ErrObservationRegistryConflict
		},
	}
	err := PublishDatabaseLogs(t.Context(), store, databaseLogBinding(time.Now()), func(context.Context) error {
		confirmations++
		if confirmations > 1 {
			return closed
		}
		return nil
	})
	if err != closed || reads != 2 || confirmations != 2 || attempts != 1 {
		t.Fatalf("expected a fresh order check before a retry, got %v, reads %d, confirms %d, attempts %d", err, reads, confirmations, attempts)
	}
}
