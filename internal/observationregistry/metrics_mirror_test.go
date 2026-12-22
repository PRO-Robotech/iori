// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestMetricsMirrorCopiesOnlyRouteEvidenceAndPreservesExpiry(t *testing.T) {
	binding := fixtureBinding(1)
	registry := observeMetrics(t, observeMetrics(t, New(), binding, 0), binding, 20)
	now := metricsEpoch.Add(20 * time.Second)
	registry, err := registry.mergeWorkloads([]WorkloadBinding{workloadBinding(1, now)}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	registry, err = registry.mergeDatabaseLogs(databaseLogBinding(now), now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	legacy := fixtureBinding(2)
	registry, _ = publish(t, registry, legacy)
	primary := newMirrorStore(t, 500, registry)
	replica := newMirrorStore(t, 501, New())
	m := newTestMirror(t, primary, replica)
	for range 2 {
		if err := m.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	source, destination := primary.snapshot(t), replica.snapshot(t)
	if primary.commits != 1 || replica.commits != 1 || source.data.MetricDestinationUID != replica.record.UID ||
		source.data.MetricProjection != nil || destination.data.MetricProjection == nil {
		t.Fatalf("source pin or mirror is not idempotent: writes %d/%d, metadata %v/%v", primary.commits, replica.commits,
			source.data.MetricDestinationUID, destination.data.MetricProjection)
	}
	if len(source.data.Tenants) != 3 || len(destination.data.Tenants) != 2 ||
		len(destination.data.Workloads) != 0 || len(destination.data.DatabaseLogs) != 0 ||
		len(destination.data.Routes) != 2 || len(source.data.Workloads) != 1 || len(source.data.DatabaseLogs) != 1 {
		t.Fatalf("metrics replica exported excess data or dropped legacy route evidence: %+v", destination.data)
	}
	before := resolvedMetrics(t, source, binding, 5, 18, 20)
	after := resolvedMetrics(t, destination, binding, 5, 18, 20)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("projection altered witness or freshness: source %+v, destination %+v", before, after)
	}
	assertMetricsError(t, destination, binding, 5, 18, 140, ErrStale)
	assertMetricsError(t, destination, legacy, 5, 18, 20, ErrStale)
	if err := Publish(t.Context(), replica, binding, func(context.Context) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ordinary publisher could overwrite the mirror: %v", err)
	}
	registry, err = source.Revoke(binding.Digest, binding.HTTPRoute.UID, binding.Revision)
	if err != nil {
		t.Fatal(err)
	}
	primary.replace(t, registry)
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertMetricsError(t, replica.snapshot(t), binding, 5, 18, 20, ErrStale)
}

func TestMetricsMirrorRecoversIndependentlyFromEitherCASFailure(t *testing.T) {
	for _, test := range []struct {
		name              string
		source, committed bool
	}{
		{name: "primary denied", source: true},
		{name: "primary response lost", source: true, committed: true},
		{name: "projection denied"},
		{name: "projection response lost", committed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			primary, replica := newMirrorStore(t, 510, New()), newMirrorStore(t, 511, New())
			failure := errors.New("failed registry update")
			failed := replica
			if test.source {
				failed = primary
			}
			failed.updateErr, failed.commitOnError = failure, test.committed
			if err := newTestMirror(t, primary, replica).Sync(t.Context()); !errors.Is(err, failure) {
				t.Fatalf("first sync = %v", err)
			}
			if test.source && replica.commits != 0 {
				t.Fatal("wrote destination before confirming the source pin")
			}
			failed.updateErr = nil
			if err := newTestMirror(t, primary, replica).Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			if primary.commits != 1 || replica.commits != 1 {
				t.Fatalf("recovery replayed a committed update: writes %d/%d", primary.commits, replica.commits)
			}
		})
	}
}

func TestMetricsMirrorRejectsRollbackAndReplacement(t *testing.T) {
	binding := fixtureBinding(1)
	registry := observeMetrics(t, New(), binding, 0)
	primary, replica := newMirrorStore(t, 520, registry), newMirrorStore(t, 521, New())
	m := newTestMirror(t, primary, replica)
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	pinned := primary.snapshot(t)
	advanced := observeMetrics(t, pinned, binding, 20)
	primary.replace(t, advanced)
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	current := replica.record
	primary.replace(t, pinned)
	if err := m.Sync(t.Context()); !errors.Is(err, ErrStale) || !matchesStoredRegistry(replica.record, current) {
		t.Fatalf("stale source rewrote destination: %v", err)
	}
	primary.replace(t, advanced)
	primary.record.UID = kubeobserve.UID(fixtureUID(530))
	if err := m.Sync(t.Context()); !errors.Is(err, ErrConflict) || !matchesStoredRegistry(replica.record, current) {
		t.Fatalf("different source UID advanced destination: %v", err)
	}
	primary.record.UID = m.sourceUID
	newReplica := newMirrorStore(t, 531, New())
	if err := newTestMirror(t, primary, newReplica).Sync(t.Context()); !errors.Is(err, ErrConflict) || newReplica.commits != 0 {
		t.Fatalf("replacement destination was pinned to an existing source: %v", err)
	}
	primary.readErr = errors.New("source unavailable")
	if err := m.Sync(t.Context()); !errors.Is(err, primary.readErr) || !matchesStoredRegistry(replica.record, current) {
		t.Fatalf("unavailable source changed destination: %v", err)
	}
}

func TestProjectedMetricsRequiresExpectedProvenance(t *testing.T) {
	primary, replica := newMirrorStore(t, 540, New()), newMirrorStore(t, 541, New())
	m := newTestMirror(t, primary, replica)
	fixture, swap := fixtureProjection(t)
	reader, err := NewProjectedMetrics(primary.record.UID)
	if err != nil {
		t.Fatal(err)
	}
	reader.path = fixture.path
	swap([]byte(replica.record.JSON), 0444)
	if _, err := reader.Read(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("uninitialized metrics projection was accepted: %v", err)
	}
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	swap([]byte(replica.record.JSON), 0444)
	if _, err := reader.Read(); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Read(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("single registry reader accepted the metrics-only replica: %v", err)
	}
	swap([]byte(primary.record.JSON), 0444)
	if _, err := reader.Read(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("metrics replica reader accepted the unprojected source: %v", err)
	}
	other := replica.snapshot(t).data
	other.MetricProjection = &metricProjection{SourceUID: primary.record.UID, DestinationUID: kubeobserve.UID(fixtureUID(542))}
	changed, err := checked(other)
	if err != nil {
		t.Fatal(err)
	}
	swap(encode(t, changed), 0444)
	if _, err := reader.Read(); !errors.Is(err, ErrStale) {
		t.Fatalf("projected reader accepted a destination change: %v", err)
	}
}

type mirrorStore struct {
	record             kubeobserve.ObservationRegistryRecord
	commits            int
	readErr, updateErr error
	commitOnError      bool
}

func newMirrorStore(t *testing.T, uid int, r *Registry) *mirrorStore {
	t.Helper()
	return &mirrorStore{record: kubeobserve.ObservationRegistryRecord{
		UID: kubeobserve.UID(fixtureUID(uid)), ResourceVersion: "initial", JSON: string(encode(t, r)),
	}}
}

func newTestMirror(t *testing.T, source, destination *mirrorStore) *MetricsMirror {
	t.Helper()
	m, err := NewMetricsMirror(source, destination, source.record.UID)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (s *mirrorStore) Read(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
	return s.record, s.readErr
}

func (s *mirrorStore) CompareAndSwap(_ context.Context, before kubeobserve.ObservationRegistryRecord, next string) error {
	if !matchesStoredRegistry(before, s.record) {
		return kubeobserve.ErrObservationRegistryConflict
	}
	if s.updateErr != nil && !s.commitOnError {
		return s.updateErr
	}
	s.commits++
	s.record.ResourceVersion = kubeobserve.ResourceVersion(strconv.Itoa(s.commits))
	s.record.JSON = next
	return s.updateErr
}

func (s *mirrorStore) snapshot(t *testing.T) *Registry {
	t.Helper()
	r, err := Decode([]byte(s.record.JSON))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (s *mirrorStore) replace(t *testing.T, r *Registry) {
	t.Helper()
	if err := s.CompareAndSwap(t.Context(), s.record, string(encode(t, r))); err != nil {
		t.Fatal(err)
	}
}
