// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

var metricsEpoch = time.Unix(1_800_000_000, 0)

func TestResolveMetricsRequiresTwoMatchingObservationsAndPinsTheQuery(t *testing.T) {
	binding := fixtureBinding(1)
	start := metricsEpoch.Unix()
	legacy, tenant := publish(t, New(), binding)
	assertMetricsError(t, legacy, binding, 0, 19, 20, ErrStale)
	first, err := legacy.recordMetricObservation(binding.Digest, metricsEpoch.Add(100*time.Millisecond).UnixMilli(),
		metricsEpoch.Add(200*time.Millisecond).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	assertMetricsError(t, first, binding, 0, 19, 20, ErrStale)
	if next := observeMetrics(t, first, binding, 1); next != first {
		t.Fatal("observation within the refresh interval changed the snapshot")
	}

	observed := roundTrip(t, observeMetrics(t, first, binding, 20))
	result := resolvedMetrics(t, observed, binding, 0, 25, 25)
	want := MetricWindow{Digest: binding.Digest, Start: start + 1, End: start + 20}
	if result.Address != binding.Address || result.Tenant != tenant || !validDigest(result.Version) ||
		!slices.Equal(result.Windows, []MetricWindow{want}) ||
		!slices.Equal(result.Covered, []MetricInterval{{Start: want.Start, End: want.End}}) ||
		!result.ValidUntil.Equal(metricsEpoch.Add(140*time.Second)) {
		t.Fatalf("unexpected confirmed scope: %+v", result)
	}
	if route, ok := lookup(observed, binding); !ok || route.Tenant != tenant {
		t.Fatalf("Vector binding changed: %+v, available=%v", route, ok)
	}

	pinned := resolvedMetrics(t, observed, binding, 1, 19, 25)
	refreshed := observeMetrics(t, observed, binding, 36)
	current := resolvedMetrics(t, refreshed, binding, 1, 19, 36)
	if current.Version != pinned.Version || !current.ValidUntil.After(pinned.ValidUntil) {
		t.Fatalf("unchanged window or refreshed expiry lost: before %+v, after %+v", pinned, current)
	}
	if different := resolvedMetrics(t, refreshed, binding, 0, 19, 36); different.Version == current.Version {
		t.Fatal("version failed to pin the original requested bounds")
	}
	assertMetricsError(t, observed, binding, 1, 19, 140, ErrStale)
	assertMetricsError(t, observed, binding, 1, 19, 19, ErrStale)

	updated := binding
	updated.GatewayGeneration++
	updated.Revision.Revision++
	legacyUpdate, err := refreshed.mergeVerified(updated)
	if err != nil {
		t.Fatal(err)
	}
	assertMetricsError(t, legacyUpdate, updated, 1, 19, 37, ErrStale)
	observedUpdate := observeMetrics(t, legacyUpdate, updated, 40)
	if updatedScope := resolvedMetrics(t, observedUpdate, binding, 1, 19, 40); updatedScope.Version == current.Version {
		t.Fatal("version failed to pin a newly confirmed revision")
	}
}

func TestResolveMetricsAtSeparatesQueryTimeFromObservationFreshness(t *testing.T) {
	binding := fixtureBinding(1)
	observed := observeMetrics(t, observeMetrics(t, New(), binding, 0), binding, 20)
	start := metricsEpoch.Unix() + 1
	issued := metricsEpoch.Add(25 * time.Second)
	local := issued.Add(-2 * time.Second)
	assertMetricsError(t, observed, binding, 1, 25, 23, ErrInvalid)
	resolve := func(end int64, now time.Time) (MetricsScope, error) {
		return observed.ResolveMetricsAt(binding.InstallationID, binding.ClusterID, binding.Address.EnvironmentID,
			start, end, issued, now)
	}
	want := resolvedMetrics(t, observed, binding, 1, 25, 25)
	got, err := resolve(issued.Unix(), local)
	if err != nil || got.Version != want.Version || !slices.Equal(got.Covered, want.Covered) || !got.ValidUntil.Equal(want.ValidUntil) {
		t.Fatalf("clock skew changed the resolved range: got %+v, want %+v, err %v", got, want, err)
	}
	if _, err := resolve(issued.Unix()+1, local); !errors.Is(err, ErrInvalid) {
		t.Fatalf("end later than issuance: %v", err)
	}
	for _, now := range []time.Time{metricsEpoch.Add(19 * time.Second), want.ValidUntil} {
		if _, err := resolve(issued.Unix(), now); !errors.Is(err, ErrStale) {
			t.Fatalf("local clock %v failed to reject stale observation: %v", now, err)
		}
	}
}

func TestResolveMetricsKeepsVerifiedHistoryThroughDowntimeAndReplacement(t *testing.T) {
	old := fixtureBinding(1)
	t0 := metricsEpoch.Unix()
	live := observeMetrics(t, observeMetrics(t, New(), old, 0), old, 20)
	resumed := observeMetrics(t, live, old, 150)
	assertMetricsError(t, resumed, old, 30, 149, 150, ErrStale)
	resumed = observeMetrics(t, resumed, old, 170)
	newRoute := replacementFixture(old, 900)
	newRoute.DeploymentUID = fixtureUID(901)
	replacement := observeMetrics(t, resumed, newRoute, 175)
	if _, ok := lookup(replacement, old); ok {
		t.Fatal("superseded route still active for ingestion")
	}
	assertMetricsError(t, replacement, old, 30, 149, 175, ErrStale)
	replacement = roundTrip(t, observeMetrics(t, replacement, newRoute, 195))
	result := resolvedMetrics(t, replacement, old, 5, 200, 200)
	want := []MetricWindow{
		{Digest: old.Digest, Start: t0 + 5, End: t0 + 20},
		{Digest: old.Digest, Start: t0 + 150, End: t0 + 170},
		{Digest: newRoute.Digest, Start: t0 + 175, End: t0 + 195},
	}
	if !slices.Equal(result.Windows, want) || !slices.Equal(result.Covered, []MetricInterval{
		{Start: want[0].Start, End: want[0].End}, {Start: want[1].Start, End: want[1].End}, {Start: want[2].Start, End: want[2].End},
	}) {
		t.Fatalf("unexpected history or coverage: %+v", result)
	}
	old.Revision.Revision = newRoute.Revision.Revision + 1
	if _, err := replacement.mergeVerified(old); !errors.Is(err, ErrStale) {
		t.Fatalf("retired digest replay: %v", err)
	}
	rollback := replacementFixture(newRoute, 903)
	rollback.DeploymentUID = old.DeploymentUID
	candidate, err := replacement.mergeVerified(rollback)
	if err != nil {
		t.Fatal(err)
	}
	at := metricsEpoch.Add(220 * time.Second).UnixMilli()
	if next, err := candidate.recordMetricObservation(rollback.Digest, at, at); next != nil || !errors.Is(err, ErrStale) {
		t.Fatalf("reused older Deployment UID: %v", err)
	}
}

func TestMetricsCoverageRequiresEveryKnownComponent(t *testing.T) {
	left := fixtureBinding(1)
	right := inAccount(fixtureBinding(2), left)
	right.Address, right.ComponentID = left.Address, "worker"
	base := metricsEpoch.Unix()
	registry := observeMetrics(t, New(), left, 0)
	registry = observeMetrics(t, registry, right, 10)
	registry = observeMetrics(t, registry, right, 30)
	registry = observeMetrics(t, registry, left, 40)
	result := resolvedMetrics(t, registry, left, 5, 39, 40)
	if result.ValidUntil.Unix() != base+150 || !slices.Equal(result.Covered, []MetricInterval{{Start: base + 10, End: base + 30}}) ||
		len(result.Windows) != 2 {
		t.Fatalf("unexpected environment coverage: %+v", result)
	}
	assertMetricsError(t, registry, left, 5, 39, 150, ErrStale)
	legacy := inAccount(fixtureBinding(3), left)
	legacy.Address, legacy.ComponentID = left.Address, "admin"
	legacyRegistry, _ := publish(t, registry, legacy)
	assertMetricsError(t, legacyRegistry, left, 5, 39, 40, ErrStale)
	otherAccount := fixtureBinding(4)
	otherAccount.Address.EnvironmentID = left.Address.EnvironmentID
	ambiguous, _ := publish(t, registry, otherAccount)
	assertMetricsError(t, ambiguous, left, 5, 39, 40, ErrConflict)

	local, err := registry.Revoke(right.Digest, right.HTTPRoute.UID, right.Revision)
	if err != nil {
		t.Fatal(err)
	}
	result = resolvedMetrics(t, local, left, 5, 39, 40)
	if len(result.Windows) != 1 || result.Windows[0].Digest != left.Digest || len(result.Covered) != 0 {
		t.Fatalf("unconfirmed retirement created coverage: %+v", result)
	}

	store := &metricsStore{t: t, current: local}
	confirm := func(context.Context) error { return nil }
	clock := func() time.Time { return metricsEpoch.Add(45*time.Second + time.Millisecond) }
	for range 2 {
		if err := revokeMetrics(t.Context(), store, right, confirm, clock); err != nil {
			t.Fatal(err)
		}
	}
	if store.writes != 1 {
		t.Fatalf("verified retirement wrote %d snapshots", store.writes)
	}
	registry = observeMetrics(t, store.current, left, 60)
	result = resolvedMetrics(t, registry, left, 5, 50, 60)
	if len(result.Windows) != 1 || result.Windows[0].Digest != left.Digest ||
		!slices.Equal(result.Covered, []MetricInterval{{Start: base + 46, End: base + 50}}) {
		t.Fatalf("verified retirement did not bound coverage: %+v", result)
	}
}

func TestRevokeExpiredComponentRestoresMetricsForItsEnvironment(t *testing.T) {
	web := fixtureBinding(1)
	removed := inAccount(fixtureBinding(2), web)
	removed.Address, removed.ComponentID = web.Address, "other-web"
	registry := observeMetrics(t, New(), web, 0)
	registry = observeMetrics(t, registry, removed, 5)
	registry = observeMetrics(t, registry, web, 20)
	registry = observeMetrics(t, registry, removed, 25)
	registry = observeMetrics(t, registry, web, 100)
	registry = observeMetrics(t, registry, web, 140)
	assertMetricsError(t, registry, web, 135, 140, 146, ErrStale)
	page, err := registry.ExpiredMetricsRoutes(web.InstallationID, web.ClusterID, "", metricsEpoch.Add(146*time.Second))
	if err != nil || len(page) != 1 || page[0] != removed {
		t.Fatalf("expired component selection: %+v, %v", page, err)
	}
	store := &metricsStore{t: t, current: registry}
	err = revokeMetrics(t.Context(), store, page[0], func(context.Context) error { return nil },
		func() time.Time { return metricsEpoch.Add(146*time.Second + time.Millisecond) })
	if err != nil {
		t.Fatal(err)
	}
	registry = observeMetrics(t, store.current, web, 160)
	result := resolvedMetrics(t, registry, web, 140, 160, 160)
	base := metricsEpoch.Unix()
	if !slices.Equal(result.Windows, []MetricWindow{{Digest: web.Digest, Start: base + 140, End: base + 160}}) ||
		!slices.Equal(result.Covered, []MetricInterval{{Start: base + 147, End: base + 160}}) {
		t.Fatalf("unexpected environment coverage after retirement: %+v", result)
	}
}

func TestProjectionAndDecodeRejectChangedMetricsEvidence(t *testing.T) {
	binding := fixtureBinding(1)
	first := observeMetrics(t, New(), binding, 0)
	second := observeMetrics(t, first, binding, 20)
	third := observeMetrics(t, second, binding, 40)
	retired, err := third.Revoke(binding.Digest, binding.HTTPRoute.UID, binding.Revision)
	if err != nil {
		t.Fatal(err)
	}
	projected, swap := fixtureProjection(t)
	for _, step := range []struct {
		state *Registry
		want  error
	}{
		{state: third}, {state: second, want: ErrStale}, {state: first, want: ErrStale},
		{state: retired}, {state: third, want: ErrStale},
	} {
		swap(encode(t, step.state), 0444)
		if _, err := projected.Read(); !errors.Is(err, step.want) {
			t.Fatalf("projection returned %v, want %v", err, step.want)
		}
	}
	assertMetricsError(t, retired, binding, 5, 15, 42, ErrStale)

	raw := string(encode(t, third))
	for _, input := range []string{
		strings.Replace(raw, `"windows":[`, `"extra":false,"windows":[`, 1),
		strings.Replace(raw, `"windows":[`, `"windows":[],"windows":[`, 1),
		strings.Replace(raw, `"since":1800000000`, `"since":1800000100`, 1),
		strings.Replace(raw, `"end":1800000040`, `"end":1800000041`, 1),
	} {
		if input == raw {
			t.Fatal("no malformed registry generated")
		}
		if next, err := Decode([]byte(input)); next != nil || !errors.Is(err, ErrInvalid) {
			t.Fatalf("malformed metrics metadata allowed: %v", err)
		}
	}
}

func TestResolveMetricsRejectsMoreThan64Windows(t *testing.T) {
	binding := fixtureBinding(2)
	registry := New()
	for i := range 65 {
		at := int64(i) * 180
		registry = observeMetrics(t, registry, binding, at)
		registry = observeMetrics(t, registry, binding, at+20)
	}
	if got := resolvedMetrics(t, registry, binding, 180, 64*180+20, 64*180+30); len(got.Windows) != 64 {
		t.Fatalf("resolver allowed %d windows, want 64", len(got.Windows))
	}
	assertMetricsError(t, registry, binding, 0, 64*180+20, 64*180+20, ErrTooLarge)
}

func TestPublishMetricsReconfirmsAfterCASConflict(t *testing.T) {
	binding := fixtureBinding(1)
	record := storedRegistry(t, New(), "first")
	confirmed, writes := 0, 0
	store := registryStoreFixture{
		read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) { return record, nil },
		cas: func(_ context.Context, before kubeobserve.ObservationRegistryRecord, after string) error {
			writes++
			if confirmed != writes || !matchesStoredRegistry(before, record) {
				t.Fatal("write before current verification")
			}
			if _, err := Decode([]byte(after)); err != nil {
				t.Fatal(err)
			}
			record.ResourceVersion = "second"
			return kubeobserve.ErrObservationRegistryConflict
		},
	}
	denied := errors.New("route changed during CAS retry")
	confirm := func(context.Context) error {
		confirmed++
		if confirmed > 1 {
			return denied
		}
		return nil
	}
	if err := publishMetrics(t.Context(), store, binding, confirm, func() time.Time { return metricsEpoch }); !errors.Is(err, denied) || writes != 1 {
		t.Fatalf("publish after unsuccessful retry confirmation: writes %d, error %v", writes, err)
	}
	if recorded, err := Decode([]byte(record.JSON)); err != nil || len(recorded.data.MetricRoutes) != 0 {
		t.Fatalf("failed confirmation changed the registry: %v", err)
	}
}

func TestExpiredMetricsRoutesHonorsInstallationAndAdvancesItsCursor(t *testing.T) {
	view := New()
	for i := 1; i <= maxMetricsRetirePage+2; i++ {
		view = observeMetrics(t, view, fixtureBinding(i), 0)
	}
	fresh := fixtureBinding(maxMetricsRetirePage + 3)
	view = observeMetrics(t, view, fresh, 100)
	foreign := fixtureBinding(maxMetricsRetirePage + 4)
	foreign.ClusterID = "other-cluster"
	view, _ = publish(t, view, foreign)
	page, err := view.ExpiredMetricsRoutes(fresh.InstallationID, fresh.ClusterID, "", metricsEpoch.Add(MetricsProofLifetime))
	if err != nil || len(page) != maxMetricsRetirePage || page[0].Digest != fixtureDigest(1) ||
		page[len(page)-1].Digest != fixtureDigest(maxMetricsRetirePage) {
		t.Fatalf("first expired page has %d entries, error %v", len(page), err)
	}
	page, err = view.ExpiredMetricsRoutes(fresh.InstallationID, fresh.ClusterID, page[len(page)-1].Digest, metricsEpoch.Add(MetricsProofLifetime))
	if err != nil || len(page) != 2 || page[0].Digest != fixtureDigest(maxMetricsRetirePage+1) ||
		page[1].Digest != fixtureDigest(maxMetricsRetirePage+2) {
		t.Fatalf("second expired page has %d entries, error %v", len(page), err)
	}
}

func TestRevokeMetricsCannotWithdrawADifferentOrSupersededBinding(t *testing.T) {
	binding := fixtureBinding(1)
	first := observeMetrics(t, observeMetrics(t, New(), binding, 0), binding, 20)
	changed := binding
	changed.Revision.Revision++
	updated := observeMetrics(t, first, changed, 30)
	wrongScope := binding
	wrongScope.Address.ProjectID = "other-project"
	for _, test := range []struct {
		name    string
		current *Registry
		target  kubeobserve.ManagedHTTPSAccessLogBinding
	}{
		{name: "current revision advanced", current: updated, target: binding},
		{name: "same UID moved to different scope in candidate", current: first, target: wrongScope},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &metricsStore{t: t, current: test.current}
			err := RevokeMetrics(t.Context(), store, test.target, func(context.Context) error {
				t.Fatal("unmatched retirement reached the Kubernetes confirmation")
				return nil
			})
			if !errors.Is(err, ErrStale) || store.writes != 0 {
				t.Fatalf("unmatched retirement attempted a write: %v", err)
			}
		})
	}

	replacement := replacementFixture(binding, 902)
	updated = observeMetrics(t, first, replacement, 35)
	current := storedRegistry(t, first, "first")
	checks, writes := 0, 0
	store := registryStoreFixture{
		read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) { return current, nil },
		cas: func(context.Context, kubeobserve.ObservationRegistryRecord, string) error {
			writes++
			current = storedRegistry(t, updated, "replacement")
			return kubeobserve.ErrObservationRegistryConflict
		},
	}
	err := revokeMetrics(t.Context(), store, binding, func(context.Context) error { checks++; return nil },
		func() time.Time { return metricsEpoch.Add(36 * time.Second) })
	if !errors.Is(err, ErrStale) || checks != 1 || writes != 1 {
		t.Fatalf("revoke crossed a concurrent replacement: checks %d, CAS attempts %d, error %v", checks, writes, err)
	}
	result := resolvedMetrics(t, updated, replacement, 5, 19, 36)
	if len(result.Windows) != 1 || result.Windows[0].Digest != binding.Digest {
		t.Fatalf("concurrent replacement lost verified history: %+v", result)
	}
}

func observeMetrics(t *testing.T, registry *Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding, at int64) *Registry {
	t.Helper()
	store := &metricsStore{t: t, current: registry}
	err := publishMetrics(t.Context(), store, binding, func(context.Context) error { return nil },
		func() time.Time { return metricsEpoch.Add(time.Duration(at) * time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	return store.current
}

type metricsStore struct {
	t       *testing.T
	current *Registry
	writes  int
}

func (s *metricsStore) Read(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
	return storedRegistry(s.t, s.current, kubeobserve.ResourceVersion(strconv.Itoa(s.writes))), nil
}

func (s *metricsStore) CompareAndSwap(_ context.Context, before kubeobserve.ObservationRegistryRecord, after string) error {
	current, _ := s.Read(context.Background())
	if !matchesStoredRegistry(before, current) {
		return kubeobserve.ErrObservationRegistryConflict
	}
	next, err := Decode([]byte(after))
	if err != nil {
		return err
	}
	s.writes++
	s.current = next
	return nil
}

func resolvedMetrics(t *testing.T, registry *Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding, start, end, at int64) MetricsScope {
	t.Helper()
	base := metricsEpoch.Unix()
	result, err := registry.ResolveMetrics(binding.InstallationID, binding.ClusterID, binding.Address.EnvironmentID,
		base+start, base+end, time.Unix(base+at, 0))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func assertMetricsError(t *testing.T, registry *Registry, binding kubeobserve.ManagedHTTPSAccessLogBinding, start, end, at int64, want error) {
	t.Helper()
	base := metricsEpoch.Unix()
	result, err := registry.ResolveMetrics(binding.InstallationID, binding.ClusterID, binding.Address.EnvironmentID,
		base+start, base+end, time.Unix(base+at, 0))
	if !errors.Is(err, want) || result.Version != "" || len(result.Windows) != 0 {
		t.Fatalf("expected %v, got %+v and %v", want, result, err)
	}
}
