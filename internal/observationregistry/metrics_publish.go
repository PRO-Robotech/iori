// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	MetricsProofLifetime = 2 * time.Minute
	metricsRefresh       = 15 * time.Second
	maxMetricsRetirePage = 16
)

var metricsTimeLimit = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()

type metricRoute struct {
	Binding    routeRecord      `json:"binding"`
	CheckedAt  int64            `json:"checked_at"`  // start of the latest verification, Unix milliseconds
	ObservedAt int64            `json:"observed_at"` // completion of that verification, Unix milliseconds
	Since      int64            `json:"since"`       // start of the current continuous interval, Unix seconds
	Windows    []MetricInterval `json:"windows,omitempty"`
}

func (m metricRoute) expiresAt() int64 {
	return m.CheckedAt + MetricsProofLifetime.Milliseconds()
}

func (m metricRoute) firstStart() int64 {
	if len(m.Windows) != 0 {
		return m.Windows[0].Start
	}
	return m.Since
}

func (m metricRoute) valid() bool {
	if !m.Binding.valid() || m.CheckedAt <= 0 || m.ObservedAt < m.CheckedAt || m.ObservedAt > metricsTimeLimit ||
		m.ObservedAt >= m.expiresAt() || m.Since <= 0 || m.Since > ceilSeconds(m.ObservedAt) {
		return false
	}
	through := m.CheckedAt / 1000
	var last MetricInterval
	for _, w := range m.Windows {
		if w.Start <= last.End || w.Start >= w.End || w.End > through {
			return false
		}
		last = w
	}
	if m.Since >= through {
		return true
	}
	return last.Start <= m.Since && last.End == through
}

func ceilSeconds(millis int64) int64 {
	return (millis + 999) / 1000
}

func ceilMillis(t time.Time) int64 {
	return t.Add(time.Millisecond - time.Nanosecond).UnixMilli()
}

func (d document) validateMetricRoutes() error {
	byComponent := make(map[routeScope][]metricRoute)
	for digest, observed := range d.MetricRoutes {
		if !observed.valid() {
			return ErrInvalid
		}
		if active, ok := d.Routes[digest]; ok {
			if !active.sameLifetime(observed.Binding) || !active.follows(observed.Binding) {
				return ErrConflict
			}
		} else {
			retired, ok := d.Revoked[digest]
			proved := observed.Binding
			if !ok || retired.routeOwner != proved.routeOwner || retired.RouteUID != proved.RouteUID || retired.GatewayUID != proved.GatewayUID ||
				!(routeRecord{routeStamp: retired}).follows(proved) {
				return ErrConflict
			}
		}
		scope := observed.Binding.routeScope
		byComponent[scope] = append(byComponent[scope], observed)
	}
	for digest, at := range d.MetricRevoked {
		if _, retired := d.Revoked[digest]; !retired || at < 0 || at > metricsTimeLimit ||
			(at != 0 && at < d.MetricRoutes[digest].ObservedAt) {
			return ErrInvalid
		}
	}
	for _, routes := range byComponent {
		if !metricLifetimesFollow(routes) {
			return ErrStale
		}
	}
	return nil
}

func metricLifetimesFollow(routes []metricRoute) bool {
	if len(routes) < 2 {
		return true
	}
	slices.SortFunc(routes, func(a, b metricRoute) int { return compareRevision(a.Binding.Revision, b.Binding.Revision) })
	previous := routes[0]
	namespaces := map[string]bool{previous.Binding.NamespaceUID: true}
	deployments := map[string]bool{previous.Binding.DeploymentUID: true}
	for _, current := range routes[1:] {
		a, b := previous.Binding, current.Binding
		if current.firstStart() < ceilSeconds(previous.ObservedAt) ||
			(a.NamespaceUID != b.NamespaceUID && namespaces[b.NamespaceUID]) ||
			(a.DeploymentUID != b.DeploymentUID && deployments[b.DeploymentUID]) {
			return false
		}
		namespaces[b.NamespaceUID] = true
		deployments[b.DeploymentUID] = true
		previous = current
	}
	return true
}

func compareRevision(a, b revision) int {
	return cmp.Or(cmp.Compare(a.Generation, b.Generation), cmp.Compare(a.Revision, b.Revision))
}

// PublishMetrics publishes the verified Vector binding and its metrics evidence
// together. Confirm must verify the exact binding against the live assignment
// and Kubernetes object identities on every attempt. An observation cannot
// establish ownership before its successful verification or after its recheck.
func PublishMetrics(ctx context.Context, store Store, binding kubeobserve.ManagedHTTPSAccessLogBinding, confirm func(context.Context) error) error {
	return publishMetrics(ctx, store, binding, confirm, time.Now)
}

func publishMetrics(ctx context.Context, store Store, binding kubeobserve.ManagedHTTPSAccessLogBinding, confirm func(context.Context) error, now func() time.Time) error {
	if confirm == nil || !validDigest(binding.Digest) || !recordFor(binding).valid() {
		return ErrInvalid
	}
	return updateRegistry(ctx, store, func(_ kubeobserve.ObservationRegistryRecord, registry *Registry) (*Registry, error) {
		next, err := registry.mergeVerified(binding)
		if err != nil {
			return nil, err
		}
		checkedAt := now().UnixMilli()
		if err := confirmObservation(ctx, confirm); err != nil {
			return nil, err
		}
		return next.recordMetricObservation(binding.Digest, checkedAt, ceilMillis(now()))
	})
}

func (r *Registry) recordMetricObservation(digest string, checkedAt, observedAt int64) (*Registry, error) {
	binding, active := r.data.Routes[digest]
	if !active || checkedAt <= 0 || observedAt < checkedAt || observedAt > metricsTimeLimit ||
		observedAt-checkedAt >= MetricsProofLifetime.Milliseconds() {
		return nil, ErrInvalid
	}
	old, known := r.data.MetricRoutes[digest]
	if known && (checkedAt < old.ObservedAt || (checkedAt == old.CheckedAt && binding != old.Binding)) {
		return nil, ErrStale
	}
	current := metricRoute{Binding: binding, CheckedAt: checkedAt, ObservedAt: observedAt,
		Since: ceilSeconds(observedAt), Windows: old.Windows}
	if known && old.Binding == binding && observedAt < old.expiresAt() {
		if checkedAt-old.CheckedAt < metricsRefresh.Milliseconds() {
			return r, nil
		}
		current.Since = old.Since
		if through := checkedAt / 1000; current.Since < through {
			current.Windows = appendMetricInterval(slices.Clone(old.Windows), MetricInterval{Start: current.Since, End: through})
		}
	}
	if current.CheckedAt == old.CheckedAt && current.ObservedAt == old.ObservedAt && current.Binding == old.Binding {
		return r, nil
	}
	next := r.data
	next.MetricRoutes = maps.Clone(next.MetricRoutes)
	if next.MetricRoutes == nil {
		next.MetricRoutes = make(map[string]metricRoute)
	}
	next.MetricRoutes[digest] = current
	return checked(next)
}

// ExpiredMetricsRoutes supplies one digest-ordered page for retirement checks.
// Entries without metrics observations also need verification after cutover.
func (r *Registry) ExpiredMetricsRoutes(installationID, clusterID, after string, now time.Time) ([]kubeobserve.ManagedHTTPSAccessLogBinding, error) {
	at := now.UnixMilli()
	if !r.writable() || !jwsv1.ValidID(installationID) || !jwsv1.ValidID(clusterID) || (after != "" && !validDigest(after)) ||
		at <= 0 || at > metricsTimeLimit {
		return nil, ErrInvalid
	}
	var digests []string
	for digest, route := range r.data.Routes {
		if digest > after && route.InstallationID == installationID && route.ClusterID == clusterID {
			if proof, observed := r.data.MetricRoutes[digest]; !observed || at >= proof.expiresAt() {
				digests = append(digests, digest)
			}
		}
	}
	slices.Sort(digests)
	digests = digests[:min(len(digests), maxMetricsRetirePage)]
	routes := make([]kubeobserve.ManagedHTTPSAccessLogBinding, 0, len(digests))
	for _, digest := range digests {
		routes = append(routes, r.data.Routes[digest].binding(digest))
	}
	return routes, nil
}

// RevokeMetrics retires the exact binding and records when its absence was
// confirmed. An already superseded binding retains its historical evidence.
// Confirm must verify absence at the exact placement before every CAS attempt.
func RevokeMetrics(ctx context.Context, store Store, binding kubeobserve.ManagedHTTPSAccessLogBinding, confirm func(context.Context) error) error {
	return revokeMetrics(ctx, store, binding, confirm, time.Now)
}

func revokeMetrics(ctx context.Context, store Store, binding kubeobserve.ManagedHTTPSAccessLogBinding, confirm func(context.Context) error, now func() time.Time) error {
	digest, expected := binding.Digest, recordFor(binding)
	if confirm == nil || !validDigest(digest) || !expected.valid() {
		return ErrInvalid
	}
	return updateRegistry(ctx, store, func(_ kubeobserve.ObservationRegistryRecord, registry *Registry) (*Registry, error) {
		if !registry.writable() {
			return nil, ErrInvalid
		}
		if active, found := registry.data.Routes[digest]; found {
			if active != expected {
				return nil, ErrStale
			}
		} else {
			at, withdrawn := registry.data.MetricRevoked[digest]
			if !withdrawn || registry.data.Revoked[digest] != expected.routeStamp {
				return nil, ErrStale
			}
			if at != 0 {
				return registry, nil
			}
			if !registry.data.MetricRoutes[digest].Binding.sameLifetime(expected) {
				return nil, ErrStale
			}
		}
		next, err := registry.retireRoute(digest, binding.HTTPRoute.UID, binding.Revision, false)
		if err != nil {
			return nil, err
		}
		if err := confirmObservation(ctx, confirm); err != nil {
			return nil, err
		}
		at := ceilMillis(now())
		if at <= 0 || at > metricsTimeLimit || at < next.data.MetricRoutes[digest].ObservedAt {
			return nil, ErrStale
		}
		data := next.data
		data.setMetricRevoked(digest, at)
		return &Registry{data: data}, nil
	})
}

func (d *document) setMetricRevoked(digest string, at int64) {
	d.MetricRevoked = maps.Clone(d.MetricRevoked)
	if d.MetricRevoked == nil {
		d.MetricRevoked = make(map[string]int64)
	}
	d.MetricRevoked[digest] = at
}
