// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const maxMetricWindows = 64

// MetricInterval is a half-open interval in Unix seconds.
type MetricInterval struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

// MetricWindow restricts one route_binding to a half-open interval in Unix seconds.
type MetricWindow struct {
	Digest     string
	Start, End int64
}

// MetricsScope pins a query to the independently observed address, tenant and
// route bindings. Covered contains intervals for which every known component
// has coverage or verified retirement. Aggregations may omit incomplete buckets.
type MetricsScope struct {
	Address    kubeobserve.RouteReferenceAddress
	Tenant     Tenant
	Version    string
	ValidUntil time.Time
	Windows    []MetricWindow
	Covered    []MetricInterval
}

type metricsRouteRef struct {
	digest string
	stamp  routeStamp
	active bool
}

// ResolveMetrics resolves one environment from the verified registry alone.
// Proof freshness gates the entire scope, including historical windows. Only
// intersections with the requested [start, end) can be selected in VictoriaLogs.
func (r *Registry) ResolveMetrics(installationID, clusterID, environmentID string, start, end int64, now time.Time) (MetricsScope, error) {
	return r.ResolveMetricsAt(installationID, clusterID, environmentID, start, end, now, now)
}

// ResolveMetricsAt takes a separate reference time for a Gateway-authorized
// range. The caller validates queryAt against the proof for this exact query.
// Registry freshness and retirement observations still use the local clock.
func (r *Registry) ResolveMetricsAt(installationID, clusterID, environmentID string, start, end int64, queryAt, now time.Time) (MetricsScope, error) {
	at := now.UnixMilli()
	if !r.initialized() || !jwsv1.ValidID(installationID) || !jwsv1.ValidID(clusterID) || !jwsv1.ValidEnvironmentID(environmentID) ||
		start <= 0 || end <= start || end > queryAt.Unix() || at <= 0 || at > metricsTimeLimit {
		return MetricsScope{}, ErrInvalid
	}
	address, refs, err := r.data.metricsEnvironment(installationID, clusterID, environmentID)
	if err != nil {
		return MetricsScope{}, err
	}
	reserved := r.data.Tenants[tenantKey(address.AccountID, address.ApplicationID)]
	result := MetricsScope{Address: address, Tenant: reserved.Tenant}
	request := MetricInterval{Start: start, End: end}
	bindings := make(map[string]routeRecord, len(refs))
	components := make(map[string][]MetricInterval)
	latest := make(map[string]metricsRouteRef)
	for _, ref := range refs {
		proof, observed := r.data.MetricRoutes[ref.digest]
		withdrawnAt, withdrawn := r.data.MetricRevoked[ref.digest]
		if (observed && proof.ObservedAt > at) || withdrawnAt > at {
			return MetricsScope{}, ErrStale
		}
		if ref.active {
			if !observed || proof.Binding != r.data.Routes[ref.digest] || at >= proof.expiresAt() {
				return MetricsScope{}, ErrStale
			}
			expiresAt := time.UnixMilli(proof.expiresAt()).UTC()
			if result.ValidUntil.IsZero() || expiresAt.Before(result.ValidUntil) {
				result.ValidUntil = expiresAt
			}
			bindings[ref.digest] = proof.Binding
		}
		component := ref.stamp.ComponentID
		if prior, found := latest[component]; !found || ref.stamp.Revision.advances(prior.stamp.Revision) {
			latest[component] = ref
		}
		if withdrawn {
			continue
		}
		for _, known := range proof.Windows {
			window := intersectMetricInterval(request, known)
			if window.Start >= window.End {
				continue
			}
			if len(result.Windows) == maxMetricWindows {
				return MetricsScope{}, ErrTooLarge
			}
			result.Windows = append(result.Windows, MetricWindow{Digest: ref.digest, Start: window.Start, End: window.End})
			bindings[ref.digest] = proof.Binding
			components[component] = append(components[component], window)
		}
	}
	if result.ValidUntil.IsZero() || len(result.Windows) == 0 {
		return MetricsScope{}, ErrStale
	}
	slices.SortFunc(result.Windows, func(a, b MetricWindow) int {
		return cmp.Or(cmp.Compare(a.Digest, b.Digest), cmp.Compare(a.Start, b.Start))
	})
	result.Covered = r.data.metricCoverage(request, latest, components)
	result.Version, err = metricsVersion(installationID, clusterID, request, result, bindings)
	if err != nil {
		return MetricsScope{}, err
	}
	return result, nil
}

func (d document) metricsEnvironment(installationID, clusterID, environmentID string) (kubeobserve.RouteReferenceAddress, []metricsRouteRef, error) {
	match := func(stamp routeStamp) bool {
		return stamp.InstallationID == installationID && stamp.ClusterID == clusterID && stamp.EnvironmentID == environmentID
	}
	var refs []metricsRouteRef
	for digest, route := range d.Routes {
		if match(route.routeStamp) {
			refs = append(refs, metricsRouteRef{digest: digest, stamp: route.routeStamp, active: true})
		}
	}
	for digest, stamp := range d.Revoked {
		if match(stamp) {
			refs = append(refs, metricsRouteRef{digest: digest, stamp: stamp})
		}
	}
	if len(refs) == 0 {
		return kubeobserve.RouteReferenceAddress{}, nil, ErrStale
	}
	address := refs[0].stamp.routeScope.address()
	for _, ref := range refs[1:] {
		if ref.stamp.routeScope.address() != address {
			return kubeobserve.RouteReferenceAddress{}, nil, ErrConflict
		}
	}
	return address, refs, nil
}

func (d document) metricCoverage(request MetricInterval, latest map[string]metricsRouteRef, intervals map[string][]MetricInterval) []MetricInterval {
	covered := []MetricInterval{request}
	for component, ref := range latest {
		known := intervals[component]
		if at := d.MetricRevoked[ref.digest]; at != 0 {
			start := max(request.Start, ceilSeconds(at))
			if start < request.End {
				known = append(known, MetricInterval{Start: start, End: request.End})
			}
		}
		slices.SortFunc(known, func(a, b MetricInterval) int { return cmp.Compare(a.Start, b.Start) })
		merged := known[:0]
		for _, w := range known {
			merged = appendMetricInterval(merged, w)
		}
		covered = intersectMetricIntervals(covered, merged)
		if len(covered) == 0 {
			return nil
		}
	}
	return covered
}

func appendMetricInterval(intervals []MetricInterval, w MetricInterval) []MetricInterval {
	if n := len(intervals); n != 0 && w.Start <= intervals[n-1].End {
		intervals[n-1].End = max(intervals[n-1].End, w.End)
		return intervals
	}
	return append(intervals, w)
}

func intersectMetricIntervals(a, b []MetricInterval) []MetricInterval {
	var result []MetricInterval
	for i, j := 0, 0; i < len(a) && j < len(b); {
		w := intersectMetricInterval(a[i], b[j])
		if w.Start < w.End {
			result = append(result, w)
		}
		if a[i].End <= b[j].End {
			i++
		} else {
			j++
		}
	}
	return result
}

func intersectMetricInterval(a, b MetricInterval) MetricInterval {
	return MetricInterval{Start: max(a.Start, b.Start), End: min(a.End, b.End)}
}

func metricsVersion(installationID, clusterID string, request MetricInterval, scope MetricsScope, bindings map[string]routeRecord) (string, error) {
	// JSON sorts map keys, and Windows is already in digest and start order.
	identity := struct {
		Schema, InstallationID, ClusterID string
		Request                           MetricInterval
		Address                           kubeobserve.RouteReferenceAddress
		Tenant                            Tenant
		Bindings                          map[string]routeRecord
		Windows                           []MetricWindow
		Covered                           []MetricInterval
	}{
		Schema: "iori.observation.metrics.v1", InstallationID: installationID, ClusterID: clusterID, Request: request,
		Address: scope.Address, Tenant: scope.Tenant, Bindings: bindings, Windows: scope.Windows, Covered: scope.Covered,
	}
	data, err := json.Marshal(identity)
	if err != nil {
		return "", ErrInvalid
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}
