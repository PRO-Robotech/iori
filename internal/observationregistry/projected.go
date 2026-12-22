// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"bytes"
	"io"
	"os"
	"slices"
	"sync"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// Projected reads the controller's public registry in a read-only Kubernetes
// volume. Kubelet switches ..data atomically. Each request opens the current
// file, including after a switch. A bad projection never serves cached data.
type Projected struct {
	mu        sync.Mutex
	path      string
	sourceUID kubeobserve.UID
	previous  *Registry
	encoded   []byte
}

func NewProjected() *Projected {
	return &Projected{path: "/etc/iori/observations/registry.json"}
}

// NewProjectedMetrics reads the metrics-only replica of the pinned source
// registry. Its path must be mounted from the controller's destination.
func NewProjectedMetrics(sourceUID kubeobserve.UID) (*Projected, error) {
	if !validUID(string(sourceUID)) {
		return nil, ErrInvalid
	}
	p := NewProjected()
	p.sourceUID = sourceUID
	return p, nil
}

func (p *Projected) Read() (*Registry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	file, err := os.Open(p.path)
	if err != nil {
		return nil, ErrInvalid
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 || info.Size() <= 0 || info.Size() >= MaxBytes {
		return nil, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, MaxBytes))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, ErrInvalid
	}
	if p.previous != nil && bytes.Equal(raw, p.encoded) {
		return p.previous, nil
	}
	next, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	projection := next.data.MetricProjection
	if (p.sourceUID == "" && projection != nil) ||
		(p.sourceUID != "" && (projection == nil || projection.SourceUID != p.sourceUID)) {
		return nil, ErrInvalid
	}
	if p.previous != nil && !next.follows(p.previous) {
		return nil, ErrStale
	}
	p.encoded, p.previous = raw, next
	return next, nil
}

// A volume update can skip intermediate snapshots. Tenant numbers never
// change hands and digest tombstones survive the lifetime of the registry.
func (r *Registry) follows(previous *Registry) bool {
	if pinned := previous.data.MetricDestinationUID; pinned != "" && r.data.MetricDestinationUID != pinned {
		return false
	}
	if placement := previous.data.MetricProjection; placement != nil &&
		(r.data.MetricProjection == nil || *r.data.MetricProjection != *placement) {
		return false
	}
	for key, reserved := range previous.data.Tenants {
		if r.data.Tenants[key] != reserved {
			return false
		}
	}
	for uid, old := range previous.data.Workloads {
		if current, ok := r.data.Workloads[uid]; ok && (!current.samePod(old) || current.ObservedAt < old.ObservedAt) {
			return false
		}
	}
	for digest, retired := range previous.data.Revoked {
		if r.data.Revoked[digest] != retired {
			return false
		}
	}
	for digest, old := range previous.data.Routes {
		if current, ok := r.data.Routes[digest]; ok {
			if !current.sameLifetime(old) || !current.follows(old) {
				return false
			}
			continue
		}
		retired, ok := r.data.Revoked[digest]
		if !ok || retired.routeOwner != old.routeOwner || retired.GatewayUID != old.GatewayUID || retired.RouteUID != old.RouteUID ||
			!(routeRecord{routeStamp: retired}).follows(old) {
			return false
		}
	}
	return r.metricsFollow(previous)
}

func (r *Registry) metricsFollow(previous *Registry) bool {
	for digest, at := range previous.data.MetricRevoked {
		if current, ok := r.data.MetricRevoked[digest]; !ok || (at != 0 && current != at) {
			return false
		}
	}
	for digest, current := range r.data.MetricRoutes {
		old, known := previous.data.MetricRoutes[digest]
		if _, retired := previous.data.Revoked[digest]; retired && (!known || !current.sameEvidence(old)) {
			return false
		}
	}
	for digest, old := range previous.data.MetricRoutes {
		if current, ok := r.data.MetricRoutes[digest]; !ok || !current.followsEvidence(old) {
			return false
		}
	}
	return true
}

func (m metricRoute) sameEvidence(old metricRoute) bool {
	return m.Binding == old.Binding && m.CheckedAt == old.CheckedAt && m.ObservedAt == old.ObservedAt &&
		m.Since == old.Since && slices.Equal(m.Windows, old.Windows)
}

func (m metricRoute) followsEvidence(old metricRoute) bool {
	if !m.Binding.sameLifetime(old.Binding) || !m.Binding.follows(old.Binding) ||
		m.CheckedAt < old.CheckedAt || m.ObservedAt < old.ObservedAt || m.Since < old.Since || len(m.Windows) < len(old.Windows) {
		return false
	}
	if m.CheckedAt == old.CheckedAt && m.ObservedAt == old.ObservedAt {
		return m.sameEvidence(old)
	}
	for i, interval := range old.Windows {
		current := m.Windows[i]
		if current.Start != interval.Start || current.End < interval.End ||
			(current.End > interval.End && (i < len(old.Windows)-1 || old.Since > interval.End)) {
			return false
		}
	}
	return true
}
