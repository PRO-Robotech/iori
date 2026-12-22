// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"maps"
	"reflect"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type metricProjection struct {
	SourceUID      kubeobserve.UID `json:"source_uid"`
	DestinationUID kubeobserve.UID `json:"destination_uid"`
}

// MetricsMirror copies durable route evidence to the metrics readers' namespace.
// The stores must verify the exact ConfigMaps and their installed ownership.
type MetricsMirror struct {
	source, destination Store
	sourceUID           kubeobserve.UID
}

func NewMetricsMirror(source, destination Store, sourceUID kubeobserve.UID) (*MetricsMirror, error) {
	if source == nil || destination == nil || !validUID(string(sourceUID)) {
		return nil, ErrInvalid
	}
	return &MetricsMirror{source: source, destination: destination, sourceUID: sourceUID}, nil
}

// Sync reads the committed source and atomically replaces the destination's
// data if it advances. The first sync pins the installation's destination UID
// in the source CAS. Repeating Sync recovers either committed write after a
// lost response. Copying evidence preserves its original freshness limits.
func (m *MetricsMirror) Sync(ctx context.Context) error {
	if m == nil {
		return ErrInvalid
	}
	return updateRegistry(ctx, m.destination, func(record kubeobserve.ObservationRegistryRecord, previous *Registry) (*Registry, error) {
		placement := metricProjection{SourceUID: m.sourceUID, DestinationUID: record.UID}
		if placement.SourceUID == placement.DestinationUID {
			return nil, ErrConflict
		}
		bootstrap := previous.data.MetricProjection == nil
		if bootstrap && !reflect.DeepEqual(previous.data, New().data) {
			return nil, ErrConflict
		}
		if !bootstrap && *previous.data.MetricProjection != placement {
			return nil, ErrConflict
		}
		source, err := m.readSource(ctx, record.UID, bootstrap)
		if err != nil {
			return nil, err
		}
		projected := source.data
		projected.Tenants = source.data.metricsTenants()
		projected.Workloads, projected.DatabaseLogs = nil, nil
		projected.MetricDestinationUID, projected.MetricProjection = "", &placement
		if reflect.DeepEqual(projected, previous.data) {
			return previous, nil
		}
		next, err := checked(projected)
		if err != nil {
			return nil, err
		}
		if !next.follows(previous) {
			return nil, ErrStale
		}
		return next, nil
	})
}

func (m *MetricsMirror) readSource(ctx context.Context, destinationUID kubeobserve.UID, bootstrap bool) (*Registry, error) {
	var source *Registry
	err := updateRegistry(ctx, m.source, func(record kubeobserve.ObservationRegistryRecord, current *Registry) (*Registry, error) {
		if record.UID != m.sourceUID || !current.writable() {
			return nil, ErrConflict
		}
		pinned := current.data.MetricDestinationUID
		if pinned == destinationUID {
			source = current
			return current, nil
		}
		if !bootstrap || pinned != "" {
			return nil, ErrConflict
		}
		data := current.data
		data.MetricDestinationUID = destinationUID
		next, err := checked(data)
		source = next
		return next, err
	})
	if err != nil {
		return nil, err
	}
	return source, nil
}

func (d document) metricsTenants() map[string]reservation {
	tenants := make(map[string]reservation)
	for _, route := range d.Routes {
		key := tenantKey(route.AccountID, route.ApplicationID)
		tenants[key] = d.Tenants[key]
	}
	for _, route := range d.Revoked {
		key := tenantKey(route.AccountID, route.ApplicationID)
		tenants[key] = d.Tenants[key]
	}
	return tenants
}

func (d document) validateProjection() error {
	if d.MetricDestinationUID != "" && (!validUID(string(d.MetricDestinationUID)) || d.MetricProjection != nil) {
		return ErrInvalid
	}
	if p := d.MetricProjection; p != nil && (!validUID(string(p.SourceUID)) || !validUID(string(p.DestinationUID)) || p.SourceUID == p.DestinationUID ||
		len(d.Workloads) != 0 || len(d.DatabaseLogs) != 0 || !maps.Equal(d.Tenants, d.metricsTenants())) {
		return ErrInvalid
	}
	return nil
}
