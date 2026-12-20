// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"bytes"
	"io"
	"os"
	"sync"
)

// Projected reads the controller's public registry in a read-only Kubernetes
// volume. Kubelet switches ..data atomically. Each request opens the current
// file, including after a switch. A bad projection never serves cached data.
type Projected struct {
	mu       sync.Mutex
	path     string
	previous *Registry
	encoded  []byte
}

func NewProjected() *Projected {
	return &Projected{path: "/etc/iori/observations/registry.json"}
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
	if p.previous != nil && !next.follows(p.previous) {
		return nil, ErrStale
	}
	p.encoded, p.previous = raw, next
	return next, nil
}

// A volume update can skip intermediate snapshots. Tenant numbers never
// change hands and digest tombstones survive the lifetime of the registry.
func (r *Registry) follows(previous *Registry) bool {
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
	return true
}
