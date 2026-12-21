//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (i cnpgNetworkIntent) address() store.Address {
	return store.Address{AccountID: i.Scope.AccountID, ProjectID: i.Scope.ProjectID,
		ApplicationID: i.Scope.ApplicationID, EnvironmentID: i.Scope.EnvironmentID}
}

// Delivery can expedite a scan of an address and wait for a publication
// from a reconciliation that starts after this wait begins.
func (m *cnpgWorkloadNetwork) awaitIngress(ctx context.Context, intent cnpgNetworkIntent, until time.Time) error {
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(until) || !intent.valid() || intent.NamespaceUID != m.namespaceUID {
		return dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	deadline, _ := ctx.Deadline()
	name := intent.name()
	m.mu.Lock()
	after := m.sequence
	m.mu.Unlock()
	m.notify(intent.address())
	for {
		m.mu.Lock()
		confirmed, changed := m.observed[name], m.changed
		select {
		case <-m.stopping:
			m.mu.Unlock()
			return dborderowner.ErrUnavailable
		default:
		}
		now := time.Now()
		current := confirmed.sequence > after && now.Before(confirmed.until) && now.Before(deadline) && ctx.Err() == nil
		m.mu.Unlock()
		if current {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return dborderowner.ErrUnavailable
		case <-m.stopping:
			return dborderowner.ErrUnavailable
		}
	}
}

type cnpgIngressObservation struct {
	uid, version string
	until        time.Time
	sequence     uint64
}

// Concurrent replicas share a single address hint. The queue is bounded
// because a full background pass will also discover a missed notification.
func (m *cnpgWorkloadNetwork) notify(address store.Address) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.queued == nil {
		m.queued = make(map[store.Address]bool)
	}
	if m.queued[address] {
		return
	}
	select {
	case m.wake <- address:
		m.queued[address] = true
	default:
	}
}
