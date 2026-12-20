//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

// The controller owns every write, including initial creation, recovery
// after deletion, revocation, and closing active rules on shutdown.
func (m *cnpgWorkloadNetwork) run(ctx context.Context) {
	defer close(m.done)
	ticker := time.NewTicker(cnpgNetworkRecheckInterval)
	defer ticker.Stop()
	var after store.Address
	for ctx.Err() == nil {
		after = m.sweep(ctx, after)
	wait:
		for {
			select {
			case <-ctx.Done():
				break wait
			case <-ticker.C:
				break wait
			case address := <-m.wake:
				// This hint contains no policy coordinates. An empty queue
				// or a restart cannot prevent discovery from the WAL.
				m.reconcileAddress(ctx, address, nil)
			}
		}
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	grants, _ := m.kube.list(cleanup)
	for _, grant := range grants {
		if cleanup.Err() != nil {
			break
		}
		_ = m.kube.apply(cleanup, grant, false, false)
	}
}

func (m *cnpgWorkloadNetwork) sweep(ctx context.Context, after store.Address) store.Address {
	bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
	grants, err := m.kube.list(bounded)
	cancel()
	if err != nil {
		m.mu.Lock()
		clear(m.observed)
		m.mu.Unlock()
		return after
	}
	grouped := make(map[store.Address][]cnpgNetworkIntent)
	present := make(map[string]bool, len(grants))
	for _, grant := range grants {
		addr := grant.address()
		grouped[addr] = append(grouped[addr], grant)
		present[grant.name()] = true
	}
	m.mu.Lock()
	for name, seen := range m.observed {
		if !present[name] || !time.Now().Before(seen.until) {
			delete(m.observed, name)
		}
	}
	m.mu.Unlock()
	bounded, cancel = context.WithTimeout(ctx, m.kube.timeout)
	page, err := m.page(bounded, after)
	cancel()
	if err == nil {
		after = store.Address{}
		for _, address := range page {
			if _, known := grouped[address]; !known {
				grouped[address] = nil
			}
			after = address
		}
	}
	// Failure to discover new candidates cannot postpone withdrawal of
	// existing grants. A fresh source read checks each address independently.
	var workers errgroup.Group
	workers.SetLimit(4)
	for address, existing := range grouped {
		if ctx.Err() != nil {
			break
		}
		workers.Go(func() error {
			m.reconcileAddress(ctx, address, existing)
			return nil
		})
	}
	_ = workers.Wait()
	return after
}

func (m *cnpgWorkloadNetwork) reconcileAddress(ctx context.Context, address store.Address, existing []cnpgNetworkIntent) {
	read, cancel := context.WithTimeout(ctx, m.kube.timeout)
	desired, err := m.desired(read, address)
	if read.Err() != nil {
		err = dborderowner.ErrUnavailable
	}
	cancel()
	want := make(map[string]cnpgNetworkIntent, len(desired))
	for _, intent := range desired {
		if !intent.valid() || intent.address() != address || intent.NamespaceUID != m.kube.namespaceUID {
			err = dborderowner.ErrDenied
			break
		}
		want[intent.name()] = intent
	}
	for _, old := range existing {
		if _, matches := want[old.name()]; err != nil || !matches {
			m.withdraw(ctx, old, err == nil || errors.Is(err, dborderowner.ErrDenied))
		}
	}
	if err != nil || ctx.Err() != nil {
		return
	}
	for _, intent := range want {
		m.reconcile(ctx, intent)
	}
}

func (m *cnpgWorkloadNetwork) withdraw(ctx context.Context, intent cnpgNetworkIntent, remove bool) {
	m.mu.Lock()
	delete(m.observed, intent.name())
	m.mu.Unlock()
	cleanup, cancel := context.WithTimeout(ctx, m.kube.timeout)
	defer cancel()
	_ = m.kube.apply(cleanup, intent, false, remove)
}

func (m *cnpgWorkloadNetwork) reconcile(ctx context.Context, intent cnpgNetworkIntent) {
	bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
	defer cancel()
	until, err := m.verify(bounded, intent)
	if err != nil || !time.Now().Before(until) {
		m.withdraw(ctx, intent, errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound))
		return
	}
	live, stop := context.WithDeadline(bounded, until)
	defer stop()
	if err := m.kube.apply(live, intent, true, false); err != nil {
		m.withdraw(ctx, intent, false)
		return
	}
	observed, err := m.readIngress(live, intent)
	if err != nil || observed.uid == "" {
		m.withdraw(ctx, intent, false)
		return
	}
	confirmed, err := m.verify(live, intent)
	if err != nil || live.Err() != nil || !time.Now().Before(confirmed) {
		m.withdraw(ctx, intent, false)
		return
	}
	observed.until = until
	if confirmed.Before(until) {
		observed.until = confirmed
	}
	m.mu.Lock()
	m.observed[intent.name()] = observed
	close(m.changed)
	m.changed = make(chan struct{})
	m.mu.Unlock()
}
