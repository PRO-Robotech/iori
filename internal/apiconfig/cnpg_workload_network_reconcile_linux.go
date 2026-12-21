//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"log/slog"
	"time"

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
				m.forgetHint(address)
				// This hint contains no policy coordinates. An empty queue
				// or a restart cannot prevent discovery from the WAL.
				if m.synced {
					m.reconcileAddress(ctx, cnpgNetworkCandidate{address: address}, m.existing(address))
				}
			}
		}
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	grants, err := m.kube.list(cleanup)
	if err != nil {
		grants = m.pendingClosure(grants)
	}
	for _, grant := range grants {
		if cleanup.Err() != nil {
			break
		}
		_ = m.kube.apply(cleanup, grant, false, false)
	}
}

// A failed paged LIST can still provide exact objects to close on a
// cold restart. Merge them only into the revocation set.
func (m *cnpgWorkloadNetwork) pendingClosure(partial []cnpgNetworkIntent) []cnpgNetworkIntent {
	m.mu.Lock()
	if m.known == nil {
		m.known = make(map[string]cnpgNetworkIntent)
	}
	for _, intent := range partial {
		m.known[intent.name()] = intent
	}
	m.mu.Unlock()
	return m.existing(store.Address{})
}

// Keep exact coordinates for revocation when LIST is unavailable. This
// cache is never a source of authority to grant or reopen access.
func (m *cnpgWorkloadNetwork) existing(address store.Address) []cnpgNetworkIntent {
	m.mu.Lock()
	defer m.mu.Unlock()
	var result []cnpgNetworkIntent
	for _, intent := range m.known {
		if address == (store.Address{}) || intent.address() == address {
			result = append(result, intent)
		}
	}
	return result
}

func (m *cnpgWorkloadNetwork) sweep(ctx context.Context, after store.Address) store.Address {
	bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
	grants, err := m.kube.list(bounded)
	cancel()
	m.synced = err == nil
	if err != nil {
		m.mu.Lock()
		clear(m.observed)
		m.mu.Unlock()
		for _, grant := range m.pendingClosure(grants) {
			if ctx.Err() != nil {
				break
			}
			m.withdraw(ctx, grant, false)
		}
		return after
	}
	grouped := make(map[store.Address][]cnpgNetworkIntent)
	known := make(map[string]cnpgNetworkIntent, len(grants))
	for _, grant := range grants {
		addr := grant.address()
		grouped[addr] = append(grouped[addr], grant)
		known[grant.name()] = grant
	}
	m.mu.Lock()
	m.known = known
	for name := range m.observed {
		if _, present := known[name]; !present {
			delete(m.observed, name)
		}
	}
	m.mu.Unlock()
	bounded, cancel = context.WithTimeout(ctx, m.kube.timeout)
	candidates := make(map[store.Address]cnpgNetworkCandidate)
	page, err := m.page(bounded, after)
	cancel()
	if err == nil {
		after = store.Address{}
		for _, candidate := range page {
			address := candidate.address
			candidates[address] = candidate
			if _, known := grouped[address]; !known {
				grouped[address] = nil
			}
			after = address
		}
	}
	// Failure to discover new candidates cannot postpone withdrawal of
	// existing grants. A fresh source read checks each address independently.
	m.dispatch(ctx, grouped, candidates)
	return after
}

func (m *cnpgWorkloadNetwork) forgetHint(address store.Address) {
	m.mu.Lock()
	delete(m.queued, address)
	m.mu.Unlock()
}

// Serialize changes per address. Give a waiting replica the next free
// slot instead of waiting for every address in an unrelated page.
func (m *cnpgWorkloadNetwork) dispatch(ctx context.Context, pending map[store.Address][]cnpgNetworkIntent, candidates map[store.Address]cnpgNetworkCandidate) {
	const concurrency = 4
	completed := make(chan store.Address, concurrency)
	// The value records a hint received during the active reconciliation.
	active := make(map[store.Address]bool)
	start := func(address store.Address) {
		if _, busy := active[address]; busy {
			active[address] = true
			return
		}
		existing, known := pending[address]
		if !known {
			existing = m.existing(address)
		}
		candidate := candidates[address]
		candidate.address = address
		delete(pending, address)
		active[address] = false
		go func() {
			defer func() { completed <- address }()
			m.reconcileAddress(ctx, candidate, existing)
		}()
	}
	finish := func(address store.Address) {
		recheck := active[address]
		delete(active, address)
		if recheck && ctx.Err() == nil {
			delete(candidates, address)
			start(address)
		}
	}
	// Bound priority work per sweep so a busy tenant cannot starve revocation.
	priority := m.wake
	budget := cap(priority)
	for (len(pending) > 0 || len(active) > 0) && ctx.Err() == nil {
		if len(active) == concurrency {
			finish(<-completed)
			continue
		}
		if budget == 0 {
			priority = nil
		}
		if len(pending) == 0 {
			select {
			case address := <-completed:
				finish(address)
			case address := <-priority:
				budget--
				m.forgetHint(address)
				start(address)
			case <-ctx.Done():
			}
			continue
		}
		select {
		case address := <-priority:
			budget--
			m.forgetHint(address)
			start(address)
		default:
			for address := range pending {
				start(address)
				break
			}
		}
	}
	for len(active) > 0 {
		finish(<-completed)
	}
}

func (m *cnpgWorkloadNetwork) reconcileAddress(ctx context.Context, candidate cnpgNetworkCandidate, existing []cnpgNetworkIntent) {
	address := candidate.address
	previous := make(map[string]cnpgIngressObservation, len(existing))
	m.mu.Lock()
	m.sequence++
	sequence := m.sequence
	// Keep prior UID and revision for the controller's stable rule check.
	// Withdraw the published results while that address is revalidated.
	for _, old := range existing {
		name := old.name()
		previous[name] = m.observed[name]
		delete(m.observed, name)
	}
	m.mu.Unlock()
	read, cancel := context.WithTimeout(ctx, m.kube.timeout)
	desired, err := m.desired(read, candidate)
	if read.Err() != nil {
		err = dborderowner.ErrUnavailable
	}
	cancel()
	want := make(map[string]cnpgNetworkIntent, len(desired))
	for _, intent := range desired {
		if !intent.valid() || intent.address() != address || intent.NamespaceUID != m.namespaceUID {
			err = dborderowner.ErrDenied
			break
		}
		want[intent.name()] = intent
	}
	revoked := true
	for _, old := range existing {
		if _, matches := want[old.name()]; err != nil || !matches {
			if !m.withdraw(ctx, old, err == nil || errors.Is(err, dborderowner.ErrDenied)) {
				revoked = false
			}
		}
	}
	if !revoked || err != nil || ctx.Err() != nil {
		return
	}
	for name, intent := range want {
		m.reconcile(ctx, intent, previous[name], sequence)
	}
}

func (m *cnpgWorkloadNetwork) withdraw(ctx context.Context, intent cnpgNetworkIntent, remove bool) bool {
	m.mu.Lock()
	delete(m.observed, intent.name())
	m.mu.Unlock()
	cleanup, cancel := context.WithTimeout(ctx, m.kube.timeout)
	defer cancel()
	if err := m.kube.apply(cleanup, intent, false, remove); err != nil {
		// Do not open a replacement until revocation was confirmed. A
		// rejected DELETE can still allow an exact ingress closure.
		if remove && cleanup.Err() == nil {
			_ = m.kube.apply(cleanup, intent, false, false)
		}
		slog.Warn("CNPG ingress revocation requires another reconciliation", "policy", intent.name())
		return false
	}
	if remove {
		m.mu.Lock()
		delete(m.known, intent.name())
		m.mu.Unlock()
	}
	return true
}

func (m *cnpgWorkloadNetwork) reconcile(ctx context.Context, intent cnpgNetworkIntent, previous cnpgIngressObservation, sequence uint64) {
	bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
	defer cancel()
	until, err := m.verify(bounded, intent)
	if err != nil || !time.Now().Before(until) {
		m.withdraw(ctx, intent, errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound))
		return
	}
	live, stop := context.WithDeadline(bounded, until)
	defer stop()
	if previous.uid != "" {
		// An unchanged rule still needs current authorization and a
		// fresh guard read. A new UID or revision takes the full path.
		current, err := m.kube.readIngress(live, intent)
		if err != nil || live.Err() != nil {
			m.withdraw(ctx, intent, false)
			return
		}
		if current.uid == previous.uid && current.version == previous.version {
			token, err := m.kube.credentials(live)
			if err != nil || validateCNPGIngressControllerToken(token) != nil || m.kube.probeGuard(live, token) != nil || live.Err() != nil {
				m.withdraw(ctx, intent, false)
				return
			}
			current.until, current.sequence = until, sequence
			m.publish(intent, current)
			return
		}
	}
	m.mu.Lock()
	if m.known == nil {
		m.known = make(map[string]cnpgNetworkIntent)
	}
	m.known[intent.name()] = intent
	m.mu.Unlock()
	if err := m.kube.apply(live, intent, true, false); err != nil {
		m.withdraw(ctx, intent, false)
		return
	}
	observed, err := m.kube.readIngress(live, intent)
	if err != nil || observed.uid == "" {
		m.withdraw(ctx, intent, false)
		return
	}
	confirmed, err := m.verify(live, intent)
	if err != nil || live.Err() != nil || !time.Now().Before(confirmed) {
		m.withdraw(ctx, intent, false)
		return
	}
	if confirmed.Before(until) {
		until = confirmed
	}
	observed.until, observed.sequence = until, sequence
	m.publish(intent, observed)
}

func (k *cnpgNetworkKubernetes) readIngress(ctx context.Context, intent cnpgNetworkIntent) (cnpgIngressObservation, error) {
	var none cnpgIngressObservation
	token, err := k.credentials(ctx)
	if err != nil || validateCNPGIngressControllerToken(token) != nil {
		return none, dborderowner.ErrUnavailable
	}
	if err := k.readGuard(ctx, token, false); err != nil {
		return none, err
	}
	object, found, err := k.read(ctx, token, cnpgNetworkPolicyPath+"/"+intent.name(), intent)
	if err != nil {
		return none, err
	}
	if !found || len(object.Spec.Ingress) == 0 {
		return none, nil
	}
	return cnpgIngressObservation{uid: object.Metadata.UID, version: object.Metadata.ResourceVersion}, nil
}

func (m *cnpgWorkloadNetwork) publish(intent cnpgNetworkIntent, observed cnpgIngressObservation) {
	m.mu.Lock()
	m.observed[intent.name()] = observed
	close(m.changed)
	m.changed = make(chan struct{})
	m.mu.Unlock()
}
