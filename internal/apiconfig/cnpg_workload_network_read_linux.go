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

// Delivery can expedite a scan of an address. No desired state, permit,
// context, credential, callback or DSN crosses this boundary.
func (m *cnpgWorkloadNetwork) awaitIngress(ctx context.Context, intent cnpgNetworkIntent, until time.Time) error {
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(until) || !intent.valid() || intent.NamespaceUID != m.kube.namespaceUID {
		return dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	woken := false
	for {
		m.mu.Lock()
		confirmed, changed := m.observed[intent.name()], m.changed
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return dborderowner.ErrUnavailable
		case <-m.done:
			return dborderowner.ErrUnavailable
		default:
		}
		if time.Now().Before(confirmed.until) {
			current, err := m.readIngress(ctx, intent)
			if err != nil {
				return err
			}
			m.mu.Lock()
			stillCurrent := m.observed[intent.name()] == confirmed
			m.mu.Unlock()
			if stillCurrent && current.uid == confirmed.uid && current.version == confirmed.version && current.uid != "" &&
				ctx.Err() == nil && time.Now().Before(confirmed.until) {
				return nil
			}
		}
		if !woken {
			m.notify(intent.address())
			woken = true
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return dborderowner.ErrUnavailable
		case <-m.done:
			return dborderowner.ErrUnavailable
		}
	}
}

type cnpgIngressObservation struct {
	uid, version string
	until        time.Time
}

// Read the exact object and the enforcing policy. Only the controller
// performs the additional admission dry run before opening ingress.
func (m *cnpgWorkloadNetwork) readIngress(ctx context.Context, intent cnpgNetworkIntent) (cnpgIngressObservation, error) {
	var none cnpgIngressObservation
	token, err := m.kube.credentials(ctx)
	if err != nil || validateCNPGProxyToken(token) != nil {
		return none, dborderowner.ErrUnavailable
	}
	if err := m.kube.readGuard(ctx, token, false); err != nil {
		return none, err
	}
	object, found, err := m.kube.read(ctx, token, cnpgNetworkPolicyPath+"/"+intent.name(), intent)
	if err != nil {
		return none, err
	}
	if !found || len(object.Spec.Ingress) == 0 {
		return none, nil
	}
	return cnpgIngressObservation{uid: object.Metadata.UID, version: object.Metadata.ResourceVersion}, nil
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
