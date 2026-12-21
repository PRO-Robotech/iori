//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

type nativeJobMigrationNetwork struct {
	kube *cnpgNetworkKubernetes
	wake chan struct{}

	mu           sync.Mutex
	changed      chan struct{}
	observations map[string]migrationIngressObservation
	stopped      bool
}

type migrationIngressObservation struct {
	intent    cnpgMigrationNetworkIntent
	startedAt time.Time
	err       error
}

type readMigrationNetworkIntents func(context.Context, string, int) ([]dbordereffect.CNPGMigrationNetworkRow, error)
type checkMigrationNetwork func(context.Context, cnpgMigrationNetworkIntent) error
type revokeCNPGMigrationNetworkLease func(context.Context, cnpgMigrationNetworkIntent) error

type migrationIngressClosure struct {
	intent cnpgMigrationNetworkIntent
	remove bool
	closed bool
}

// Each batch serializes work for a decision and lets independent decisions progress.
type migrationIngressBatch struct {
	byDecision map[string]int
	groups     [][]func()
}

func (b *migrationIngressBatch) add(intent cnpgMigrationNetworkIntent, run func()) {
	if b.byDecision == nil {
		b.byDecision = make(map[string]int)
	}
	id := intent.Lease.Key.DecisionID
	index, exists := b.byDecision[id]
	if !exists {
		index = len(b.groups)
		b.byDecision[id] = index
		b.groups = append(b.groups, nil)
	}
	b.groups[index] = append(b.groups[index], run)
}

func (b *migrationIngressBatch) run(ctx context.Context) {
	const concurrency = 4
	slots := make(chan struct{}, concurrency)
	var running sync.WaitGroup
	defer running.Wait()
	for _, group := range b.groups {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		running.Go(func() {
			defer func() { <-slots }()
			for _, reconcile := range group {
				if ctx.Err() != nil {
					return
				}
				reconcile()
			}
		})
	}
}

func newNativeJobMigrationNetwork(kube *cnpgNetworkKubernetes) *nativeJobMigrationNetwork {
	return &nativeJobMigrationNetwork{kube: kube, wake: make(chan struct{}, 1), changed: make(chan struct{}),
		observations: make(map[string]migrationIngressObservation)}
}

// wait wakes the controller after the lease and intent have been committed.
// Only the controller reads the installed policy before publishing a status.
// The controller owns both the write and its lifetime, including on restart.
func (m *nativeJobMigrationNetwork) wait(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest,
	witness workloadfederation.JobMigrationWitness,
) error {
	if ctx == nil || ctx.Err() != nil {
		return workloadfederation.ErrApprovalUnavailable
	}
	if !lease.Valid() || lease.Key.Database.Namespace.NamespaceUID != m.kube.namespaceUID || !time.Now().Before(lease.ExpiresAt) {
		return workloadfederation.ErrApprovalDenied
	}
	since := time.Now()
	select {
	case m.wake <- struct{}{}:
	default:
	}
	for {
		m.mu.Lock()
		result, changed, stopped := m.observations[lease.Key.DecisionID], m.changed, m.stopped
		m.mu.Unlock()
		if stopped || ctx.Err() != nil {
			return workloadfederation.ErrApprovalUnavailable
		}
		if !result.startedAt.Before(since) {
			if result.intent.Lease != lease || result.intent.Witness != witness || !time.Now().Before(lease.ExpiresAt) {
				return workloadfederation.ErrApprovalDenied
			}
			if result.err != nil {
				return result.err
			}
			open, err := m.readPublishedIngress(ctx, result.intent)
			if err != nil || !open || ctx.Err() != nil || !time.Now().Before(lease.ExpiresAt) {
				return workloadfederation.ErrApprovalUnavailable
			}
			m.mu.Lock()
			current := !m.stopped && m.observations[lease.Key.DecisionID].startedAt == result.startedAt
			m.mu.Unlock()
			if !current {
				continue
			}
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return workloadfederation.ErrApprovalUnavailable
		}
	}
}

func (m *nativeJobMigrationNetwork) start(ctx context.Context, read readMigrationNetworkIntents,
	check checkMigrationNetwork, revoke revokeCNPGMigrationNetworkLease,
) func() {
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer m.kube.client.CloseIdleConnections()
		defer m.shutdown(worker)
		ticker := time.NewTicker(cnpgNetworkRecheckInterval)
		defer ticker.Stop()
		for worker.Err() == nil {
			m.sweep(worker, read, check, revoke)
			select {
			case <-worker.Done():
				return
			case <-m.wake:
			case <-ticker.C:
			}
		}
	}()
	return sync.OnceFunc(func() {
		cancel()
		<-done
	})
}

func (m *nativeJobMigrationNetwork) shutdown(ctx context.Context) {
	m.mu.Lock()
	m.stopped = true
	close(m.changed)
	m.mu.Unlock()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	installed, err := m.installedIntents(cleanup)
	if err != nil {
		m.collectForWithdrawal(installed, nil)
	}
	var pending migrationIngressBatch
	for _, intent := range installed {
		pending.add(intent, func() { _ = m.closeGrant(cleanup, intent, false) })
	}
	pending.run(cleanup)
}

func (m *nativeJobMigrationNetwork) sweep(ctx context.Context, read readMigrationNetworkIntents,
	check checkMigrationNetwork, revoke revokeCNPGMigrationNetworkLease,
) {
	installed, listErr := m.installedIntents(ctx)
	if listErr != nil {
		m.collectForWithdrawal(installed, nil)
	}
	now := time.Now()
	var expired []migrationIngressClosure
	for _, intent := range installed {
		if !now.Before(intent.Lease.ExpiresAt) {
			expired = append(expired, migrationIngressClosure{intent: intent, remove: true})
		}
	}
	// The installed policy carries its own expiry. Start its cleanup before
	// consulting the journal or the authorization of any live lease.
	m.closePending(ctx, expired)
	blockedNames, blockedDecisions := make(map[string]bool), make(map[string]bool)
	for _, closure := range expired {
		if closure.closed {
			delete(installed, closure.intent.name())
		} else {
			blockedNames[closure.intent.name()] = true
			blockedDecisions[closure.intent.Lease.Key.DecisionID] = true
		}
	}

	m.mu.Lock()
	for id, observation := range m.observations {
		if !now.Before(observation.intent.Lease.ExpiresAt) {
			delete(m.observations, id)
		}
	}
	m.mu.Unlock()

	intents, sourceErr := m.durableIntents(ctx, read)
	if listErr != nil || sourceErr != nil {
		// A partial view can contribute exact objects for closure only.
		m.collectForWithdrawal(installed, intents)
		var closeKnown migrationIngressBatch
		for _, intent := range installed {
			closeKnown.add(intent, func() {
				started := time.Now()
				_ = m.closeGrant(ctx, intent, false)
				m.publish(intent, started, workloadfederation.ErrApprovalUnavailable)
			})
		}
		closeKnown.run(ctx)
		return
	}

	wantedNames := make(map[string]cnpgMigrationNetworkIntent, len(intents))
	wantedDecisions := make(map[string]bool, len(intents))
	for _, intent := range intents {
		if previous, exists := wantedNames[intent.name()]; exists && previous != intent {
			blockedNames[intent.name()] = true
		}
		wantedNames[intent.name()] = intent
		wantedDecisions[intent.Lease.Key.DecisionID] = true
	}
	var stale []migrationIngressClosure
	for name, intent := range installed {
		wanted, sameName := wantedNames[name]
		expired := !time.Now().Before(intent.Lease.ExpiresAt)
		if sameName && wanted == intent && !expired && !blockedNames[name] {
			continue
		}
		superseded := sameName || wantedDecisions[intent.Lease.Key.DecisionID]
		stale = append(stale, migrationIngressClosure{intent: intent, remove: superseded || expired})
	}
	// Close absent and superseded policies before the potentially slow live
	// authorization checks. A closed orphan retains its exact SQL fence input.
	m.closePending(ctx, stale)

	var pending migrationIngressBatch
	for _, closure := range stale {
		intent := closure.intent
		if closure.remove {
			if !closure.closed {
				blockedNames[intent.name()] = true
				blockedDecisions[intent.Lease.Key.DecisionID] = true
			}
			continue
		}
		m.publish(intent, time.Now(), workloadfederation.ErrApprovalUnavailable)
		if !closure.closed || revoke == nil {
			continue
		}
		pending.add(intent, func() {
			remaining := time.Until(intent.Lease.ExpiresAt)
			if remaining <= 0 {
				_ = m.closeGrant(ctx, intent, true)
				return
			}
			bounded, cancel := context.WithTimeout(ctx, min(remaining, workloaddelivery.MaxPrepareDuration))
			defer cancel()
			if migrationNetworkWithdrawal(bounded, check(bounded, intent)) {
				m.revokeClosed(ctx, intent, revoke)
			}
		})
	}
	for _, intent := range intents {
		pending.add(intent, func() {
			started := time.Now()
			if blockedNames[intent.name()] || blockedDecisions[intent.Lease.Key.DecisionID] {
				m.publish(intent, started, workloadfederation.ErrApprovalUnavailable)
				return
			}
			m.publish(intent, started, m.reconcile(ctx, intent, check, revoke))
		})
	}
	pending.run(ctx)
}

func (m *nativeJobMigrationNetwork) closePending(ctx context.Context, closures []migrationIngressClosure) {
	var pending migrationIngressBatch
	for i := range closures {
		closure := &closures[i]
		pending.add(closure.intent, func() {
			closure.closed = m.closeGrant(ctx, closure.intent, closure.remove) == nil
			if !closure.closed && closure.remove && ctx.Err() == nil {
				_ = m.closeGrant(ctx, closure.intent, false)
			}
		})
	}
	pending.run(ctx)
}

func (m *nativeJobMigrationNetwork) durableIntents(ctx context.Context,
	read readMigrationNetworkIntents,
) ([]cnpgMigrationNetworkIntent, error) {
	const size = dbordereffect.CNPGMigrationReconcileLimit
	var intents []cnpgMigrationNetworkIntent
	var after string
	for ctx.Err() == nil {
		bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
		rows, err := read(bounded, after, size)
		readErr := bounded.Err()
		cancel()
		if err != nil || readErr != nil || len(rows) > size {
			return intents, dborderowner.ErrUnavailable
		}
		for _, row := range rows {
			if row.DecisionID <= after {
				return intents, dborderowner.ErrUnavailable
			}
			after = row.DecisionID
			var intent cnpgMigrationNetworkIntent
			if !decodeDatabaseOwnerPacket(row.Intent, &intent) || !intent.valid() ||
				row.DecisionID != intent.Lease.Key.DecisionID || intent.targetNamespaceUID() != m.kube.namespaceUID {
				// One malformed record cannot open ingress or interrupt other leases.
				continue
			}
			intents = append(intents, intent)
		}
		if len(rows) < size {
			return intents, nil
		}
	}
	return intents, ctx.Err()
}

func (m *nativeJobMigrationNetwork) collectForWithdrawal(installed map[string]cnpgMigrationNetworkIntent, durable []cnpgMigrationNetworkIntent) {
	add := func(intent cnpgMigrationNetworkIntent) {
		if _, found := installed[intent.name()]; !found {
			installed[intent.name()] = intent
		}
	}
	for _, intent := range durable {
		add(intent)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, observation := range m.observations {
		add(observation.intent)
	}
}

func (m *nativeJobMigrationNetwork) installedIntents(ctx context.Context) (map[string]cnpgMigrationNetworkIntent, error) {
	bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
	defer cancel()
	installed := make(map[string]cnpgMigrationNetworkIntent)
	err := m.kube.visitPolicies(bounded, cnpgMigrationNetworkOwnerLabel+"=true", func(raw json.RawMessage) error {
		if intent, ok := decodeCNPGMigrationNetworkPolicy(raw, m.kube.namespaceUID); ok {
			installed[intent.name()] = intent
		}
		return nil
	})
	return installed, err
}

func (m *nativeJobMigrationNetwork) reconcile(ctx context.Context, intent cnpgMigrationNetworkIntent,
	check checkMigrationNetwork, revoke revokeCNPGMigrationNetworkLease,
) error {
	remaining := time.Until(intent.Lease.ExpiresAt)
	if remaining <= 0 {
		_ = m.closeGrant(ctx, intent, true)
		return workloadfederation.ErrApprovalDenied
	}
	bounded, cancel := context.WithTimeout(ctx, min(remaining, workloaddelivery.MaxPrepareDuration))
	defer cancel()
	if err := check(bounded, intent); err != nil {
		m.withdraw(ctx, intent, migrationNetworkWithdrawal(bounded, err), revoke)
		return err
	}
	previouslyOpen, err := m.observeIngress(bounded, intent)
	if err != nil {
		return errors.Join(workloadfederation.ErrApprovalUnavailable, err, m.closeGrant(ctx, intent, false))
	}
	mutation, stop := context.WithTimeout(bounded, m.kube.timeout)
	err = m.kube.apply(mutation, intent, true, false)
	stop()
	if err != nil {
		return errors.Join(workloadfederation.ErrApprovalUnavailable, err, m.closeGrant(ctx, intent, false))
	}
	if !previouslyOpen {
		if err := check(bounded, intent); err != nil {
			m.withdraw(ctx, intent, migrationNetworkWithdrawal(bounded, err), revoke)
			return err
		}
	}
	open, err := m.observeIngress(bounded, intent)
	if err != nil || !open || bounded.Err() != nil {
		return errors.Join(workloadfederation.ErrApprovalUnavailable, err, m.closeGrant(ctx, intent, false))
	}
	return nil
}

func (m *nativeJobMigrationNetwork) publish(intent cnpgMigrationNetworkIntent, started time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.observations[intent.Lease.Key.DecisionID] = migrationIngressObservation{intent: intent, startedAt: started, err: err}
	close(m.changed)
	m.changed = make(chan struct{})
}

func (m *nativeJobMigrationNetwork) observeIngress(ctx context.Context, intent cnpgMigrationNetworkIntent) (bool, error) {
	bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
	defer cancel()
	return m.kube.confirmMigrationIngress(bounded, intent)
}

func (m *nativeJobMigrationNetwork) readPublishedIngress(ctx context.Context, intent cnpgMigrationNetworkIntent) (bool, error) {
	bounded, cancel := context.WithTimeout(ctx, m.kube.timeout)
	defer cancel()
	token, err := m.kube.credentials(bounded)
	if err != nil || validateCNPGIngressControllerToken(token) != nil {
		return false, dborderowner.ErrUnavailable
	}
	if err := m.kube.readGuard(bounded, token, true); err != nil {
		return false, err
	}
	return m.kube.confirmMigrationIngress(bounded, intent)
}

func (m *nativeJobMigrationNetwork) closeGrant(ctx context.Context, intent cnpgMigrationNetworkIntent, remove bool) error {
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.kube.timeout)
	defer cancel()
	return m.kube.apply(bounded, intent, false, remove)
}

func migrationNetworkWithdrawal(ctx context.Context, err error) bool {
	return ctx.Err() == nil && (errors.Is(err, workloadfederation.ErrApprovalDenied) ||
		errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) ||
		errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale))
}

func (m *nativeJobMigrationNetwork) withdraw(ctx context.Context, intent cnpgMigrationNetworkIntent,
	confirmed bool, revoke revokeCNPGMigrationNetworkLease,
) {
	if err := m.closeGrant(ctx, intent, false); err != nil || !confirmed || revoke == nil {
		return
	}
	m.revokeClosed(ctx, intent, revoke)
}

func (m *nativeJobMigrationNetwork) revokeClosed(ctx context.Context, intent cnpgMigrationNetworkIntent, revoke revokeCNPGMigrationNetworkLease) {
	bounded, cancel := context.WithTimeout(ctx, workloaddelivery.MaxPrepareDuration)
	defer cancel()
	if err := revoke(bounded, intent); err != nil {
		// A closed policy retains the exact request for retrying the SQL fence.
		return
	}
	_ = m.closeGrant(ctx, intent, true)
}
