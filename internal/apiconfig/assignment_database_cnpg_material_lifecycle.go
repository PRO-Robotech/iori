// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	cnpgMaterialGrantLifetime = 5 * time.Second
	cnpgMaterialGrantRecheck  = time.Second
	cnpgMaterialGrantSweep    = 15 * time.Second
	cnpgMaterialGrantCleanup  = 3 * time.Second
)

type cnpgMaterialGrantIntent struct {
	order     dborderowner.EffectOrder
	namespace dbordereffect.NamespaceTarget
	purpose   string
	migration bool
}

type cnpgMaterialGrantAttempt struct {
	intent   cnpgMaterialGrantIntent
	cluster  string
	nonce    string
	until    time.Time
	ready    chan cnpgMaterialGrantAccess
	released chan struct{}
	closed   chan error
}

type cnpgMaterialGrantAccess struct {
	ctx context.Context
	err error
}

// readWithGrant requests a bounded read for an already selected order. It
// neither supplies executable work to the controller nor mutates Kubernetes.
func (m *cnpgMaterialGrants) readWithGrant(ctx context.Context, intent cnpgMaterialGrantIntent, read func(context.Context) error) error {
	if m == nil || ctx == nil || read == nil || intent.namespace.Namespace != cnpgMaterialGrantNamespace ||
		intent.namespace.NamespaceUID != m.namespaceUID {
		return dborderowner.ErrInvalid
	}
	target, err := dbordereffect.CNPGMaterialTargetForOrder(intent.namespace, intent.order)
	if err != nil {
		return err
	}
	slot, err := cnpgMaterialGrantSlot(target.ClusterName)
	if err != nil {
		return err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	until := time.Now().Add(cnpgMaterialGrantLifetime)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	attempt := &cnpgMaterialGrantAttempt{intent: intent, cluster: target.ClusterName, nonce: id.String(), until: until,
		ready: make(chan cnpgMaterialGrantAccess, 1), released: make(chan struct{}), closed: make(chan error, 1)}
	release := sync.OnceFunc(func() { close(attempt.released) })
	defer release()
	pending, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	select {
	case m.slots[slot] <- attempt:
	case <-pending.Done():
		return pending.Err()
	}
	select {
	case grant := <-attempt.ready:
		if grant.err != nil {
			return grant.err
		}
		readCtx, cancelRead := context.WithCancel(pending)
		stop := context.AfterFunc(grant.ctx, cancelRead)
		defer stop()
		defer cancelRead()
		if grant.ctx.Err() != nil || readCtx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		err = read(readCtx)
		if grant.ctx.Err() != nil || readCtx.Err() != nil {
			err = errors.Join(err, dborderowner.ErrUnavailable)
		}
	case <-pending.Done():
		return pending.Err()
	}
	release()
	// A successful response still requires positive readback of the revoke.
	select {
	case closeErr := <-attempt.closed:
		return errors.Join(err, closeErr)
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
}

// run belongs to the installed capture controller's listener group. The
// fixed slots are reconciled on startup and periodically even without traffic.
func (m *cnpgMaterialGrants) run(ctx context.Context) error {
	var workers sync.WaitGroup
	for i, attempts := range m.slots {
		name := cnpgMaterialGrantPrefix + string(cnpgMaterialGrantSlots[i])
		workers.Go(func() { m.runSlot(ctx, name, attempts) })
	}
	workers.Wait()
	return nil
}

func (m *cnpgMaterialGrants) runSlot(ctx context.Context, name string, attempts <-chan *cnpgMaterialGrantAttempt) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var backoff time.Duration
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case attempt := <-attempts:
			m.reconcileAttempt(ctx, name, attempt)
		case <-timer.C:
			cleanup, cancel := context.WithTimeout(ctx, cnpgMaterialGrantCleanup)
			err := m.reapSlot(cleanup, name, "")
			cancel()
			interval := cnpgMaterialGrantSweep
			if err != nil {
				backoff = min(cnpgMaterialGrantSweep, max(2*backoff, cnpgMaterialGrantRecheck))
				interval = backoff
			} else {
				backoff = 0
			}
			timer.Reset(interval)
		}
	}
}

func (m *cnpgMaterialGrants) reconcileAttempt(ctx context.Context, name string, attempt *cnpgMaterialGrantAttempt) {
	open, cancel := context.WithDeadline(ctx, attempt.until)
	access, err := m.openGrant(open, name, attempt)
	cancel()
	if err != nil {
		attempt.ready <- cnpgMaterialGrantAccess{err: err}
	} else {
		read, cancelRead := context.WithDeadline(ctx, access.until)
		attempt.ready <- cnpgMaterialGrantAccess{ctx: read}
		err = m.watchGrant(read, attempt, access.actor)
		cancelRead()
	}
	// Cleanup is independent of the request and survives a graceful process
	// stop. The periodic pass also handles a crash or an ambiguous API write.
	cleanup, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), cnpgMaterialGrantCleanup)
	defer cancelCleanup()
	attempt.closed <- errors.Join(err, m.reapSlot(cleanup, name, attempt.nonce))
}

type cnpgMaterialOpenedGrant struct {
	until time.Time
	actor dbordereffect.WriterIdentity
}

func (m *cnpgMaterialGrants) openGrant(ctx context.Context, name string, attempt *cnpgMaterialGrantAttempt) (cnpgMaterialOpenedGrant, error) {
	var empty cnpgMaterialOpenedGrant
	if attempt.ended(ctx) {
		return empty, dborderowner.ErrUnavailable
	}
	token, actor, owner, err := m.authenticate(ctx)
	if err != nil {
		return empty, err
	}
	intent := attempt.intent
	if err := m.reapSlot(ctx, name, ""); err != nil {
		return empty, err
	}
	if err := m.confirmGuard(ctx, token, intent.namespace, owner, actor, name, intent.migration); err != nil {
		return empty, err
	}
	confirmedUntil, err := m.confirm(ctx, intent, actor)
	until := attempt.until
	if confirmedUntil.Before(until) {
		until = confirmedUntil
	}
	if err != nil || attempt.ended(ctx) || !time.Now().Before(until) {
		return empty, errors.Join(err, dborderowner.ErrUnavailable)
	}
	lease, expire := context.WithDeadline(ctx, until)
	defer expire()
	role, binding, err := cnpgMaterialGrantObjects(intent.purpose, attempt.cluster, owner, attempt.nonce, until)
	if err != nil || role.Metadata.Name != name {
		return empty, dborderowner.ErrDenied
	}
	if err := m.waitAccess(lease, token, role, false); err != nil {
		return empty, err
	}
	if attempt.ended(lease) {
		return empty, dborderowner.ErrUnavailable
	}
	roles := cnpgMaterialGrantCollection("roles", cnpgMaterialGrantNamespace)
	bindings := cnpgMaterialGrantCollection("rolebindings", cnpgMaterialGrantNamespace)
	if err := m.create(lease, token, roles, role); err != nil {
		return empty, err
	}
	if attempt.ended(lease) {
		return empty, dborderowner.ErrUnavailable
	}
	if err := m.create(lease, token, bindings, binding); err != nil {
		return empty, err
	}
	if err := m.waitAccess(lease, token, role, true); err != nil {
		return empty, err
	}
	// Confirm both objects still refer to this attempt after RBAC convergence.
	for _, entry := range []struct {
		collection string
		grant      cnpgMaterialGrantObject
	}{{roles, role}, {bindings, binding}} {
		current, err := m.readSlotObject(lease, token, entry.collection, name)
		if err != nil || current == nil || !reflect.DeepEqual(current.object, entry.grant) {
			return empty, dborderowner.ErrUnavailable
		}
	}
	if attempt.ended(lease) {
		return empty, dborderowner.ErrUnavailable
	}
	return cnpgMaterialOpenedGrant{until: until, actor: actor}, nil
}

func (a *cnpgMaterialGrantAttempt) ended(ctx context.Context) bool {
	select {
	case <-a.released:
		return true
	default:
		return ctx.Err() != nil
	}
}

func (m *cnpgMaterialGrants) watchGrant(ctx context.Context, attempt *cnpgMaterialGrantAttempt, actor dbordereffect.WriterIdentity) error {
	ticker := time.NewTicker(cnpgMaterialGrantRecheck)
	defer ticker.Stop()
	deadline, _ := ctx.Deadline()
	for {
		select {
		case <-attempt.released:
			return ctx.Err()
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			check, cancel := context.WithTimeout(ctx, cnpgMaterialGrantRecheck)
			until, err := m.confirm(check, attempt.intent, actor)
			cancel()
			if err != nil || until.Before(deadline) || !time.Now().Before(until) {
				return errors.Join(err, dborderowner.ErrUnavailable)
			}
		}
	}
}

func (m *cnpgMaterialGrants) reapSlot(ctx context.Context, name, nonce string) error {
	token, err := m.credentials(ctx)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	roles := cnpgMaterialGrantCollection("roles", cnpgMaterialGrantNamespace)
	bindings := cnpgMaterialGrantCollection("rolebindings", cnpgMaterialGrantNamespace)
	role, err := m.readSlotObject(ctx, token, roles, name)
	if err != nil {
		return err
	}
	binding, err := m.readSlotObject(ctx, token, bindings, name)
	if err != nil || role == nil && binding == nil {
		return err
	}
	token, _, owner, err := m.authenticate(ctx)
	if err != nil {
		return err
	}
	observations := []*cnpgMaterialObservedGrant{binding, role}
	for _, observation := range observations {
		if observation == nil {
			continue
		}
		meta := observation.object.Metadata
		ownerMatches := meta.OwnerReferences[0] == owner
		expires, _ := time.Parse(time.RFC3339Nano, meta.Annotations[cnpgMaterialGrantExpires])
		if nonce != "" && (!ownerMatches || meta.Annotations[cnpgMaterialGrantLease] != nonce) ||
			!ownerMatches && time.Now().Before(expires) {
			return dborderowner.ErrUnavailable
		}
	}
	if err := m.deleteObserved(ctx, token, bindings, binding); err != nil {
		return err
	}
	if err := m.deleteObserved(ctx, token, roles, role); err != nil {
		return err
	}
	for _, observation := range observations {
		if observation == nil {
			continue
		}
		meta := observation.object.Metadata
		expires, _ := time.Parse(time.RFC3339Nano, meta.Annotations[cnpgMaterialGrantExpires])
		expected, _, err := cnpgMaterialGrantObjects(meta.Annotations[cnpgMaterialGrantPurpose], meta.Annotations[cnpgMaterialGrantOrder],
			meta.OwnerReferences[0], meta.Annotations[cnpgMaterialGrantLease], expires)
		if err != nil {
			return err
		}
		if err := m.waitAccess(ctx, token, expected, false); err != nil {
			return err
		}
	}
	return nil
}
