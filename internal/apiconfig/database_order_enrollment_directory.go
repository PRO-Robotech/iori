// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"container/list"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
)

// The scheduler can pin a SQL enrollment before a tenant has an OpenBao
// namespace. This directory stores hints only. Each response requires a new
// live assignment read, a matching native role pair and a WAL confirmation.
type databaseEnrollmentDirectory struct {
	targetID string
	reports  *DatabaseEnrollmentReports
	loadKeys func(context.Context, dborderbridge.ConfirmedScopeEnrollment) ([]dborderowner.Key, error)
	confirm  func(context.Context, dborderbridge.ConfirmedScopeEnrollment) (string, error)

	mu        sync.Mutex
	nextSweep time.Time
	pending   list.List
	byScope   map[dborderowner.Scope]*list.Element
}

type databaseEnrollmentEntry struct {
	confirmed dborderbridge.ConfirmedScopeEnrollment
	keys      []dborderowner.Key
}

func (w *loadedAssignmentInstallationWorkload) newDatabaseEnrollmentDirectory(registry *dborderbridge.InstallationRegistry) *databaseEnrollmentDirectory {
	return &databaseEnrollmentDirectory{
		targetID: registry.Workload.TargetID,
		loadKeys: func(ctx context.Context, confirmed dborderbridge.ConfirmedScopeEnrollment) ([]dborderowner.Key, error) {
			scope := confirmed.Binding.Scope
			if err := validateAssignmentDatabaseEnrollment(confirmed, scope, *registry); err != nil {
				return nil, err
			}
			// ReadBoundTarget checks the normalized spec, assignment, protected
			// targets and live workload identity against this enrollment.
			target, err := registry.ReadBoundTarget(ctx, confirmed.Binding)
			if err != nil {
				return nil, err
			}
			requests := target.GetCurrent().GetSpec().GetDatabaseRequests()
			if len(requests) > spec.MaxDatabaseRequests {
				return nil, dborderowner.ErrDenied
			}
			keys := make([]dborderowner.Key, 0, len(requests))
			for _, request := range requests {
				keys = append(keys, dborderowner.Key{Scope: scope, RequestID: request.GetId()})
			}
			return keys, nil
		},
		confirm: func(ctx context.Context, confirmed dborderbridge.ConfirmedScopeEnrollment) (string, error) {
			db, err := w.databaseOrderRegistrar()
			if err != nil {
				return "", err
			}
			return registry.ConfirmOpenBaoEnrollmentGeneration(ctx, confirmed, db, w.embedded.wal)
		},
	}
}

func (d *databaseEnrollmentDirectory) remember(ctx context.Context, confirmed dborderbridge.ConfirmedScopeEnrollment) error {
	scope := confirmed.Binding.Scope
	keys, err := d.loadKeys(ctx, confirmed)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	// Bound stale inventory even when the platform controller is offline.
	// No timer or independent maintenance worker is needed.
	if !now.Before(d.nextSweep) {
		for _, item := range d.byScope {
			if !now.Before(item.Value.(*databaseEnrollmentEntry).confirmed.Binding.ExpiresAt) {
				d.remove(item)
			}
		}
		d.nextSweep = now.Add(dborderowner.DatabaseProviderProbeLifetime)
	}
	previous := d.byScope[scope]
	if err != nil || len(keys) == 0 || !now.Before(confirmed.Binding.ExpiresAt) {
		if previous != nil {
			d.remove(previous)
		}
		if err == nil && !now.Before(confirmed.Binding.ExpiresAt) {
			return dborderowner.ErrUnavailable
		}
		return err
	}
	// Refresh the value in place to keep its position. A replacement
	// invalidates any response still being prepared from an earlier read.
	entry := &databaseEnrollmentEntry{confirmed: confirmed, keys: slices.Clone(keys)}
	if previous != nil {
		previous.Value = entry
		return nil
	}
	if d.byScope == nil {
		d.byScope = make(map[dborderowner.Scope]*list.Element)
	}
	d.byScope[scope] = d.pending.PushBack(entry)
	return nil
}

func (d *databaseEnrollmentDirectory) remove(item *list.Element) {
	delete(d.byScope, item.Value.(*databaseEnrollmentEntry).confirmed.Binding.Scope)
	d.pending.Remove(item)
}

// Select at most one candidate. Never perform PostgreSQL or Iori I/O under
// the lock. An unavailable scope must leave the next candidate a turn.
func (d *databaseEnrollmentDirectory) candidate(scope *dborderowner.Scope, allowed func(dborderowner.Scope) bool) *databaseEnrollmentEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if scope != nil {
		if item := d.byScope[*scope]; item != nil && allowed(*scope) {
			entry := item.Value.(*databaseEnrollmentEntry)
			if now.Before(entry.confirmed.Binding.ExpiresAt) {
				return entry
			}
			d.remove(item)
		}
		return nil
	}
	for item := d.pending.Front(); item != nil; {
		next := item.Next()
		entry := item.Value.(*databaseEnrollmentEntry)
		binding := entry.confirmed.Binding
		switch {
		case !now.Before(binding.ExpiresAt):
			d.remove(item)
		case allowed(binding.Scope):
			d.pending.MoveToBack(item)
			return entry
		}
		item = next
	}
	return nil
}

func (d *databaseEnrollmentDirectory) observe(ctx context.Context, entry *databaseEnrollmentEntry) (kindidentity.DatabaseEnrollmentConfirmation, error) {
	var none kindidentity.DatabaseEnrollmentConfirmation
	if entry == nil || d.confirm == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	binding := entry.confirmed.Binding
	started := time.Now().UTC()
	until := started.Add(dborderowner.DatabaseProviderProbeLifetime)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	if binding.ExpiresAt.Before(until) {
		until = binding.ExpiresAt
	}
	if !started.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	read, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	generation, err := d.confirm(read, entry.confirmed)
	if err != nil || !jwsv1.ValidJTI(generation) || read.Err() != nil || !time.Now().Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	return kindidentity.DatabaseEnrollmentConfirmation{
		Scope: binding.Scope, EnrollmentGeneration: generation, AssignmentID: d.targetID,
		AssignmentGeneration: binding.Generation, AssignmentRevision: binding.Revision,
		WorkloadServiceAccountID: binding.ServiceAccountID, WorkloadClientID: binding.ClientID,
		WALGeneration: entry.confirmed.Approval.Generation, ObservedAt: started, ValidUntil: until.UTC(),
	}, nil
}

// confirmCurrent is the local counterpart of the controller confirmation
// route. A report or writer read may only use an active, rechecked SQL pair.
func (d *databaseEnrollmentDirectory) confirmCurrent(ctx context.Context, scope dborderowner.Scope, generation string) (kindidentity.DatabaseEnrollmentConfirmation, error) {
	var none kindidentity.DatabaseEnrollmentConfirmation
	if d == nil || !jwsv1.ValidJTI(generation) || !dborderbridge.ValidNativePublicationScope(scope) {
		return none, dborderowner.ErrDenied
	}
	started := time.Now()
	entry := d.candidate(&scope, func(s dborderowner.Scope) bool { return s == scope })
	if entry == nil {
		return none, dborderowner.ErrUnavailable
	}
	observation, err := d.observe(ctx, entry)
	if err != nil {
		return none, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	current := d.byScope[scope]
	if current == nil || current.Value != entry || ctx.Err() != nil || !observation.ValidEnrollment(scope, generation, started, time.Now()) {
		return none, dborderowner.ErrUnavailable
	}
	return observation, nil
}
