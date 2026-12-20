// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

const (
	installationDatabaseScopeTimeout    = 20 * time.Second
	installationDatabaseScopeRetryDelay = time.Second
	installationDatabaseScopeRetryCap   = 30 * time.Second
)

type installationDatabaseScopeEntry struct {
	address    fenceproof.Address
	version    pair
	due        time.Time
	retryDelay time.Duration
	registered bool
}

// The scheduler publishes one current inventory and coalesces wakeups. Each
// entry belongs to one version of an uninterrupted assignment. A completion
// cannot satisfy a newer version or an assignment that disappeared and returned.
type installationDatabaseScopeWorker struct {
	reconcile func(context.Context, fenceproof.Address) error
	open      func(context.Context, fenceproof.Address, int64, int64) (InstallationDatabaseSession, error)
	wake      chan struct{}

	mu       sync.Mutex
	latest   map[fenceproof.Address]*installationDatabaseScopeEntry
	listedAt time.Time
	running  *installationDatabaseScopeEntry
	cancel   context.CancelFunc
	serving  *installationDatabaseScopeEntry
	revoke   context.CancelFunc
	owners   sync.WaitGroup
}

func newInstallationDatabaseScopeWorker(reconcile func(context.Context, fenceproof.Address) error) *installationDatabaseScopeWorker {
	if reconcile == nil {
		return nil
	}
	return &installationDatabaseScopeWorker{
		reconcile: reconcile,
		wake:      make(chan struct{}, 1),
	}
}

func (w *installationDatabaseScopeWorker) accept(now time.Time, candidates []targetCandidate) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	latest := make(map[fenceproof.Address]*installationDatabaseScopeEntry)
	for _, candidate := range candidates {
		if !candidate.foreign || candidate.summary.GetMode() != activeMode || candidate.summary.GetRevision() <= 0 {
			continue
		}
		address, version := candidate.address(), candidate.version()
		entry := w.latest[address]
		// A registration can succeed before the spec requests a database.
		if entry == nil || entry.version != version {
			entry = &installationDatabaseScopeEntry{address: address, version: version, due: now}
		}
		latest[address] = entry
	}
	if w.running != nil && latest[w.running.address] != w.running {
		w.cancel()
	}
	if w.serving != nil && latest[w.serving.address] != w.serving {
		w.revoke()
	}
	w.latest, w.listedAt = latest, now
	w.signal()
}

func (w *installationDatabaseScopeWorker) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *installationDatabaseScopeWorker) run(ctx context.Context) {
	defer w.owners.Wait()
	for ctx.Err() == nil {
		entry, attempt, acquire := w.next(ctx)
		if entry == nil {
			select {
			case <-ctx.Done():
			case <-w.wake:
			}
			continue
		}
		var session InstallationDatabaseSession
		err := attempt.Err()
		if err == nil {
			if acquire {
				session, err = w.open(attempt, entry.address, entry.version.Generation, entry.version.Revision)
			} else {
				err = w.reconcile(attempt, entry.address)
			}
		}
		if w.finish(ctx, entry, session, acquire, err != nil || attempt.Err() != nil) {
			slog.WarnContext(ctx, "installation database scope reconciliation failed")
		}
	}
}

func (w *installationDatabaseScopeWorker) next(ctx context.Context) (*installationDatabaseScopeEntry, context.Context, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var selected *installationDatabaseScopeEntry
	for _, entry := range w.latest {
		if entry.due.IsZero() || entry.due.After(w.listedAt) {
			continue
		}
		// Other environments can register while one owner occupies the slot.
		// An environment being drained cannot register the next lifetime.
		if w.serving != nil && (entry.registered || entry.address.EnvironmentID == w.serving.address.EnvironmentID) {
			continue
		}
		// Oldest due first, including environments waiting for their first
		// attempt. A repeatedly failing scope cannot cut ahead of them.
		if selected == nil || entry.due.Before(selected.due) ||
			(entry.due.Equal(selected.due) && entry.address.EnvironmentID < selected.address.EnvironmentID) {
			selected = entry
		}
	}
	if selected == nil {
		return nil, nil, false
	}
	attempt, cancel := context.WithTimeout(ctx, installationDatabaseScopeTimeout)
	w.running, w.cancel = selected, cancel
	return selected, attempt, w.open != nil && w.serving == nil
}

func (w *installationDatabaseScopeWorker) finish(ctx context.Context, entry *installationDatabaseScopeEntry,
	session InstallationDatabaseSession, acquire, failed bool,
) bool {
	unused := session.Release
	w.mu.Lock()
	defer func() {
		w.mu.Unlock()
		if unused != nil {
			unused()
		}
	}()
	w.cancel()
	w.running, w.cancel = nil, nil
	if ctx.Err() != nil || w.latest[entry.address] != entry {
		return false
	}
	if failed || (acquire && (session.Run == nil || !time.Now().Before(session.ValidUntil))) {
		entry.backoff()
		return true
	}
	entry.registered = true
	if w.open == nil {
		entry.due = time.Time{}
	}
	if acquire {
		lifetime, revoke := context.WithDeadline(ctx, session.ValidUntil)
		w.serving, w.revoke = entry, revoke
		unused = nil
		w.owners.Go(func() {
			w.serve(lifetime, revoke, entry, session)
		})
	}
	return false
}

func (w *installationDatabaseScopeWorker) serve(ctx context.Context, cancel context.CancelFunc,
	entry *installationDatabaseScopeEntry, session InstallationDatabaseSession,
) {
	if ctx.Err() == nil {
		_ = session.Run(ctx)
	}
	stop := ctx.Err()
	cancel()
	if session.Release != nil {
		session.Release()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.serving, w.revoke = nil, nil
	if w.latest[entry.address] == entry {
		// An unchanged scope goes behind any environment already waiting.
		// A worker that returned before expiry waits for a later inventory
		// and backs off, even when the runtime returned no error.
		if stop == context.DeadlineExceeded {
			entry.retryDelay, entry.due = 0, time.Now()
		} else {
			entry.backoff()
			if stop == nil {
				slog.WarnContext(ctx, "installation database owner stopped before its lease expired")
			}
		}
	}
	w.signal()
}

func (entry *installationDatabaseScopeEntry) backoff() {
	entry.retryDelay = min(max(2*entry.retryDelay, installationDatabaseScopeRetryDelay), installationDatabaseScopeRetryCap)
	entry.due = time.Now().Add(entry.retryDelay)
}
