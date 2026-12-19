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
	generation int64
	due        time.Time // Zero once registration succeeds for this lifetime.
	retryDelay time.Duration
}

// The scheduler publishes one current inventory and coalesces wakeups. Each
// entry belongs to a single uninterrupted assignment lifetime, so a completion
// cannot satisfy a removal and reappearance that happened while it was running.
type installationDatabaseScopeWorker struct {
	reconcile func(context.Context, fenceproof.Address) error
	wake      chan struct{}

	mu       sync.Mutex
	latest   map[fenceproof.Address]*installationDatabaseScopeEntry
	listedAt time.Time
	running  *installationDatabaseScopeEntry
	cancel   context.CancelFunc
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
		address, generation := candidate.address(), candidate.summary.GetGeneration()
		entry := w.latest[address]
		if entry == nil || entry.generation != generation {
			entry = &installationDatabaseScopeEntry{address: address, generation: generation, due: now}
		}
		latest[address] = entry
	}
	if w.running != nil && latest[w.running.address] != w.running {
		w.cancel()
	}
	w.latest, w.listedAt = latest, now
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *installationDatabaseScopeWorker) run(ctx context.Context) {
	for ctx.Err() == nil {
		entry, attempt := w.next(ctx)
		if entry == nil {
			select {
			case <-ctx.Done():
			case <-w.wake:
			}
			continue
		}
		err := attempt.Err()
		if err == nil {
			err = w.reconcile(attempt, entry.address)
		}
		if w.finish(ctx, entry, err != nil || attempt.Err() != nil) {
			slog.WarnContext(ctx, "installation database scope reconciliation failed")
		}
	}
}

func (w *installationDatabaseScopeWorker) next(ctx context.Context) (*installationDatabaseScopeEntry, context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var selected *installationDatabaseScopeEntry
	for _, entry := range w.latest {
		if entry.due.IsZero() || entry.due.After(w.listedAt) {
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
		return nil, nil
	}
	attempt, cancel := context.WithTimeout(ctx, installationDatabaseScopeTimeout)
	w.running, w.cancel = selected, cancel
	return selected, attempt
}

func (w *installationDatabaseScopeWorker) finish(ctx context.Context, entry *installationDatabaseScopeEntry, failed bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cancel()
	w.running, w.cancel = nil, nil
	if ctx.Err() != nil || w.latest[entry.address] != entry {
		return false
	}
	if !failed {
		entry.due = time.Time{}
		return false
	}
	entry.retryDelay = min(max(2*entry.retryDelay, installationDatabaseScopeRetryDelay), installationDatabaseScopeRetryCap)
	entry.due = time.Now().Add(entry.retryDelay)
	return true
}
