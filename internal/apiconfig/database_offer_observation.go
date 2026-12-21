// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const databaseOfferCheckSlots = 3

type databaseOfferObservation struct {
	owner           context.Context
	until           time.Time
	refreshInterval time.Duration
}

// One reconciler observes installation readiness. Each caller still has its
// own registration, IAM and scope checks.
type databaseOfferReadiness struct {
	latest atomic.Pointer[databaseOfferObservation]

	mu             sync.Mutex
	started        uint64
	published      uint64
	revokedThrough uint64
}

type databaseOfferAttempt struct {
	id      uint64
	started time.Time
	failed  bool // protected by databaseOfferReadiness.mu
}

type databaseOfferFailureKey struct{}

func (r *databaseOfferReadiness) read(ctx context.Context) (time.Time, error) {
	current := r.latest.Load()
	if current == nil || ctx == nil || ctx.Err() != nil || current.owner.Err() != nil {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	until := current.until
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	if !time.Now().Before(until) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}

func (r *databaseOfferReadiness) revoke() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revokedThrough = r.started
	r.latest.Store(nil)
}

func (r *databaseOfferReadiness) checkComponents(registry func(context.Context) error, cnpg, bao func(context.Context) (time.Time, error)) func(context.Context) (time.Time, error) {
	return func(ctx context.Context) (time.Time, error) {
		fail, ok := ctx.Value(databaseOfferFailureKey{}).(func())
		if !ok {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		checked := func(check func(context.Context) (time.Time, error)) func(context.Context) (time.Time, error) {
			return func(ctx context.Context) (time.Time, error) {
				until, err := check(ctx)
				if err != nil || !time.Now().Before(until) {
					fail()
					return time.Time{}, dborderowner.ErrUnavailable
				}
				return until, nil
			}
		}
		return dborderbridge.CheckDatabaseProviderComponents(ctx, func(ctx context.Context) error {
			err := registry(ctx)
			if err != nil {
				fail()
			}
			return err
		}, checked(cnpg), checked(bao))
	}
}

func (r *databaseOfferReadiness) begin(overlapping bool) *databaseOfferAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	if overlapping && !r.canOverlapLocked() {
		return nil
	}
	r.started++
	return &databaseOfferAttempt{id: r.started, started: time.Now()}
}

func (r *databaseOfferReadiness) canOverlap() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.canOverlapLocked()
}

func (r *databaseOfferReadiness) canOverlapLocked() bool {
	return r.revokedThrough == 0 || r.latest.Load() != nil
}

func (r *databaseOfferReadiness) fail(attempt *databaseOfferAttempt) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failLocked(attempt)
}

func (r *databaseOfferReadiness) failLocked(attempt *databaseOfferAttempt) {
	if !attempt.failed {
		attempt.failed = true
		// A component failure invalidates the current proof and every
		// attempt already running, including one that started more recently.
		r.revokedThrough = r.started
		r.latest.Store(nil)
	}
}

func (r *databaseOfferReadiness) refresh(ctx context.Context, check func(context.Context) (time.Time, error)) {
	r.observe(ctx, r.begin(false), check)
}

func (r *databaseOfferReadiness) observe(ctx context.Context, attempt *databaseOfferAttempt, check func(context.Context) (time.Time, error)) bool {
	const minimumInterval = 750 * time.Millisecond
	bounded, cancel := context.WithDeadline(ctx, attempt.started.Add(dborderowner.DatabaseProviderProbeLifetime))
	defer cancel()
	expired := make(chan struct{})
	stopExpiry := context.AfterFunc(bounded, func() {
		defer close(expired)
		if bounded.Err() == context.DeadlineExceeded {
			r.fail(attempt)
		}
	})
	checkCtx := context.WithValue(bounded, databaseOfferFailureKey{}, func() { r.fail(attempt) })
	until, err := check(checkCtx)
	if !stopExpiry() {
		<-expired
	}
	deadline, _ := bounded.Deadline()
	if deadline.Before(until) {
		until = deadline
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil || bounded.Err() != nil || !time.Now().Before(until) {
		r.failLocked(attempt)
		return false
	}
	if attempt.id > r.revokedThrough && attempt.id > r.published {
		r.published = attempt.id
		reserve := max(time.Second, time.Since(attempt.started)+250*time.Millisecond)
		r.latest.Store(&databaseOfferObservation{
			owner: ctx, until: until, refreshInterval: max(minimumInterval, until.Sub(attempt.started)-reserve),
		})
	}
	return true
}

func (r *databaseOfferReadiness) run(ctx context.Context, check func(context.Context) (time.Time, error), renew func(context.Context)) {
	checks := []func(context.Context) (time.Time, error){check}
	if renew == nil {
		checks = append(checks, check, check)
	}
	r.runWithOverlap(ctx, checks, renew)
}

// Each check has its own slot and cannot overlap with itself. Only the first
// check can schedule a renewal, after its slot has finished observing.
func (r *databaseOfferReadiness) runWithOverlap(ctx context.Context, checks []func(context.Context) (time.Time, error), renew func(context.Context)) {
	if len(checks) == 0 || len(checks) > databaseOfferCheckSlots {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		r.revoke()
	}()
	type completion struct {
		slot int
		ok   bool
	}
	busy := make([]bool, len(checks))
	results := make(chan completion, len(checks))
	var active int
	var lastStart, retryAfter time.Time
	for ctx.Err() == nil {
		slot := slices.Index(busy, false)
		var timer *time.Timer
		var start <-chan time.Time
		if slot >= 0 && (active == 0 || r.canOverlap()) {
			interval := 800 * time.Millisecond
			if proof := r.latest.Load(); proof != nil {
				interval = proof.refreshInterval
			}
			due := lastStart.Add(interval)
			if retryAfter.After(due) {
				due = retryAfter
			}
			timer = time.NewTimer(time.Until(due))
			start = timer.C
		}
		select {
		case <-ctx.Done():
		case result := <-results:
			active--
			busy[result.slot] = false
			if !result.ok {
				retryAfter = time.Now().Add(time.Second)
			}
			if result.slot == 0 && renew != nil && ctx.Err() == nil {
				renew(ctx)
			}
		case <-start:
			if ctx.Err() == nil {
				attempt := r.begin(active != 0)
				if attempt == nil {
					break
				}
				lastStart = attempt.started
				busy[slot] = true
				active++
				workers.Go(func() {
					results <- completion{slot: slot, ok: r.observe(ctx, attempt, checks[slot])}
				})
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// Bound the proxy's provider observation by the local directory proof as
// well. The provider transport and its request binding stay per scope.
func (r *databaseOfferReadiness) boundProbe(probe dborderowner.DatabaseProviderProbe) dborderowner.DatabaseProviderProbe {
	return func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
		localUntil, err := r.read(ctx)
		if err != nil {
			return time.Time{}, err
		}
		ctx, cancel := context.WithDeadline(ctx, localUntil)
		defer cancel()
		until, err := probe(ctx, scope, class)
		if err != nil {
			return time.Time{}, err
		}
		currentUntil, err := r.read(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if currentUntil.Before(until) {
			until = currentUntil
		}
		return until, nil
	}
}
