// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

// RunInstallation reconciles an installation's targets until ctx is canceled.
// The ordinary discovery pass still validates all targets and controls readiness.
// While its effects are running, an additional pass uses listings to find new
// revisions and retry incomplete rollouts. The same worker handles all effects.
func (c *Controller) RunInstallation(ctx context.Context, interval time.Duration, emit func(Event), observe func(error)) error {
	if c == nil || c.account == nil || interval <= 0 || emit == nil {
		return errors.New("installation polling requires account discovery, a positive interval and an event sink")
	}
	if observe == nil {
		observe = func(error) {}
	}
	var ready installationReadiness
	for ctx.Err() == nil {
		startedAtBeginning := c.account.atStart()
		var discoveryErr error
		batch := c.discoverTargets(ctx, emit, func(err error) {
			discoveryErr = err
			observe(err)
		})
		// Use the extra listing only when the normal poll fit the account
		// discovery budget. It can then identify unchanged work in that pass.
		complete := startedAtBeginning && c.account.atStart() && discoveryErr == nil && ctx.Err() == nil
		if complete {
			ready = ready.orderBatch(batch)
		} else {
			// Keep no history across an incomplete walk or a discovery error.
			ready = nil
		}
		if complete && len(batch) > 1 {
			c.reconcileInstallationBatch(ctx, interval, batch, ready, emit, observe)
		} else {
			for _, target := range batch {
				c.attemptInstallationTarget(ctx, interval, target, false, ready, emit)
			}
		}
		if !waitForPoll(ctx, interval) {
			break
		}
	}
	return nil
}

func (a *accountDiscovery) atStart() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.scan.token == ""
}

// installationReadiness only affects queue order and extra attempts. It
// cannot satisfy an observation, skip ordinary reconciliation or grant an
// effect. It lives for one complete discovery interval and contains no
// owner handles. A restart simply loses this scheduling optimization.
type installationReadiness map[fenceproof.Address]pair

func (previous installationReadiness) orderBatch(batch []enrolledTarget) installationReadiness {
	recent := make(installationReadiness, len(batch))
	for i := range batch {
		hint := batch[i].candidate
		if last, ok := previous[hint.address()]; ok && last == hint.version() {
			recent[hint.address()] = last
		}
	}
	// Preserve the baseline order among fresh targets and among stable
	// targets. An initial listing with no history keeps its original order.
	slices.SortStableFunc(batch, func(a, b enrolledTarget) int {
		_, oldA := recent[a.candidate.address()]
		_, oldB := recent[b.candidate.address()]
		if oldA == oldB {
			return 0
		}
		if oldA {
			return 1
		}
		return -1
	})
	return recent
}

// A transient report failure on an already confirmed revision consumes
// its scheduling hint. The next ordinary pass will try it as unconfirmed
// unless another report has been accepted in the meantime.
func (recent installationReadiness) record(hint targetCandidate, confirmed bool) (retry bool) {
	if recent == nil {
		return !confirmed
	}
	key, version := hint.address(), hint.version()
	previous, found := recent[key]
	if confirmed {
		recent[key] = version
		return false
	}
	delete(recent, key)
	return !found || previous != version
}

type installationAttempt struct {
	hint       targetCandidate
	retryAfter time.Time
}

func (candidate targetCandidate) version() pair {
	return pair{Generation: candidate.summary.GetGeneration(), Revision: candidate.summary.GetRevision()}
}

func (c *Controller) reconcileInstallationBatch(ctx context.Context, interval time.Duration, batch []enrolledTarget, recent installationReadiness,
	emit func(Event), observe func(error),
) {
	scanCtx, stop := context.WithCancel(ctx)
	updates := make(chan []targetCandidate)
	stopped := make(chan struct{})
	var callbacks sync.Mutex
	emitEvent := func(event Event) {
		callbacks.Lock()
		defer callbacks.Unlock()
		emit(event)
	}
	discoveryFailure := func(event Event) {
		callbacks.Lock()
		defer callbacks.Unlock()
		if ctx.Err() == nil {
			c.account.mu.Lock()
			c.account.ready = false
			c.account.mu.Unlock()
			observe(event.Err)
			emit(event)
		}
	}
	go func() {
		defer close(stopped)
		c.scanInstallationUpdates(scanCtx, interval, updates, discoveryFailure, emitEvent)
	}()
	defer func() {
		stop()
		<-stopped
	}()

	attempts := make(map[string]installationAttempt, len(batch))
	waiting := make(map[string]*Enrollment, len(batch))
	for i := range batch {
		target := &batch[i]
		id := target.candidate.address().EnvironmentID
		attempts[id] = installationAttempt{hint: target.candidate}
		waiting[id] = &target.enrollment
	}
	var hints []targetCandidate
	for _, target := range batch {
		id := target.candidate.address().EnvironmentID
		delete(waiting, id)
		if ctx.Err() != nil || attempts[id].hint.version().advances(target.candidate.version()) {
			if release := target.enrollment.releaseInstallationOwner; release != nil {
				release()
			}
		} else {
			attempts[id] = c.attemptInstallationTarget(ctx, interval, target, false, recent, emitEvent)
		}
		if ctx.Err() != nil {
			continue
		}
		select {
		case hints = <-updates:
		default:
		}
		hint, found := nextInstallationUpdate(hints, attempts, time.Now())
		if !found {
			continue
		}
		// At most one priority attempt between ordinary targets. A steady
		// stream of updates cannot starve the rest of the discovered batch.
		id = hint.address().EnvironmentID
		attempts[id] = installationAttempt{hint: hint}
		if queued := waiting[id]; queued != nil && queued.releaseInstallationOwner != nil {
			queued.releaseInstallationOwner()
			queued.releaseInstallationOwner = nil
		}
		enrollment, ready, err := c.enrollCandidate(ctx, hint)
		if err != nil {
			attempts[id] = installationAttempt{hint: hint, retryAfter: time.Now().Add(interval)}
			discoveryFailure(hint.failure(err))
		}
		if ready {
			attempts[id] = c.attemptInstallationTarget(ctx, interval, enrolledTarget{hint, enrollment}, true, recent, emitEvent)
		}
	}
}

func (c *Controller) attemptInstallationTarget(ctx context.Context, interval time.Duration, target enrolledTarget,
	priority bool, recent installationReadiness, emit func(Event),
) installationAttempt {
	started := time.Now()
	ready := false
	target.enrollment.observeReady = func(accepted pair) {
		listed := target.candidate.version()
		ready = accepted.Generation == listed.Generation && accepted.Revision == listed.Revision
	}
	c.reconcileTarget(ctx, target.enrollment, emit)
	hint := target.candidate
	// Listing is a scheduling hint, never authority for the observed revision.
	// Do not conflate this interval with the time since the user submitted a spec.
	if !hint.listedAt.IsZero() && ctx.Err() == nil {
		slog.InfoContext(ctx, "installation target timing",
			"environment", target.enrollment.Address.EnvironmentID,
			"listed_generation", hint.version().Generation, "listed_revision", hint.version().Revision,
			"priority", priority, "listed_to_start_ms", started.Sub(hint.listedAt).Milliseconds(),
			"reconcile_ms", time.Since(started).Milliseconds(), "ready_report_accepted", ready)
	}
	attempt := installationAttempt{hint: hint}
	if recent.record(hint, ready) && target.enrollment.installationStatus != nil && target.enrollment.StatusReporter != nil {
		attempt.retryAfter = time.Now().Add(interval)
	}
	return attempt
}

func nextInstallationUpdate(hints []targetCandidate, attempts map[string]installationAttempt, now time.Time) (targetCandidate, bool) {
	var retry targetCandidate
	var retryAfter time.Time
	for _, hint := range hints {
		if hint.version().Revision <= 0 {
			continue
		}
		address := hint.address()
		attempt, found := attempts[address.EnvironmentID]
		if !found || (address == attempt.hint.address() && hint.version().advances(attempt.hint.version())) {
			return hint, true
		}
		if address == attempt.hint.address() && hint.version() == attempt.hint.version() &&
			!attempt.retryAfter.IsZero() && !now.Before(attempt.retryAfter) &&
			(retryAfter.IsZero() || attempt.retryAfter.Before(retryAfter)) {
			retry, retryAfter = hint, attempt.retryAfter
		}
	}
	return retry, !retryAfter.IsZero()
}

func (c *Controller) scanInstallationUpdates(ctx context.Context, interval time.Duration, updates chan<- []targetCandidate,
	discoveryFailure, emit func(Event),
) {
	// The account walk needs its own pagination state. Its observation can
	// invalidate readiness on failure, and only normal discovery restores it.
	account := &accountDiscovery{reader: c.account.reader, template: c.account.template}
	for waitForPoll(ctx, interval) {
		var hints []targetCandidate
		failed := false
		_ = c.walkTargets(ctx, account, func(candidate targetCandidate) error {
			hints = append(hints, candidate)
			return nil
		}, func(event Event) {
			if ctx.Err() != nil {
				return
			}
			if !failed {
				failed = true
				discoveryFailure(event)
			} else {
				emit(event)
			}
		})
		// Backpressure allows only one outstanding supplemental result, even
		// if the current target takes much longer than the polling interval.
		select {
		case updates <- hints:
		case <-ctx.Done():
			return
		}
	}
}

func waitForPoll(ctx context.Context, interval time.Duration) bool {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}
