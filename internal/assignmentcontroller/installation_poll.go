// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

// RunInstallation reconciles an installation's targets until ctx is canceled.
// Native effects use the bounded installation scheduler. Other installation
// readers retain their serial owner-binding path.
func (c *Controller) RunInstallation(ctx context.Context, interval time.Duration, emit func(Event), observe func(error)) error {
	if c == nil || c.account == nil || interval <= 0 || emit == nil {
		return errors.New("installation polling requires account discovery, a positive interval and an event sink")
	}
	if observe == nil {
		observe = func(error) {}
	}
	if c.account.workloadFactory != nil {
		if !c.nativeRun.CompareAndSwap(false, true) {
			return errors.New("native installation reconciliation is already running")
		}
		defer c.nativeRun.Store(false)
		return c.runNativeInstallation(ctx, interval, emit, observe)
	}
	var ready installationReadiness
	for ctx.Err() == nil {
		startedAtBeginning := c.account.atStart()
		var discoveryErr error
		batch := c.discoverTargets(ctx, emit, func(err error) {
			discoveryErr = err
			if err != nil && ctx.Err() == nil {
				observe(err)
			}
		})
		finished := c.account.atStart() && discoveryErr == nil && ctx.Err() == nil
		if finished {
			observe(nil)
		}
		// Use the extra listing only when the normal poll fit the account
		// discovery budget. It can then identify unchanged work in that pass.
		complete := startedAtBeginning && finished
		if complete {
			ready = ready.orderBatch(batch)
		} else {
			// Keep no history across an incomplete walk or a discovery error.
			ready = nil
		}
		if len(batch) > 0 {
			c.reconcileInstallationBatch(ctx, interval, batch, ready, complete && len(batch) > 1, emit, observe)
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
	hint        targetCandidate
	retryAfter  time.Time
	convergedAt time.Time
	failed      bool
	https       installationHTTPSResult
}

type installationAttemptTiming struct {
	dispatchedAt, effectsStartedAt, reportStartedAt, reportAcceptedAt time.Time
	enrollment, effects, observation, reportRPC                       time.Duration
	reportCount                                                       int
	schedule                                                          installationScheduleTiming
	managedHTTPSStartedAt                                             time.Time
	managedHTTPS                                                      time.Duration
	managedHTTPSDeferred                                              bool
}

type installationScheduleTiming struct {
	queuedAt, scheduledAt, due, selectedAt time.Time
	reason                                 string
}

func (s installationScheduleTiming) logFields(listedAt, workerStarted time.Time) []any {
	if s.queuedAt.IsZero() {
		return nil
	}
	scheduledAfterQueue := s.queuedAt
	if s.scheduledAt.After(scheduledAfterQueue) {
		scheduledAfterQueue = s.scheduledAt
	}
	dueAfterQueue := scheduledAfterQueue
	if s.due.After(dueAfterQueue) {
		dueAfterQueue = s.due
	}
	return []any{
		"schedule_reason", s.reason,
		"listed_to_queue_ms", s.queuedAt.Sub(listedAt).Milliseconds(),
		"queued_before_schedule_ms", scheduledAfterQueue.Sub(s.queuedAt).Milliseconds(),
		"schedule_delay_ms", s.due.Sub(s.scheduledAt).Milliseconds(),
		"queued_until_due_ms", dueAfterQueue.Sub(scheduledAfterQueue).Milliseconds(),
		"ready_queue_ms", s.selectedAt.Sub(dueAfterQueue).Milliseconds(),
		"worker_handoff_ms", workerStarted.Sub(s.selectedAt).Milliseconds(),
	}
}

func (candidate targetCandidate) version() pair {
	return pair{Generation: candidate.summary.GetGeneration(), Revision: candidate.summary.GetRevision()}
}

func (c *Controller) reconcileInstallationBatch(ctx context.Context, interval time.Duration, batch []enrolledTarget, recent installationReadiness,
	prioritize bool, emit func(Event), observe func(error),
) {
	scanCtx, stop := context.WithCancel(ctx)
	var updates chan []targetCandidate
	if prioritize {
		updates = make(chan []targetCandidate)
	}
	preparations := make(chan func(), 1)
	stopped := make(chan struct{})
	callbacks := &installationDiscoveryCallbacks{ctx: ctx, account: c.account, emit: emit, observe: observe}
	go func() {
		defer close(stopped)
		c.scanInstallationUpdates(scanCtx, interval, updates, preparations, callbacks)
	}()
	defer func() {
		stop()
		<-stopped
	}()
	preparePending := func() {
		select {
		case prepare := <-preparations:
			prepare()
		default:
		}
	}

	attempts := make(map[string]installationAttempt, len(batch))
	waiting := make(map[string]*Enrollment, len(batch))
	for i := range batch {
		target := &batch[i]
		id := target.candidate.address().EnvironmentID
		attempts[id] = installationAttempt{hint: target.candidate}
		waiting[id] = &target.enrollment
	}
	var hints []targetCandidate
	usedNextPriority := false
	for index, target := range batch {
		preparePending()
		id := target.candidate.address().EnvironmentID
		delete(waiting, id)
		if ctx.Err() != nil || attempts[id].hint.version().advances(target.candidate.version()) {
			if release := target.enrollment.releaseInstallationOwner; release != nil {
				release()
			}
		} else {
			attempts[id] = c.attemptInstallationTarget(ctx, interval, target, false, recent, callbacks.event)
		}
		if ctx.Err() != nil {
			continue
		}
		preparePending()
		select {
		case hints = <-updates:
		default:
		}
		if usedNextPriority {
			usedNextPriority = false
			continue
		}
		hint, found := nextInstallationUpdate(hints, attempts, time.Now())
		if !found {
			continue
		}
		id = hint.address().EnvironmentID
		previous, known := attempts[id]
		attempt, reconciled := c.attemptInstallationUpdate(ctx, interval, hint, waiting[id], recent, callbacks)
		attempts[id] = attempt
		if !reconciled || attempt.retryAfter.IsZero() || index+1 == len(batch) ||
			(known && !hint.version().advances(previous.hint.version())) {
			continue
		}

		// An unresolved new revision can use the next ordinary position's
		// priority slot early if that ordinary revision was already confirmed.
		// The next ordinary position keeps its turn and spends its slot once.
		next := batch[index+1].candidate
		nextAddress := next.address()
		confirmed, found := recent[nextAddress]
		queued := attempts[nextAddress.EnvironmentID].hint
		if !found || confirmed != next.version() || queued.address() != nextAddress || queued.version() != next.version() {
			continue
		}
		retry, found := waitForInstallationRetry(ctx, updates, &hints, attempts, attempt, next)
		if found {
			id = retry.address().EnvironmentID
			attempts[id], _ = c.attemptInstallationUpdate(ctx, interval, retry, waiting[id], recent, callbacks)
			usedNextPriority = true
		}
	}
}

func (c *Controller) attemptInstallationUpdate(ctx context.Context, interval time.Duration, hint targetCandidate,
	queued *Enrollment, recent installationReadiness, callbacks *installationDiscoveryCallbacks,
) (installationAttempt, bool) {
	attempt := installationAttempt{hint: hint}
	if ctx.Err() != nil {
		return attempt, false
	}
	if queued != nil && queued.releaseInstallationOwner != nil {
		queued.releaseInstallationOwner()
		queued.releaseInstallationOwner = nil
	}
	enrollment, ready, err := c.enrollCandidate(ctx, hint)
	if err != nil {
		attempt.retryAfter = time.Now().Add(interval)
		callbacks.failure(hint.failure(err))
	}
	if ready {
		return c.attemptInstallationTarget(ctx, interval, enrolledTarget{hint, enrollment}, true, recent, callbacks.event), true
	}
	return attempt, false
}

func waitForInstallationRetry(ctx context.Context, updates <-chan []targetCandidate, hints *[]targetCandidate,
	attempts map[string]installationAttempt, retry installationAttempt, next targetCandidate,
) (targetCandidate, bool) {
	timer := time.NewTimer(time.Until(retry.retryAfter))
	defer timer.Stop()
	retryAddress, nextAddress := retry.hint.address(), next.address()
	for ctx.Err() == nil {
		select {
		case *hints = <-updates:
		default:
		}
		if slices.ContainsFunc(*hints, func(candidate targetCandidate) bool {
			address := candidate.address()
			return address.EnvironmentID == retryAddress.EnvironmentID && address != retryAddress
		}) {
			break
		}
		now := time.Now()
		if candidate, found := nextInstallationUpdate(*hints, attempts, now); found {
			if candidate.address() == retryAddress {
				return candidate, true
			}
			break
		}
		scheduled, found := nextInstallationUpdate(*hints, attempts, retry.retryAfter)
		if !now.Before(retry.retryAfter) || !found || !scheduled.listedAt.After(retry.hint.listedAt) ||
			scheduled.address() != retryAddress || scheduled.version() != retry.hint.version() {
			break
		}
		// A newer listing can invalidate the reason for delaying ordinary work.
		if slices.ContainsFunc(*hints, func(candidate targetCandidate) bool {
			address := candidate.address()
			return address.EnvironmentID == nextAddress.EnvironmentID &&
				(address != nextAddress || candidate.version() != next.version())
		}) {
			break
		}
		select {
		case *hints = <-updates:
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return targetCandidate{}, false
}

func (c *Controller) attemptInstallationTarget(ctx context.Context, interval time.Duration, target enrolledTarget,
	priority bool, recent installationReadiness, emit func(Event),
) installationAttempt {
	started := time.Now()
	var convergedAt time.Time
	var state string
	record := func(accepted pair, observedAt time.Time, acceptedState string) {
		listed := target.candidate.version()
		if accepted.Generation == listed.Generation && accepted.Revision == listed.Revision {
			convergedAt = observedAt
			state = acceptedState
		}
	}
	target.enrollment.observeReady = func(accepted pair, at time.Time) { record(accepted, at, "ready") }
	target.enrollment.observeSuspended = func(accepted pair, at time.Time) { record(accepted, at, "suspended") }
	reconcileErr := c.reconcileTarget(ctx, target.enrollment, emit)
	hint := target.candidate
	confirmed := !convergedAt.IsZero()
	logInstallationTargetTiming(ctx, hint, priority, started, state, reconcileErr != nil, target.enrollment.installationTiming)
	attempt := installationAttempt{hint: hint, convergedAt: convergedAt, failed: reconcileErr != nil}
	if recent.record(hint, confirmed) && target.enrollment.installationStatus != nil && target.enrollment.StatusReporter != nil {
		attempt.retryAfter = time.Now().Add(interval)
	}
	return attempt
}

func logInstallationTargetTiming(ctx context.Context, hint targetCandidate, priority bool, started time.Time,
	state string, failed bool, timing *installationAttemptTiming,
) {
	// Listing is a scheduling hint, never authority for the observed revision.
	// Do not conflate this interval with the time since the user submitted a spec.
	if hint.listedAt.IsZero() || ctx.Err() != nil {
		return
	}
	now := time.Now()
	fields := []any{"environment", hint.address().EnvironmentID,
		"listed_generation", hint.version().Generation, "listed_revision", hint.version().Revision,
		"priority", priority, "ready_report_accepted", state == "ready"}
	if state == "suspended" {
		fields = append(fields, "suspended_report_accepted", true)
	}
	if !started.IsZero() {
		fields = append(fields, "listed_to_start_ms", started.Sub(hint.listedAt).Milliseconds(),
			"reconcile_ms", now.Sub(started).Milliseconds())
	}
	if timing != nil {
		fields = append(fields, "listed_to_dispatch_ms", timing.dispatchedAt.Sub(hint.listedAt).Milliseconds(),
			"enrollment_ms", timing.enrollment.Milliseconds(), "reconcile_started", !started.IsZero(), "failed", failed)
		fields = append(fields, timing.schedule.logFields(hint.listedAt, timing.dispatchedAt)...)
		if !timing.effectsStartedAt.IsZero() {
			fields = append(fields, "pre_effect_checks_ms", timing.effectsStartedAt.Sub(started).Milliseconds(),
				"effects_ms", timing.effects.Milliseconds(), "observation_ms", timing.observation.Milliseconds())
		}
		if timing.reportCount != 0 {
			fields = append(fields, "report_count", timing.reportCount, "report_rpc_ms", timing.reportRPC.Milliseconds(),
				"report_started_after_dispatch_ms", timing.reportStartedAt.Sub(timing.dispatchedAt).Milliseconds())
		}
		if !timing.reportAcceptedAt.IsZero() {
			fields = append(fields, "report_accepted_after_dispatch_ms", timing.reportAcceptedAt.Sub(timing.dispatchedAt).Milliseconds(),
				"work_after_report_ms", now.Sub(timing.reportAcceptedAt).Milliseconds())
		}
		if !timing.managedHTTPSStartedAt.IsZero() {
			fields = append(fields, "managed_https_ms", timing.managedHTTPS.Milliseconds())
		}
		if timing.managedHTTPSDeferred {
			fields = append(fields, "managed_https_deferred", true)
		}
	}
	slog.InfoContext(ctx, "installation target timing", fields...)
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
