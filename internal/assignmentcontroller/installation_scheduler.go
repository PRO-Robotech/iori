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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	installationWorkers        = 4
	installationStatusRefresh  = statusevidence.Freshness / 3
	installationTargetRetryCap = 15 * time.Second
)

type installationApplication struct{ account, application string }

func installationApplicationOf(address fenceproof.Address) installationApplication {
	return installationApplication{address.AccountID, address.ApplicationID}
}

type installationListing struct {
	targets    []targetCandidate
	events     []Event
	err        error
	validation bool
	restarting bool
	replaced   bool
	deadline   time.Time
	advance    *nativeDiscoveryAdvance
	listTime   time.Duration
	checkTime  time.Duration
}

type installationValidation struct {
	basis      installationListing
	listedAt   time.Time
	startedAt  time.Time
	superseded bool
}

type queuedInstallationTarget struct {
	hint            targetCandidate
	sequence        uint64
	queuedAt        time.Time
	scheduledAt     time.Time
	due             time.Time
	convergedAt     time.Time
	activationReady bool
	retries         int
	running         bool
	runningRefresh  bool
	listed          bool
	httpsPublished  bool
	pendingHTTPS    *queuedInstallationHTTPS
}

type installationCompletion struct {
	attempt installationAttempt
	events  []Event
}

type installationWorkerEvent struct {
	preparedAccount string
	completion      *installationCompletion
	https           *installationHTTPSCompletion
}

type installationScheduler struct {
	targets        map[string]*queuedInstallationTarget
	apps           map[installationApplication]bool
	preparing      map[string]bool
	sequence       uint64
	refreshTurns   int
	rediscovering  installationApplication
	databaseScopes *installationDatabaseScopeWorker
	activeHTTPS    *activeInstallationHTTPS
}

func (c *Controller) runNativeInstallation(ctx context.Context, interval time.Duration, emit func(Event), observe func(error)) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()

	listings := make(chan installationListing)
	events := make(chan installationWorkerEvent, 2*installationWorkers)
	workers.Go(func() { c.listNativeInstallation(ctx, interval, listings) })
	if sweep := c.account.workloadFactory.SweepDatabaseMetrics; sweep != nil {
		workers.Go(func() { sweep(ctx) })
	}
	scheduler := installationScheduler{
		targets:        make(map[string]*queuedInstallationTarget),
		apps:           make(map[installationApplication]bool),
		preparing:      make(map[string]bool),
		databaseScopes: newInstallationDatabaseScopeWorker(c.account.workloadFactory.ReconcileDatabaseScope),
	}
	if scheduler.databaseScopes != nil {
		scheduler.databaseScopes.open = c.account.workloadFactory.OpenDatabaseScope
		workers.Go(func() { scheduler.databaseScopes.run(ctx) })
	}
	send := func(event installationWorkerEvent) {
		select {
		case events <- event:
		case <-ctx.Done():
		}
	}

	available := false
	for ctx.Err() == nil {
		var next time.Time
		if available {
			if target := scheduler.nextHTTPS(time.Now()); target != nil {
				hint, work, taskCtx := scheduler.startHTTPS(ctx, target)
				workers.Go(func() {
					err := c.runNativeHTTPS(taskCtx, hint, work)
					send(installationWorkerEvent{https: &installationHTTPSCompletion{hint: hint, err: err}})
				})
			}
			for len(scheduler.apps) < installationWorkers && ctx.Err() == nil {
				var target *queuedInstallationTarget
				target, next = scheduler.next(time.Now())
				if target == nil {
					break
				}
				hint := target.hint
				selectedAt := time.Now()
				schedule := target.scheduleTiming(selectedAt)
				scheduler.start(target, selectedAt)
				refresh := target.runningRefresh
				deferHTTPS := refresh && target.httpsPublished && hint.summary.GetMode() == activeMode
				workers.Go(func() {
					taskCtx, stop := context.WithCancel(ctx)
					defer stop()
					result := c.runNativeTarget(taskCtx, interval, hint, refresh, schedule, deferHTTPS, func() {
						if hint.summary.GetMode() == pendingMode {
							send(installationWorkerEvent{preparedAccount: hint.address().AccountID})
						}
					})
					send(installationWorkerEvent{completion: &result})
				})
			}
		}
		var timer *time.Timer
		var wake <-chan time.Time
		if !next.IsZero() {
			timer = time.NewTimer(time.Until(next))
			wake = timer.C
		}

		select {
		case <-ctx.Done():
		case <-wake:
		case event := <-events:
			switch {
			case event.completion != nil:
				result := event.completion
				scheduler.finish(time.Now(), interval, result.attempt)
				for _, event := range result.events {
					emit(event)
				}
			case event.https != nil:
				if scheduler.finishHTTPS(event.https.hint) && event.https.err != nil && ctx.Err() == nil {
					emit(event.https.hint.failure(event.https.err))
				}
			default:
				delete(scheduler.preparing, event.preparedAccount)
			}
		case listing := <-listings:
			for _, event := range listing.events {
				emit(event)
			}
			if listing.restarting {
				// A fresh walk must confirm this application's transition.
				// The other applications can still validate their own work.
				scheduler.rediscovering = installationApplicationOf(listing.advance.candidate.address())
				break
			}
			if listing.replaced {
				scheduler.rediscovering = installationApplication{}
				if listing.err == nil && !time.Now().Before(listing.deadline) {
					listing.err = context.DeadlineExceeded
				}
			}
			if !listing.validation || listing.replaced {
				if listing.err == nil {
					listing.err = scheduler.accept(time.Now(), listing.targets)
				}
				available = listing.err == nil
			}
			if ctx.Err() == nil && (listing.err != nil || (listing.validation && available)) {
				observe(listing.err)
				logNativeDiscovery(ctx, listing)
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
	return nil
}

// Distinguish a failing readiness walk from a worker deferral. Neither
// target contents nor underlying transport errors belong in this record.
func logNativeDiscovery(ctx context.Context, listing installationListing) {
	fields := []any{"validation", listing.validation, "replacement", listing.replaced, "list_ms", listing.listTime.Milliseconds()}
	if listing.validation {
		fields = append(fields, "validation_ms", listing.checkTime.Milliseconds())
	}
	if listing.err == nil {
		slog.InfoContext(ctx, "installation discovery confirmed", fields...)
		return
	}
	reason := "unconfirmed"
	switch {
	case errors.Is(listing.err, context.DeadlineExceeded), status.Code(listing.err) == codes.DeadlineExceeded:
		reason = "deadline"
	case status.Code(listing.err) == codes.PermissionDenied, status.Code(listing.err) == codes.Unauthenticated:
		reason = "access"
	case status.Code(listing.err) == codes.Unavailable:
		reason = "dependency"
	case errors.Is(listing.err, errRecoveryRequired):
		reason = "receipt"
	case errors.Is(listing.err, workloadfence.ErrStale):
		reason = "stale_slot"
	case errors.Is(listing.err, errTargetChanged):
		reason = "target_changed"
	case errors.Is(listing.err, errInstallationEnrollment):
		reason = "enrollment"
	case errors.Is(listing.err, errOwnerResponse):
		reason = "owner_response"
	}
	slog.WarnContext(ctx, "installation discovery failed", append(fields, "reason", reason)...)
}

func (c *Controller) runNativeTarget(ctx context.Context, interval time.Duration,
	hint targetCandidate, refresh bool, schedule installationScheduleTiming, deferHTTPS bool, prepared func(),
) installationCompletion {
	result := installationCompletion{attempt: installationAttempt{hint: hint}}
	timing := &installationAttemptTiming{dispatchedAt: time.Now(), schedule: schedule}
	enrollment, ready, err := c.enrollCandidate(ctx, hint)
	timing.enrollment = time.Since(timing.dispatchedAt)
	prepared()
	if err == nil && ready {
		enrollment.installationTiming = timing
		https := installationHTTPSResult{deferRefresh: deferHTTPS}
		enrollment.installationHTTPSResult = &https
		result.attempt = c.attemptInstallationTarget(ctx, interval, enrolledTarget{hint, enrollment}, refresh, nil, func(event Event) {
			result.events = append(result.events, event)
		})
		result.attempt.https = https
	} else {
		if err != nil && ctx.Err() == nil {
			result.events = append(result.events, hint.failure(err))
		}
		logInstallationTargetTiming(ctx, hint, refresh, time.Time{}, "", err != nil, timing)
	}
	return result
}

// Only a complete, live-validated discovery marks the installation ready.
// Listed targets can be queued independently because each worker obtains and
// checks its own current enrollment before attempting any effect.
func (c *Controller) listNativeInstallation(ctx context.Context, interval time.Duration, output chan<- installationListing) {
	ctx = controllertarget.WithInstallationDiscoveryReadRetries(ctx)
	var validator sync.WaitGroup
	defer validator.Wait()
	checked := make(chan installationListing, 1)
	var pending *installationValidation
	var refreshAt time.Time
	poll := time.NewTimer(0)
	defer poll.Stop()
	send := func(result installationListing) bool {
		select {
		case output <- result:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			started := time.Now()
			listing := c.collectNativeListing(ctx, interval, false)
			listing.listTime = time.Since(started)
			if ctx.Err() != nil || !send(listing) {
				return
			}
			poll.Reset(interval)
			if listing.err != nil {
				refreshAt = time.Time{}
			}
			if pending != nil {
				// Only a successful validation of the inventory still visible
				// to discovery can renew readiness.
				pending.superseded = pending.superseded || listing.err != nil ||
					!slices.EqualFunc(pending.basis.targets, listing.targets, func(a, b targetCandidate) bool {
						return a.foreign == b.foreign && proto.Equal(a.summary, b.summary)
					})
			} else if listing.err == nil && !time.Now().Before(refreshAt) {
				// The normal LIST cadence can continue while a single read-only
				// validation waits on a protected owner or target read.
				pending = &installationValidation{basis: listing, listedAt: started, startedAt: time.Now()}
				validator.Go(func() { checked <- c.validateNativeListing(ctx, listing.targets, nil) })
			}
		case validation := <-checked:
			if ctx.Err() != nil {
				return
			}
			if validation.advance != nil {
				// The restart uses the remainder of this discovery refresh window.
				deadline := pending.listedAt.Add(installationDiscoveryRefresh)
				if time.Now().Before(deadline) {
					if !send(installationListing{restarting: true, advance: validation.advance}) {
						return
					}
					// Keep the replacement walk exclusive on the LIST path. Its
					// successful validation can replace a superseded result.
					validation = c.restartNativeListing(ctx, interval, deadline, pending.basis.targets, validation.advance)
					poll.Reset(interval)
				}
			}
			if pending.superseded && validation.err == nil && !validation.replaced {
				validation.err = errTargetChanged
			}
			validation.listTime, validation.checkTime = pending.basis.listTime, time.Since(pending.startedAt)
			pending = nil
			if !send(validation) {
				return
			}
			if validation.err == nil {
				refreshAt = time.Now().Add(installationDiscoveryRefresh)
			}
		}
	}
}

func (c *Controller) collectNativeListing(ctx context.Context, interval time.Duration, restarted bool) installationListing {
	var listing installationListing
	seen := make(map[string]*ioriv1.ControllerTargetSummary)
	reset := func() {
		listing = installationListing{}
		clear(seen)
	}
	account := &accountDiscovery{
		reader: c.account.reader, template: c.account.template, onCursorReset: reset,
		strictTargets: true, rejectExpiredCursor: restarted,
	}
	for ctx.Err() == nil {
		err := c.walkTargets(ctx, account, func(candidate targetCandidate) error {
			address := candidate.address()
			mode := candidate.summary.GetMode()
			if !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
				!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
				candidate.summary.GetGeneration() <= 0 || candidate.summary.GetRevision() < 0 ||
				(mode != pendingMode && mode != activeMode) {
				return errAssignedProjects
			}
			if previous, exists := seen[address.EnvironmentID]; exists {
				// Conflicting lifetimes cannot share a durable journal file,
				// even across different applications.
				if !proto.Equal(previous, candidate.summary) {
					return errAssignedProjects
				}
				return nil
			}
			candidate.summary = proto.CloneOf(candidate.summary)
			seen[address.EnvironmentID] = candidate.summary
			listing.targets = append(listing.targets, candidate)
			return nil
		}, func(event Event) {
			listing.events = append(listing.events, event)
			if listing.err == nil {
				listing.err = event.Err
			}
		})
		if ctx.Err() != nil {
			break
		}
		if listing.err == nil && (err == nil || errors.Is(err, errDiscoveryInProgress)) && !account.atStart() {
			if !waitForPoll(ctx, interval) {
				break
			}
			continue
		}
		if listing.err == nil {
			listing.err = err
		}
		return listing
	}
	return installationListing{err: ctx.Err()}
}

func (c *Controller) restartNativeListing(ctx context.Context, interval time.Duration, deadline time.Time,
	previous []targetCandidate, advance *nativeDiscoveryAdvance,
) installationListing {
	// A successful read may already have pinned the identity's expiry.
	// For a V20 conflict it is learned only on the replacement walk.
	verified := *advance
	deadline = verified.validUntil(deadline)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	listing := c.collectNativeListing(ctx, interval, true)
	if listing.err == nil {
		listing.err = advance.checkListing(previous, listing.targets)
	}
	if listing.err != nil {
		listing.events = append(listing.events, advance.candidate.failure(listing.err))
		listing.targets, listing.validation, listing.replaced = nil, true, true
		return listing
	}
	validation := c.validateNativeListing(ctx, listing.targets, &verified)
	deadline = verified.validUntil(deadline)
	if validation.err == nil && !time.Now().Before(deadline) {
		validation.err = context.DeadlineExceeded
	}
	if validation.err == nil {
		validation.targets = listing.targets
	}
	validation.replaced, validation.deadline = true, deadline
	return validation
}

func (c *Controller) validateNativeListing(ctx context.Context, targets []targetCandidate, restarted *nativeDiscoveryAdvance) installationListing {
	result := installationListing{validation: true}
	for _, candidate := range targets {
		if err := ctx.Err(); err != nil {
			result.err = err
			return result
		}
		if err := c.confirmNativeDiscovery(ctx, candidate, restarted); err != nil {
			result.err = err
			result.events = []Event{candidate.failure(err)}
			if restarted == nil {
				result.advance = nativeDiscoveryAdvanceFor(candidate, err)
			}
			return result
		}
	}
	result.err = ctx.Err()
	return result
}

func (c *Controller) nativeDiscoveryReceipt(owner Owner, live snapshot) (kubeobserve.WorkloadCreationReceipt, error) {
	return c.journal.Access().ReadInitialSlotReceipt(owner.Scope, owner.OrdinaryWorkloadComponentID,
		workloadfence.Pair{Generation: live.pair.Generation, Revision: live.pair.Revision, TargetsDigest: live.pair.Digest})
}

func (c *Controller) confirmNativeDiscovery(ctx context.Context, candidate targetCandidate, restarted *nativeDiscoveryAdvance) error {
	if !candidate.foreign {
		live, err := c.readTarget(ctx, candidate.enrollment)
		if err != nil {
			return err
		}
		if !proto.Equal(candidate.summary, live.target.GetTarget()) {
			return errTargetChanged
		}
		return c.recheck(ctx, candidate.enrollment, live)
	}
	enrollment, live, ready, err := c.readInstallationCandidate(ctx, candidate.address(), candidate.summary, restarted == nil)
	if err != nil {
		return err
	}
	restartedTarget := restarted != nil && candidate.address() == restarted.candidate.address()
	if restartedTarget && restarted.confirmed.target != nil && !proto.Equal(live.target, restarted.confirmed.target) {
		return errTargetChanged
	}
	if enrollment.installationJobCluster != "" {
		return c.recheck(ctx, enrollment, live)
	}
	if live.mode == pendingMode {
		return c.confirmNativePending(ctx, candidate, live, restarted == nil)
	}
	if !ready || c.account.workloadFactory == nil {
		return errInstallationEnrollment
	}
	owner := enrollment.Owners[0]
	receipt, err := c.nativeDiscoveryReceipt(owner, live)
	if err != nil {
		return err
	}
	if restartedTarget && restarted.receipt != nil && *restarted.receipt != receipt {
		return errRecoveryRequired
	}
	newer := live.pair.Revision > candidate.version().Revision
	cluster := receipt.Object.ClusterID
	if (newer || restartedTarget) && !nativeDiscoveryIdentity(live, cluster) {
		return errInstallationEnrollment
	}
	recheck := c.recheck
	allowAdvance := restarted == nil && !newer
	if allowAdvance {
		recheck = c.activeDiscoveryRecheck(cluster)
	}
	enrollment, err = c.bindInstallationWorkload(ctx, enrollment, live, recheck)
	if err != nil {
		return nativeDiscoveryReadError(err, newer)
	}
	if enrollment.releaseInstallationOwner != nil {
		defer enrollment.releaseInstallationOwner()
	}
	owner = enrollment.Owners[0]
	request := action("read-slot", live.pair)
	request.ComponentID = owner.OrdinaryWorkloadComponentID
	identity, err := ownerCall[ownercontrol.WorkloadSlotIdentity](ctx, owner, request, "slot")
	if err != nil {
		// The target can advance inside either protected GetTarget around
		// the native slot GET. A stale owner error alone proves nothing.
		// Require a separate authenticated recheck of the full new target
		// and carry the old receipt into the one permitted replacement walk.
		if allowAdvance && ctx.Err() == nil {
			if observed := controllertarget.DiscoverySlotAdvance(err); observed != nil {
				checkErr := recheck(ctx, enrollment, live)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// A conflict without a matching snapshot is terminal here.
				// Never pass a second bare ABORTED to the restart classifier.
				if advance, ok := checkErr.(*controllerTargetRevisionConflict); ok {
					if proto.Equal(observed, advance.confirmed.target) {
						advance.receipt = &receipt
						return advance
					}
					return advance.Unwrap()
				}
				if checkErr != nil {
					return checkErr
				}
			}
		}
		return err
	}
	if identity != ownercontrol.WorkloadSlotIdentity(receipt.Object) {
		return errOwnerResponse
	}

	if allowAdvance {
		return recheck(ctx, enrollment, live)
	}
	fresh, err := c.readTarget(ctx, enrollment)
	if err != nil {
		return nativeDiscoveryReadError(err, newer)
	}
	if newer && proto.Equal(fresh.target, live.target) && nativeDiscoveryIdentity(fresh, cluster) {
		return &controllerTargetRevisionConflict{error: errTargetChanged, confirmed: fresh}
	}
	if newer || !live.matchesRecheck(enrollment, fresh) ||
		(restartedTarget && (!proto.Equal(fresh.target, live.target) || !nativeDiscoveryIdentity(fresh, cluster))) {
		return errTargetChanged
	}
	if restartedTarget {
		restarted.confirmed = fresh
	}
	return ctx.Err()
}

func (s *installationScheduler) accept(now time.Time, candidates []targetCandidate) error {
	for _, candidate := range candidates {
		existing := s.targets[candidate.address().EnvironmentID]
		if existing != nil {
			previous, listed := existing.hint, candidate
			if previous.address() != listed.address() ||
				(previous.version() != listed.version() && !listed.version().advances(previous.version())) {
				return errAssignedProjects
			}
		}
	}
	for _, target := range s.targets {
		target.listed = false
	}
	for _, candidate := range candidates {
		id := candidate.address().EnvironmentID
		target := s.targets[id]
		if target == nil {
			s.sequence++
			target = &queuedInstallationTarget{hint: candidate, sequence: s.sequence, queuedAt: now, scheduledAt: now, due: now}
			s.targets[id] = target
		} else if candidate.version().advances(target.hint.version()) || candidate.summary.GetMode() != target.hint.summary.GetMode() {
			s.cancelHTTPS(id)
			target.pendingHTTPS = nil
			if !installationActivation(target.hint, candidate) {
				target.httpsPublished = false
			}
			// The worker can verify a Ready receipt before this LIST reflects
			// the barrier it accepted. Retain the scheduled refresh for that
			// exact activation until the regular refresh is due.
			if !target.activationReady || !beforeInstallationRefresh(now, target.due, target.convergedAt) ||
				!installationActivation(target.hint, candidate) {
				target.due, target.scheduledAt, target.retries = now, now, 0
				target.convergedAt = time.Time{}
			}
			target.hint, target.activationReady = candidate, false
			target.queuedAt = now
		} else if !target.running && now.Before(target.due) {
			// Once work is due, retain the earliest listing for its wait
			// measurement. Refresh the baseline between attempts.
			target.hint.listedAt = candidate.listedAt
			target.queuedAt = now
		}
		target.listed = true
	}
	for id, target := range s.targets {
		if !target.listed {
			s.cancelHTTPS(id)
			target.pendingHTTPS = nil
			target.httpsPublished = false
			if !target.running {
				delete(s.targets, id)
			}
		}
	}
	s.databaseScopes.accept(now, candidates)
	return nil
}

func (t *queuedInstallationTarget) refreshing(now time.Time) bool {
	return !t.convergedAt.IsZero() && now.Before(t.convergedAt.Add(statusevidence.Freshness))
}

func (t *queuedInstallationTarget) scheduleTiming(selectedAt time.Time) installationScheduleTiming {
	reason := "revision"
	if t.retries > 0 {
		reason = "retry"
	} else if !t.convergedAt.IsZero() {
		reason = "refresh"
	}
	return installationScheduleTiming{queuedAt: t.queuedAt, scheduledAt: t.scheduledAt,
		due: t.due, selectedAt: selectedAt, reason: reason}
}

func installationActivation(before, after targetCandidate) bool {
	return before.foreign == after.foreign && after.summary.GetMode() == activeMode &&
		nativePendingSummaryAdvanced(before.summary, after.summary)
}

func beforeInstallationRefresh(now, due, observed time.Time) bool {
	return !observed.IsZero() && now.Before(observed.Add(installationStatusRefresh)) &&
		due.Before(observed.Add(statusevidence.Freshness))
}

func (s *installationScheduler) next(now time.Time) (*queuedInstallationTarget, time.Time) {
	var refresh, ordinary *queuedInstallationTarget
	var next, futureRefresh time.Time
	earlier := func(first, second *queuedInstallationTarget) bool {
		return second == nil || first.due.Before(second.due) ||
			(first.due.Equal(second.due) && first.sequence < second.sequence)
	}

	for _, target := range s.targets {
		address := target.hint.address()
		app := installationApplicationOf(address)
		if !target.listed || target.running || app == s.rediscovering || s.apps[app] ||
			(target.hint.summary.GetMode() == pendingMode && s.preparing[address.AccountID]) {
			continue
		}
		fresh := target.refreshing(now)
		if now.Before(target.due) {
			if next.IsZero() || target.due.Before(next) {
				next = target.due
			}
			if fresh && (futureRefresh.IsZero() || target.due.Before(futureRefresh)) {
				futureRefresh = target.due
			}
			continue
		}
		if fresh {
			if earlier(target, refresh) {
				refresh = target
			}
		} else if earlier(target, ordinary) {
			ordinary = target
		}
	}
	agedOrdinary := ordinary != nil && now.Sub(ordinary.due) >= installationStatusRefresh
	if refresh != nil {
		// Once ordinary work has aged, allow at most two refresh departures
		// between its turns, even while another ordinary job is in flight.
		if agedOrdinary && s.refreshTurns >= 2 {
			return ordinary, time.Time{}
		}
		return refresh, time.Time{}
	}
	// Keep one slot free for an approaching refresh when all other workers
	// are already handling new or failed targets. Once a report has expired,
	// that target joins the ordinary age-ordered queue.
	if ordinary != nil && !agedOrdinary && len(s.apps) == installationWorkers-1 && !futureRefresh.IsZero() {
		// Once this work ages into the ordinary turn, it can use the slot
		// even if the next refresh or LIST has not arrived yet.
		if agesAt := ordinary.due.Add(installationStatusRefresh); agesAt.Before(next) {
			next = agesAt
		}
		return nil, next
	}
	return ordinary, next
}

func (s *installationScheduler) start(target *queuedInstallationTarget, now time.Time) {
	address := target.hint.address()
	s.apps[installationApplicationOf(address)] = true
	// A pending enrollment can create the Account Namespace. Release this
	// lane after the enrollment stage so other apps can reconcile while
	// the first app continues with its own workload and report.
	if target.hint.summary.GetMode() == pendingMode {
		s.preparing[address.AccountID] = true
	}
	target.running = true
	target.runningRefresh = target.refreshing(now)
	if target.runningRefresh {
		s.refreshTurns = min(s.refreshTurns+1, 2)
	} else {
		s.refreshTurns = 0
	}
}

func (s *installationScheduler) finish(now time.Time, interval time.Duration, attempt installationAttempt) {
	address := attempt.hint.address()
	delete(s.apps, installationApplicationOf(address))
	target := s.targets[address.EnvironmentID]
	target.running = false
	if !target.listed {
		delete(s.targets, address.EnvironmentID)
		return
	}
	if target.hint.version() != attempt.hint.version() {
		return
	}
	observed := attempt.convergedAt
	refreshDue := now.Add(max(interval, observed.Add(installationStatusRefresh).Sub(now)))
	activationReady := !attempt.failed && beforeInstallationRefresh(now, refreshDue, observed)
	if target.hint.summary.GetMode() != attempt.hint.summary.GetMode() &&
		(!activationReady || !installationActivation(attempt.hint, target.hint)) {
		return
	}
	s.queueHTTPS(now, target, attempt.https)
	if !observed.IsZero() {
		target.convergedAt = observed
		target.due, target.scheduledAt = refreshDue, now
		target.activationReady = activationReady && target.hint.summary.GetMode() == pendingMode
		target.retries = 0
		return
	}
	target.activationReady = false

	// A terminal or temporarily unavailable target can retry at its own
	// cadence without keeping an effects worker or jumping ahead of peers.
	delay := interval
	if delay < installationTargetRetryCap {
		for range target.retries {
			delay = min(2*delay, installationTargetRetryCap)
		}
	}
	target.retries = min(target.retries+1, 4)
	target.due, target.scheduledAt = now.Add(delay), now
}
