// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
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
	targets []targetCandidate
	events  []Event
	err     error
}

type queuedInstallationTarget struct {
	hint            targetCandidate
	sequence        uint64
	due             time.Time
	readyObservedAt time.Time
	retries         int
	running         bool
	runningRefresh  bool
	listed          bool
}

type installationCompletion struct {
	attempt installationAttempt
	events  []Event
}

type installationWorkerEvent struct {
	preparedAccount string
	completion      *installationCompletion
}

type installationScheduler struct {
	targets         map[string]*queuedInstallationTarget
	apps            map[installationApplication]bool
	preparing       map[string]bool
	sequence        uint64
	runningOrdinary int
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
	scheduler := installationScheduler{
		targets:   make(map[string]*queuedInstallationTarget),
		apps:      make(map[installationApplication]bool),
		preparing: make(map[string]bool),
	}

	available := false
	for ctx.Err() == nil {
		var next time.Time
		if available {
			for len(scheduler.apps) < installationWorkers && ctx.Err() == nil {
				var target *queuedInstallationTarget
				target, next = scheduler.next(time.Now())
				if target == nil {
					break
				}
				hint := target.hint
				scheduler.start(target, time.Now())
				refresh := target.runningRefresh
				workers.Go(func() {
					send := func(event installationWorkerEvent) {
						select {
						case events <- event:
						case <-ctx.Done():
						}
					}
					result := c.runNativeTarget(ctx, interval, hint, refresh, func() {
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
			if result := event.completion; result != nil {
				scheduler.finish(time.Now(), interval, result.attempt)
				for _, event := range result.events {
					emit(event)
				}
			} else {
				delete(scheduler.preparing, event.preparedAccount)
			}
		case listing := <-listings:
			for _, event := range listing.events {
				emit(event)
			}
			if listing.err == nil {
				listing.err = scheduler.accept(time.Now(), listing.targets)
			}
			available = listing.err == nil
			if ctx.Err() == nil {
				observe(listing.err)
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
	return nil
}

func (c *Controller) runNativeTarget(ctx context.Context, interval time.Duration,
	hint targetCandidate, refresh bool, prepared func(),
) installationCompletion {
	result := installationCompletion{attempt: installationAttempt{hint: hint}}
	enrollment, ready, err := c.enrollCandidate(ctx, hint)
	prepared()
	if err != nil {
		if ctx.Err() == nil {
			result.events = append(result.events, hint.failure(err))
		}
		return result
	}
	if ready {
		result.attempt = c.attemptInstallationTarget(ctx, interval, enrolledTarget{hint, enrollment}, refresh, nil, func(event Event) {
			result.events = append(result.events, event)
		})
	}
	return result
}

// A complete listing validates account and project discovery independently of
// enrollment. A target's policy, owner and native resources are checked only
// by the worker responsible for that target and only while it can act.
func (c *Controller) listNativeInstallation(ctx context.Context, interval time.Duration, output chan<- installationListing) {
	account := &accountDiscovery{reader: c.account.reader, template: c.account.template}
	var listing installationListing
	seen := make(map[string]*ioriv1.ControllerTargetSummary)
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
			return
		}
		if listing.err == nil && (err == nil || errors.Is(err, errDiscoveryInProgress)) && !account.atStart() {
			if !waitForPoll(ctx, interval) {
				return
			}
			continue
		}
		if listing.err == nil {
			listing.err = err
		}
		if listing.err != nil {
			account.scan, account.ready = projectScan{}, false
		}
		select {
		case output <- listing:
		case <-ctx.Done():
			return
		}
		listing = installationListing{}
		clear(seen)
		if !waitForPoll(ctx, interval) {
			return
		}
	}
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
			target = &queuedInstallationTarget{hint: candidate, sequence: s.sequence, due: now}
			s.targets[id] = target
		} else if candidate.version().advances(target.hint.version()) || candidate.summary.GetMode() != target.hint.summary.GetMode() {
			target.hint, target.due, target.retries = candidate, now, 0
			target.readyObservedAt = time.Time{}
		} else if !target.running && now.Before(target.due) {
			// Once work is due, retain the earliest listing for its wait
			// measurement. Refresh the baseline between attempts.
			target.hint.listedAt = candidate.listedAt
		}
		target.listed = true
	}
	for id, target := range s.targets {
		if !target.listed && !target.running {
			delete(s.targets, id)
		}
	}
	return nil
}

func (t *queuedInstallationTarget) refreshing(now time.Time) bool {
	return !t.readyObservedAt.IsZero() && now.Before(t.readyObservedAt.Add(statusevidence.Freshness))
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
		if !target.listed || target.running || s.apps[installationApplicationOf(address)] ||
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
	if refresh != nil {
		// Keep an ordinary turn available if updates have been queued for
		// a full refresh interval. The remaining slots still serve refresh.
		if ordinary != nil && s.runningOrdinary == 0 && now.Sub(ordinary.due) >= installationStatusRefresh {
			return ordinary, time.Time{}
		}
		return refresh, time.Time{}
	}
	// Keep one slot free for an approaching refresh when all other workers
	// are already handling new or failed targets. Once a report has expired,
	// that target joins the ordinary age-ordered queue.
	if ordinary != nil && len(s.apps) == installationWorkers-1 && !futureRefresh.IsZero() {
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
	if !target.runningRefresh {
		s.runningOrdinary++
	}
}

func (s *installationScheduler) finish(now time.Time, interval time.Duration, attempt installationAttempt) {
	address := attempt.hint.address()
	delete(s.apps, installationApplicationOf(address))
	target := s.targets[address.EnvironmentID]
	if !target.runningRefresh {
		s.runningOrdinary--
	}
	target.running = false
	if !target.listed {
		delete(s.targets, address.EnvironmentID)
		return
	}
	if target.hint.version() != attempt.hint.version() || target.hint.summary.GetMode() != attempt.hint.summary.GetMode() {
		return
	}
	if !attempt.readyObservedAt.IsZero() {
		target.readyObservedAt = attempt.readyObservedAt
		target.due = now.Add(max(interval, attempt.readyObservedAt.Add(installationStatusRefresh).Sub(now)))
		target.retries = 0
		return
	}

	// A terminal or temporarily unavailable target can retry at its own
	// cadence without keeping an effects worker or jumping ahead of peers.
	delay := min(interval, installationTargetRetryCap)
	for range target.retries {
		delay = min(2*delay, installationTargetRetryCap)
	}
	target.retries = min(target.retries+1, 4)
	target.due = now.Add(delay)
}
