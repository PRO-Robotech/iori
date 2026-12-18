// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstallationSchedulerRefreshesSixTargetsDuringSlowAndUnavailableEffects(t *testing.T) {
	at := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)
	scheduler := installationScheduler{
		targets: make(map[string]*queuedInstallationTarget),
		apps:    make(map[installationApplication]bool),
	}
	var candidates []targetCandidate
	for i := 1; i <= 8; i++ {
		candidates = append(candidates, targetCandidate{summary: pollTestRow(i, 1)})
	}
	// Two environments share an application and must never dispatch together.
	candidates[1].summary.Address.ApplicationId = candidates[0].address().ApplicationID
	if err := scheduler.accept(at, candidates); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range candidates[:6] {
		target := scheduler.targets[candidate.address().EnvironmentID]
		target.readyObservedAt = at.Add(-15 * time.Second)
		target.due = target.readyObservedAt.Add(installationStatusRefresh)
	}
	type inFlight struct {
		attempt installationAttempt
		end     time.Time
	}
	var active []inFlight
	counts := make(map[string]int)
	for now := at; now.Before(at.Add(4 * time.Minute)); now = now.Add(time.Second) {
		pending := active[:0]
		for _, current := range active {
			if !now.Before(current.end) {
				scheduler.finish(now, time.Second, current.attempt)
				continue
			}
			pending = append(pending, current)
		}
		active = pending
		for len(active) < installationWorkers {
			selected, _ := scheduler.next(now)
			if selected == nil {
				break
			}
			hint := selected.hint
			address := hint.address()
			for _, current := range active {
				if installationApplicationOf(current.attempt.hint.address()) == installationApplicationOf(address) {
					t.Fatal("two environments in the same application started their effects concurrently")
				}
			}
			scheduler.start(selected, now)
			counts[address.EnvironmentID]++
			outcome, duration := installationAttempt{hint: hint, readyObservedAt: now}, 22*time.Second
			switch address.EnvironmentID {
			case candidates[6].address().EnvironmentID:
				// The target stays unavailable and receives bounded backoff.
				outcome.readyObservedAt = time.Time{}
				duration = 5 * time.Second
			case candidates[7].address().EnvironmentID:
				duration = 74 * time.Second
			}
			active = append(active, inFlight{attempt: outcome, end: now.Add(duration)})
		}
		for _, hint := range candidates[:6] {
			confirmed := scheduler.targets[hint.address().EnvironmentID].readyObservedAt
			if !now.Before(confirmed.Add(statusevidence.Freshness)) {
				t.Fatalf("healthy target %s exhausted its reporting budget, age %s", hint.address().EnvironmentID, now.Sub(confirmed))
			}
		}
	}
	for _, hint := range candidates {
		if counts[hint.address().EnvironmentID] < 2 {
			t.Fatalf("target %s missed fair dispatch", hint.address().EnvironmentID)
		}
	}
}

func TestNativeInstallationWorkersAreBoundedAndSerializeAnApplication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ready := make(chan struct{})
		var rows []*ioriv1.ControllerTargetSummary
		for i := 1; i <= 7; i++ {
			rows = append(rows, pollTestRow(i, 1))
		}
		rows[1].Address.ApplicationId = rows[0].Address.ApplicationId
		appFor := make(map[string]string)
		for _, row := range rows {
			appFor[row.GetAddress().GetEnvironmentId()] = row.GetAddress().GetApplicationId()
		}
		activeApps := make(map[string]bool)
		starts := make(map[string]time.Time)
		var mu sync.Mutex
		peak := 0
		controller := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) {
			return &ioriv1.ListTargetsResponse{Targets: rows}, nil
		}, func(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
			app := appFor[environment]
			mu.Lock()
			if activeApps[app] {
				t.Error("concurrent reconciliation in one application")
			}
			activeApps[app] = true
			peak = max(peak, len(activeApps))
			if _, seen := starts[environment]; !seen {
				starts[environment] = time.Now()
			}
			mu.Unlock()
			defer func() {
				mu.Lock()
				delete(activeApps, app)
				mu.Unlock()
			}()
			delay := 10 * time.Second
			if environment == rows[0].GetAddress().GetEnvironmentId() {
				delay = 70 * time.Second
			}
			waitForPoll(ctx, delay)
			return nil, errors.Join(errPollTestAttempt, ctx.Err())
		})
		controller.account.workloadFactory = &InstallationWorkloadFactory{}
		controller.account.template.Owners = []Owner{{}}
		done := make(chan error, 1)
		go func() {
			done <- controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, func(err error) {
				if err != nil {
					t.Error(err)
				}
				select {
				case <-ready:
				default:
					close(ready)
				}
			})
		}()
		<-ready
		if err := controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, nil); err == nil {
			t.Error("the same controller started a second installation worker pool")
		}
		time.Sleep(71 * time.Second)
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if peak != installationWorkers || len(starts) != len(rows) || len(activeApps) != 0 {
			t.Fatalf("peak workers=%d started=%d active=%d", peak, len(starts), len(activeApps))
		}
		first, sameApp := rows[0].GetAddress().GetEnvironmentId(), rows[1].GetAddress().GetEnvironmentId()
		if starts[sameApp].Sub(starts[first]) < 70*time.Second {
			t.Fatal("second Environment in the same Application started before the first finished")
		}
	})
}

func TestInstallationSchedulerDiscardsSupersededCompletionAndPinsEnvironmentOwner(t *testing.T) {
	at := time.Now()
	scheduler := installationScheduler{targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool)}
	old := targetCandidate{summary: pollTestRow(1, 1)}
	replacement := targetCandidate{summary: pollTestRow(1, 2)}
	if err := scheduler.accept(at, []targetCandidate{old}); err != nil {
		t.Fatal(err)
	}
	target, _ := scheduler.next(at)
	scheduler.start(target, at)
	if err := scheduler.accept(at.Add(time.Second), []targetCandidate{replacement}); err != nil {
		t.Fatal(err)
	}
	if overlap, _ := scheduler.next(at.Add(time.Second)); overlap != nil {
		t.Fatal("new revision started before its original effect completed")
	}
	scheduler.finish(at.Add(3*time.Second), time.Second, installationAttempt{hint: old, readyObservedAt: at})
	current, _ := scheduler.next(at.Add(3 * time.Second))
	if current == nil || current.hint.version() != replacement.version() || !current.readyObservedAt.IsZero() {
		t.Fatal("an old report rescheduled the replacement revision")
	}
	foreign := targetCandidate{summary: pollTestRow(1, 2)}
	foreign.summary.Address.AccountId = "foreign-account"
	if err := scheduler.accept(at, []targetCandidate{foreign}); !errors.Is(err, errAssignedProjects) {
		t.Fatal("schedule accepted conflicting ownership of one durable Environment")
	}
}

func TestInstallationPreparationOnlyOccupiesOneSlotPerAccount(t *testing.T) {
	at := time.Now()
	scheduler := installationScheduler{
		targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool),
		preparing: make(map[string]bool),
	}
	first := targetCandidate{summary: pollTestRow(1, 1)}
	second := targetCandidate{summary: pollTestRow(2, 1)}
	other := targetCandidate{summary: pollTestRow(3, 1)}
	first.summary.Mode, second.summary.Mode, other.summary.Mode = pendingMode, pendingMode, pendingMode
	other.summary.Address.AccountId = "other-account"
	if err := scheduler.accept(at, []targetCandidate{first, second, other}); err != nil {
		t.Fatal(err)
	}
	wanted, _ := scheduler.next(at)
	scheduler.start(wanted, at)
	independent, _ := scheduler.next(at)
	if independent == nil || independent.hint.address() != other.address() {
		t.Fatal("shared Namespace preparation blocked the independent account")
	}
	scheduler.start(independent, at)
	if queued, _ := scheduler.next(at); queued != nil {
		t.Fatal("started a second pending preparation of the same Account Namespace")
	}
	delete(scheduler.preparing, first.address().AccountID)
	if queued, _ := scheduler.next(at); queued == nil || queued.hint.address() != second.address() || !wanted.running {
		t.Fatal("an app continued to block the Account after completing shared preparation")
	}
}
