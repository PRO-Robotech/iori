// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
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
		target.convergedAt = at.Add(-15 * time.Second)
		target.due = target.convergedAt.Add(installationStatusRefresh)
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
			outcome, duration := installationAttempt{hint: hint, convergedAt: now}, 22*time.Second
			switch address.EnvironmentID {
			case candidates[6].address().EnvironmentID:
				// The target stays unavailable and receives bounded backoff.
				outcome.convergedAt = time.Time{}
				duration = 5 * time.Second
			case candidates[7].address().EnvironmentID:
				duration = 74 * time.Second
			}
			active = append(active, inFlight{attempt: outcome, end: now.Add(duration)})
		}
		for _, hint := range candidates[:6] {
			confirmed := scheduler.targets[hint.address().EnvironmentID].convergedAt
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
		var discovery context.Context
		peak := 0
		controller := pollTestController(func(ctx context.Context) (*ioriv1.ListTargetsResponse, error) {
			mu.Lock()
			discovery = ctx
			mu.Unlock()
			return &ioriv1.ListTargetsResponse{Targets: rows}, nil
		}, func(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
			app := appFor[environment]
			mu.Lock()
			if ctx == discovery {
				mu.Unlock()
				return nil, errPollTestAttempt
			}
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
				if err != errPollTestAttempt {
					t.Errorf("fake discovery must remain unready: %v", err)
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
	scheduler.finish(at.Add(3*time.Second), time.Second, installationAttempt{hint: old, convergedAt: at})
	current, _ := scheduler.next(at.Add(3 * time.Second))
	if current == nil || current.hint.version() != replacement.version() || !current.convergedAt.IsZero() {
		t.Fatal("an old report rescheduled the replacement revision")
	}
	foreign := targetCandidate{summary: pollTestRow(1, 2)}
	foreign.summary.Address.AccountId = "foreign-account"
	if err := scheduler.accept(at, []targetCandidate{foreign}); !errors.Is(err, errAssignedProjects) {
		t.Fatal("schedule accepted conflicting ownership of one durable Environment")
	}
}

func TestInstallationSchedulerKeepsReadyActivationUntilRefresh(t *testing.T) {
	for _, ordering := range []struct {
		name         string
		listingFirst bool
	}{
		{name: "listing before completion", listingFirst: true},
		{name: "completion before listing"},
	} {
		t.Run(ordering.name, func(t *testing.T) {
			for _, test := range []struct {
				name        string
				failed      bool
				unconfirmed bool
				stale       bool
				changed     bool
				longPoll    bool
			}{
				{name: "confirmed same activation"},
				{name: "report unconfirmed", unconfirmed: true},
				{name: "later reconciliation step failed", failed: true},
				{name: "refresh already due", stale: true},
				{name: "superseding revision", changed: true},
				{name: "poll interval exceeds remaining freshness", longPoll: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
					scheduler := installationScheduler{
						targets:   make(map[string]*queuedInstallationTarget),
						apps:      make(map[installationApplication]bool),
						preparing: make(map[string]bool),
					}
					pending := targetCandidate{summary: pollTestRow(1, 1), foreign: true}
					pending.summary.Mode = pendingMode
					active := targetCandidate{summary: proto.CloneOf(pending.summary), foreign: true}
					active.summary.Mode = activeMode
					if test.changed {
						active.summary.Revision = proto.Int64(2)
					}
					if err := scheduler.accept(at, []targetCandidate{pending}); err != nil {
						t.Fatal(err)
					}
					queued, _ := scheduler.next(at)
					scheduler.start(queued, at)
					observed := at.Add(time.Second)
					now := at.Add(2 * time.Second)
					if test.stale {
						now = observed.Add(installationStatusRefresh)
					}
					attempt := installationAttempt{hint: pending, convergedAt: observed, failed: test.failed}
					if test.unconfirmed {
						attempt.convergedAt = time.Time{}
					}
					interval := time.Second
					if test.longPoll {
						interval = statusevidence.Freshness
					}
					if !ordering.listingFirst {
						scheduler.finish(now, interval, attempt)
					}
					if err := scheduler.accept(now, []targetCandidate{active}); err != nil {
						t.Fatal(err)
					}
					if ordering.listingFirst {
						if next, _ := scheduler.next(now); next != nil {
							t.Fatal("active target started while pending attempt still held the application")
						}
						scheduler.finish(now, interval, attempt)
					}
					next, due := scheduler.next(now)
					if test.failed || test.unconfirmed || test.stale || test.changed || test.longPoll {
						if next != queued || next.hint.version() != active.version() || !next.convergedAt.IsZero() {
							t.Fatal("active target did not get its own reconciliation")
						}
						return
					}
					if next != nil {
						t.Fatal("activation scheduled another attempt before refresh")
					}
					if !due.Equal(observed.Add(installationStatusRefresh)) || !queued.convergedAt.Equal(observed) {
						t.Fatalf("wrong refresh time %s for observation at %s", due, observed)
					}
					newTarget := targetCandidate{summary: pollTestRow(2, 1), foreign: true}
					if err := scheduler.accept(now, []targetCandidate{active, newTarget}); err != nil {
						t.Fatal(err)
					}
					next, _ = scheduler.next(now)
					if next == nil || next.hint.address() != newTarget.address() {
						t.Fatal("an independent application could not start before the regular refresh")
					}
					scheduler.start(next, now)
					if next, _ := scheduler.next(due); next != queued || next.hint.summary.GetMode() != activeMode {
						t.Fatal("regular refresh did not start with the active listing")
					}
				})
			}
		})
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

func TestNativeInstallationListingFailureClearsPreviouslyValidatedReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := time.Now()
		listUnavailable := errors.New("fixture assignment listing unavailable")
		controller := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) {
			if time.Since(started) >= time.Second {
				return nil, listUnavailable
			}
			return &ioriv1.ListTargetsResponse{}, nil
		}, nil)
		controller.account.workloadFactory = &InstallationWorkloadFactory{}
		var statuses []error
		err := controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, func(err error) {
			statuses = append(statuses, err)
			if err != nil {
				cancel()
			}
		})
		if err != nil || len(statuses) != 2 || statuses[0] != nil || statuses[1] != listUnavailable {
			t.Fatalf("expected a validated scan followed by invalid discovery, got %v / %v", statuses, err)
		}
	})
}

func TestNativeInstallationListsIndependentApplicationDuringValidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := time.Now()
		first, second := pollTestRow(1, 1), pollTestRow(2, 2)
		validationStarted := make(chan struct{}, 1)
		newAttempt := make(chan time.Duration, 1)
		var discovery context.Context
		controller := pollTestController(func(ctx context.Context) (*ioriv1.ListTargetsResponse, error) {
			if discovery == nil {
				discovery = ctx
			}
			rows := []*ioriv1.ControllerTargetSummary{first}
			if time.Since(started) >= pollTestInterval {
				rows = append(rows, second)
			}
			return &ioriv1.ListTargetsResponse{Targets: rows}, nil
		}, func(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
			if ctx == discovery && environment == first.Address.EnvironmentId {
				validationStarted <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errPollTestAttempt
		})
		controller.account.workloadFactory = &InstallationWorkloadFactory{}
		controller.account.template.Owners = []Owner{{}}
		done := make(chan error, 1)
		go func() {
			done <- controller.RunInstallation(ctx, pollTestInterval, func(event Event) {
				if event.Address.EnvironmentID == second.Address.EnvironmentId {
					newAttempt <- time.Since(started)
					cancel()
				}
			}, func(err error) {
				t.Errorf("incomplete validation published readiness: %v", err)
			})
		}()
		<-validationStarted
		time.Sleep(2 * pollTestInterval)
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		select {
		case elapsed := <-newAttempt:
			if elapsed != pollTestInterval {
				t.Fatalf("independent application dispatched at %s, wanted %s", elapsed, pollTestInterval)
			}
		default:
			t.Fatal("independent application waited for unrelated discovery validation")
		}
	})
}

func TestNativeInstallationOnlyConfirmsValidationForCurrentInventory(t *testing.T) {
	f := newFixture(t)
	synctest.Test(t, func(t *testing.T) {
		const slowRead = 5 * pollTestInterval / 2
		ctx, cancel := context.WithTimeout(t.Context(), 6*pollTestInterval)
		defer cancel()
		started := time.Now()
		first, second := pollTestRow(1, 2), pollTestRow(2, 2)
		first.Mode, second.Mode = f.live.Target.Mode, f.live.Target.Mode
		controller := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) {
			rows := []*ioriv1.ControllerTargetSummary{first}
			if time.Since(started) >= pollTestInterval {
				rows = append(rows, second)
			}
			return &ioriv1.ListTargetsResponse{Targets: rows}, nil
		}, func(_ context.Context, environment string) (*ioriv1.ControllerTarget, error) {
			if time.Now().Equal(started) {
				time.Sleep(slowRead)
			}
			target := proto.CloneOf(f.live)
			if environment == first.Address.EnvironmentId {
				target.Target = first
			} else {
				target.Target = second
			}
			return target, nil
		})
		controller.account.template.Owners = f.enrollment.Owners
		output := make(chan installationListing)
		go func() {
			defer close(output)
			controller.listNativeInstallation(ctx, pollTestInterval, output)
		}()
		var results []error
		var confirmedAt time.Duration
		for listing := range output {
			if listing.validation {
				results = append(results, listing.err)
				if listing.err == nil {
					confirmedAt = time.Since(started)
					cancel()
				}
			}
		}
		if !slices.Equal(results, []error{errTargetChanged, nil}) || confirmedAt != 3*pollTestInterval {
			t.Fatalf("validation of the current inventory completed at %s, results %v", confirmedAt, results)
		}
	})
}

func TestNativeInstallationRolloverDiscardsAllTargetsFromExpiredCursor(t *testing.T) {
	for _, empty := range []bool{false, true} {
		name := "replacement"
		if empty {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				pages := []string{"first", "second", "third", "fourth"}
				restarted := false
				reader := accountDiscoveryReader{
					discoveryReader: discoveryReader{get: func(context.Context, string) (*ioriv1.ControllerTarget, error) {
						return nil, errPollTestAttempt
					}, list: func(_ context.Context, req *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
						row := pollTestRow(1, 1)
						if restarted {
							row = pollTestRow(1, 2)
						} else if req.GetProjectId() != "a-project" {
							row = pollTestRow(2, 1)
						}
						row.Address.ProjectId = req.GetProjectId()
						return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{row}}, nil
					}},
					listProjects: func(_ context.Context, req *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
						switch token := req.GetPageToken(); token {
						case "":
							if restarted {
								if empty {
									return &ioriv1.ListAssignedProjectsResponse{}, nil
								}
								return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"a-project"}}, nil
							}
							return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"a-project"}, NextPageToken: &pages[0]}, nil
						case pages[0]:
							return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"b-project"}, NextPageToken: &pages[1]}, nil
						case pages[1]:
							return &ioriv1.ListAssignedProjectsResponse{NextPageToken: &pages[2]}, nil
						case pages[2]:
							return &ioriv1.ListAssignedProjectsResponse{NextPageToken: &pages[3]}, nil
						case pages[3]:
							restarted = true
							return nil, apierror.Detail(codes.InvalidArgument, "INVALID_CURSOR", "fixture cursor expired", "retry", true)
						default:
							t.Errorf("unexpected fixture cursor %q", token)
							return nil, errAssignedProjects
						}
					},
				}
				controller := &Controller{reader: reader, account: &accountDiscovery{reader: reader, template: Enrollment{
					Address: environmentAddress(pollTestRow(1, 1).GetAddress()),
				}}}
				output := make(chan installationListing)
				done := make(chan struct{})
				go func() {
					defer close(done)
					controller.listNativeInstallation(ctx, pollTestInterval, output)
				}()
				first := <-output
				cancel()
				<-done
				if first.err != nil || !restarted || first.validation {
					t.Fatalf("unexpected completed listing at rollover: %+v", first)
				}
				if empty && len(first.targets) != 0 {
					t.Fatal("targets from an expired cursor survived an empty replacement listing")
				}
				if !empty && (len(first.targets) != 1 || first.targets[0].address().EnvironmentID != pollTestRow(1, 1).GetAddress().GetEnvironmentId() ||
					first.targets[0].version().Revision != 2) {
					t.Fatalf("the replacement listing retained stale hints: %+v", first.targets)
				}
			})
		})
	}
}

func TestInstallationSchedulerAgesOrdinaryWithAnotherOrdinaryInFlight(t *testing.T) {
	at := time.Now()
	const healthy = 7
	scheduler := installationScheduler{
		targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool),
	}
	var rows []targetCandidate
	for i := 1; i <= healthy+2; i++ {
		rows = append(rows, targetCandidate{summary: pollTestRow(i, 1)})
	}
	if err := scheduler.accept(at, rows); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range rows[:healthy] {
		target := scheduler.targets[candidate.address().EnvironmentID]
		target.convergedAt = at.Add(-installationStatusRefresh)
	}
	scheduler.start(scheduler.targets[rows[healthy].address().EnvironmentID], at)
	waiting := rows[healthy+1].address().EnvironmentID
	type refreshAttempt struct {
		target targetCandidate
		end    time.Time
	}
	var active []refreshAttempt
	for now := at; !now.After(at.Add(70 * time.Second)); now = now.Add(time.Second) {
		pending := active[:0]
		for _, refresh := range active {
			if now.Before(refresh.end) {
				pending = append(pending, refresh)
			} else {
				scheduler.finish(now, time.Second, installationAttempt{
					hint: refresh.target, convergedAt: now.Add(-installationStatusRefresh),
				})
			}
		}
		active = pending
		for len(scheduler.apps) < installationWorkers {
			next, _ := scheduler.next(now)
			if next == nil {
				break
			}
			if next.hint.address().EnvironmentID == waiting {
				return
			}
			scheduler.start(next, now)
			active = append(active, refreshAttempt{target: next.hint, end: now.Add(22 * time.Second)})
		}
	}
	t.Fatal("an already-running ordinary operation starved another independent application")
}

func TestInstallationSchedulerWakesWhenOrdinaryCanUseReservedSlot(t *testing.T) {
	now := time.Now()
	scheduler := installationScheduler{
		targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool),
	}
	var candidates []targetCandidate
	for i := 1; i <= 5; i++ {
		candidates = append(candidates, targetCandidate{summary: pollTestRow(i, 1)})
	}
	if err := scheduler.accept(now, candidates); err != nil {
		t.Fatal(err)
	}
	for _, running := range candidates[:3] {
		scheduler.start(scheduler.targets[running.address().EnvironmentID], now)
	}
	ordinary := scheduler.targets[candidates[3].address().EnvironmentID]
	ordinary.due = now.Add(-30 * time.Second)
	refresh := scheduler.targets[candidates[4].address().EnvironmentID]
	refresh.convergedAt = now.Add(-15 * time.Second)
	refresh.due = refresh.convergedAt.Add(installationStatusRefresh)
	selected, wake := scheduler.next(now)
	if selected != nil || !wake.Equal(now.Add(10*time.Second)) {
		t.Fatalf("reserved slot did not schedule the first allowed ordinary turn: selected=%v wake=%s", selected != nil, wake.Sub(now))
	}
	if selected, _ := scheduler.next(wake); selected != ordinary {
		t.Fatal("aged ordinary work could not take the slot at the queued wakeup")
	}
}

func TestInstallationSchedulerMeasuresRetryDelayIndependentlyOfFreshListing(t *testing.T) {
	start := time.Now()
	scheduler := installationScheduler{
		targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool),
	}
	hint := targetCandidate{summary: pollTestRow(1, 1), listedAt: start}
	if err := scheduler.accept(start, []targetCandidate{hint}); err != nil {
		t.Fatal(err)
	}
	target := scheduler.targets[hint.address().EnvironmentID]
	scheduler.start(target, start)
	scheduler.finish(start.Add(time.Second), 5*time.Second, installationAttempt{hint: hint, failed: true})
	hint.listedAt = start.Add(4 * time.Second)
	if err := scheduler.accept(start.Add(5*time.Second), []targetCandidate{hint}); err != nil {
		t.Fatal(err)
	}
	timing := target.scheduleTiming(start.Add(9 * time.Second))
	if !target.hint.listedAt.Equal(hint.listedAt) || !timing.queuedAt.Equal(start.Add(5*time.Second)) ||
		!timing.scheduledAt.Equal(start.Add(time.Second)) || !timing.due.Equal(start.Add(6*time.Second)) || timing.reason != "retry" {
		t.Fatalf("follow-up LIST changed the original retry schedule or failed to renew its baseline: %+v", timing)
	}
}

func TestInstallationRetryDoesNotUndercutConfiguredPolling(t *testing.T) {
	for _, interval := range []time.Duration{time.Second, 30 * time.Second, time.Minute} {
		at := time.Now()
		scheduler := installationScheduler{
			targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool),
		}
		hint := targetCandidate{summary: pollTestRow(1, 1)}
		if err := scheduler.accept(at, []targetCandidate{hint}); err != nil {
			t.Fatal(err)
		}
		target := scheduler.targets[hint.address().EnvironmentID]
		for range 8 {
			scheduler.start(target, at)
			scheduler.finish(at, interval, installationAttempt{hint: hint})
			if delay := target.due.Sub(at); delay < interval || delay > max(interval, installationTargetRetryCap) {
				t.Fatalf("poll interval %s yielded inappropriate retry delay %s", interval, delay)
			}
			at = target.due
		}
	}
}

func TestNativeInstallationListsIndependentProjectsConcurrently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		projects := []string{"p1", "p2", "p3", "p4", "p5", "p6"}
		const pageTime = 3 * time.Second
		const cursor = "p1-continuation"
		const parallelism = 4
		started := time.Now()
		var mu sync.Mutex
		var inFlight, peak int
		calls := make(map[string][]string)
		reader := accountDiscoveryReader{
			listProjects: func(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
				return &ioriv1.ListAssignedProjectsResponse{ProjectIds: projects}, nil
			},
			discoveryReader: discoveryReader{list: func(_ context.Context, req *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
				projectID, token := req.GetProjectId(), req.GetPageToken()
				index := slices.Index(projects, projectID)
				if index < 0 || token != "" && (projectID != projects[0] || token != cursor) {
					return nil, errAssignedProjects
				}
				mu.Lock()
				calls[projectID] = append(calls[projectID], token)
				inFlight++
				peak = max(peak, inFlight)
				mu.Unlock()
				if token == "" {
					time.Sleep(pageTime)
				} else {
					index = len(projects)
				}
				mu.Lock()
				inFlight--
				mu.Unlock()

				row := pollTestRow(index+1, 1)
				row.Address.ProjectId = projectID
				page := &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{row}}
				if index == 0 {
					page.NextPageToken = proto.String(cursor)
				}
				return page, nil
			}},
		}
		controller := &Controller{reader: reader, account: &accountDiscovery{reader: reader, template: Enrollment{
			Address: environmentAddress(pollTestRow(1, 1).GetAddress()),
		}}}
		listing := controller.collectNativeListing(t.Context(), 5*time.Second, false)
		if listing.err != nil || len(listing.targets) != 7 {
			t.Fatalf("native listing did not contain all targets: count=%d err=%v", len(listing.targets), listing.err)
		}
		if elapsed := time.Since(started); elapsed != 2*pageTime || peak != parallelism {
			t.Fatalf("six first pages took %s at peak concurrency %d", elapsed, peak)
		}
		var gotProjects []string
		for _, target := range listing.targets {
			gotProjects = append(gotProjects, target.address().ProjectID)
		}
		if !slices.Equal(gotProjects, append([]string{projects[0]}, projects...)) {
			t.Fatalf("walk changed Project order: %v", gotProjects)
		}
		if !slices.Equal(calls[projects[0]], []string{"", cursor}) {
			t.Fatalf("walk changed the Project cursor: %v", calls)
		}
	})
}

func TestNativeInstallationRejectsConflictingEnvironmentOnLaterProjectPage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		token := "page-two"
		reads := 0
		reader := accountDiscoveryReader{
			listProjects: func(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
				return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"project"}}, nil
			},
			discoveryReader: discoveryReader{list: func(_ context.Context, req *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
				reads++
				if req.GetPageToken() == "" {
					return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{pollTestRow(1, 1)}, NextPageToken: &token}, nil
				}
				return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{pollTestRow(1, 2)}}, nil
			}},
		}
		controller := &Controller{reader: reader, account: &accountDiscovery{reader: reader,
			template: Enrollment{Address: environmentAddress(pollTestRow(1, 1).GetAddress())}}}
		output := make(chan installationListing)
		done := make(chan struct{})
		go func() {
			defer close(done)
			controller.listNativeInstallation(ctx, pollTestInterval, output)
		}()
		first := <-output
		cancel()
		<-done
		if !errors.Is(first.err, errAssignedProjects) || first.validation || reads != 2 {
			t.Fatalf("conflicting duplicate was not rejected: %v across %d reads", first.err, reads)
		}
	})
}

func TestNativeInstallationReplacementPreservesPreviouslyListedTargets(t *testing.T) {
	prior := targetCandidate{summary: pollTestRow(1, 1), foreign: true}
	unchanged := targetCandidate{summary: pollTestRow(2, 1), foreign: true}
	replacement := targetCandidate{summary: pollTestRow(1, 2), foreign: true}
	advance := nativeDiscoveryAdvance{candidate: prior}
	previous := []targetCandidate{prior, unchanged}
	if err := advance.checkListing(previous, []targetCandidate{replacement, unchanged}); err != nil {
		t.Fatalf("valid complete replacement rejected: %v", err)
	}
	if err := advance.checkListing(previous, []targetCandidate{replacement}); !errors.Is(err, errTargetChanged) {
		t.Fatalf("omitted unrelated target allowed: %v", err)
	}
	pending, home := targetCandidate{summary: pollTestRow(2, 1), foreign: true}, unchanged
	pending.summary.Mode, home.foreign = pendingMode, false
	for _, changed := range []targetCandidate{pending, home} {
		if err := advance.checkListing(previous, []targetCandidate{replacement, changed}); !errors.Is(err, errTargetChanged) {
			t.Fatalf("changed unrelated target allowed: %v", err)
		}
	}
}
