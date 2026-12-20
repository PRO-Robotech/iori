// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const pollTestInterval = time.Second

var (
	errPollTestAttempt = errors.New("fixture accounted for this reconciliation")
	errPollTestStatus  = errors.New("fixture published the new revision")
)

func pollTestRow(index int, revision int64) *ioriv1.ControllerTargetSummary {
	return &ioriv1.ControllerTargetSummary{
		Address: &ioriv1.EnvironmentAddress{
			AccountId: "account", ProjectId: "project",
			ApplicationId: fmt.Sprintf("iap-%017d", index), EnvironmentId: fmt.Sprintf("ien-%017d", index),
		},
		Generation: 1, Revision: proto.Int64(revision), Mode: activeMode,
	}
}

func pollTestController(list func(context.Context) (*ioriv1.ListTargetsResponse, error),
	get func(context.Context, string) (*ioriv1.ControllerTarget, error),
) *Controller {
	reader := accountDiscoveryReader{
		discoveryReader: discoveryReader{
			list: func(ctx context.Context, _ *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
				return list(ctx)
			},
			get: get,
		},
		listProjects: func(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
			return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"project"}}, nil
		},
	}
	template := Enrollment{Address: fenceproof.Address{AccountID: "account"}}
	return &Controller{reader: reader, account: &accountDiscovery{reader: reader, template: template}}
}

func TestRunInstallationRequiresConfiguredDiscovery(t *testing.T) {
	for _, c := range []*Controller{nil, {}} {
		if err := c.RunInstallation(t.Context(), time.Second, func(Event) {}, nil); err == nil {
			t.Fatal("started an installation poll without account discovery")
		}
	}
	c := &Controller{account: &accountDiscovery{}}
	if err := c.RunInstallation(t.Context(), 0, func(Event) {}, nil); err == nil {
		t.Fatal("started an unbounded poll loop")
	}
	if err := c.RunInstallation(t.Context(), time.Second, nil, nil); err == nil {
		t.Fatal("started without an event sink")
	}
}

func TestRunInstallationAdvancesChangedTargetWithBoundedAdditionalListing(t *testing.T) {
	for _, fast := range []bool{false, true} {
		t.Run(fmt.Sprintf("priority=%t", fast), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				changed := pollTestRow(5, 1).GetAddress().GetEnvironmentId()
				var lists, stable, targetReads int
				var confirmations []time.Duration
				controller := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) {
					lists++
					var targets []*ioriv1.ControllerTargetSummary
					for n := 1; n <= 5; n++ {
						revision := int64(1)
						if n == 5 && time.Since(started) >= time.Second {
							revision++
						}
						targets = append(targets, pollTestRow(n, revision))
					}
					return &ioriv1.ListTargetsResponse{Targets: targets}, nil
				}, func(ctx context.Context, id string) (*ioriv1.ControllerTarget, error) {
					targetReads++
					if id == changed {
						return nil, errPollTestStatus
					}
					if !waitForPoll(ctx, 10*time.Second) {
						return nil, ctx.Err()
					}
					return nil, errPollTestAttempt
				})
				emit := func(event Event) {
					switch event.Err {
					case errPollTestStatus:
						confirmations = append(confirmations, time.Since(started))
					case errPollTestAttempt:
						stable++
					default:
						t.Errorf("unexpected event: %+v", event)
					}
					if stable == 4 && len(confirmations) > 0 {
						cancel()
					}
				}
				observe := func(err error) {
					if err != nil {
						t.Errorf("discovery: %v", err)
					}
				}
				if fast {
					if err := controller.RunInstallation(ctx, pollTestInterval, emit, observe); err != nil {
						t.Fatal(err)
					}
				} else {
					controller.PollWithDiscovery(ctx, emit, observe)
				}
				wantDelay, wantLists := 40*time.Second, 1
				if fast {
					wantDelay, wantLists = 10*time.Second, 5
				}
				if !slices.Equal(confirmations, []time.Duration{wantDelay}) || stable != 4 || targetReads != 5 || lists != wantLists {
					t.Fatalf("confirmations %v, stable %d, target reads %d, listings %d", confirmations, stable, targetReads, lists)
				}
			})
		})
	}
}

func TestInstallationTimingMeasuresListingAndAttemptSeparately(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	defer slog.SetDefault(previous)
	synctest.Test(t, func(t *testing.T) {
		listed := time.Now()
		controller := pollTestController(nil, func(context.Context, string) (*ioriv1.ControllerTarget, error) {
			time.Sleep(2 * time.Second)
			return nil, errors.New("sensitive error body")
		})
		target := targetCandidate{listedAt: listed, summary: pollTestRow(1, 3)}
		enrollment := Enrollment{Address: target.address()}
		time.Sleep(7 * time.Second)
		controller.attemptInstallationTarget(t.Context(), time.Second, enrolledTarget{target, enrollment}, true, nil, func(Event) {})
	})
	var got map[string]any
	if err := json.Unmarshal(log.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	delete(got, slog.TimeKey)
	want := map[string]any{
		slog.LevelKey: "INFO", slog.MessageKey: "installation target timing",
		"environment":       pollTestRow(1, 3).GetAddress().GetEnvironmentId(),
		"listed_generation": float64(1), "listed_revision": float64(3), "priority": true,
		"listed_to_start_ms": float64(7000), "reconcile_ms": float64(2000), "ready_report_accepted": false,
	}
	if !maps.Equal(got, want) {
		t.Errorf("unexpected controller timing fields: %v", got)
	}
}

func TestNativeInstallationTimingIncludesFailedEnrollment(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	defer slog.SetDefault(previous)
	enrollmentErr := errors.New("sensitive enrollment response")
	synctest.Test(t, func(t *testing.T) {
		listed := time.Now()
		reader := &installationDiscoveryFixture{account: "account"}
		reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
			time.Sleep(3 * time.Second)
			return nil, enrollmentErr
		}
		controller := &Controller{reader: reader, account: &accountDiscovery{
			installation: reader,
			template:     Enrollment{Address: fenceproof.Address{AccountID: reader.account}, Owners: []Owner{{}}},
		}}
		target := targetCandidate{listedAt: listed, summary: pollTestRow(1, 3), foreign: true}
		target.summary.Address.AccountId = "other-account"
		schedule := installationScheduleTiming{queuedAt: listed.Add(time.Second), scheduledAt: listed.Add(2 * time.Second),
			due: listed.Add(5 * time.Second), selectedAt: listed.Add(6 * time.Second), reason: "retry"}
		time.Sleep(7 * time.Second)
		result := controller.runNativeTarget(t.Context(), time.Second, target, false, schedule, false, func() {})
		if len(result.events) != 1 || !errors.Is(result.events[0].Err, enrollmentErr) {
			t.Fatal("the failed enrollment did not emit its reconciliation event")
		}
	})
	var got map[string]any
	if err := json.Unmarshal(log.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	delete(got, slog.TimeKey)
	want := map[string]any{
		slog.LevelKey: "INFO", slog.MessageKey: "installation target timing",
		"environment":       pollTestRow(1, 3).GetAddress().GetEnvironmentId(),
		"listed_generation": float64(1), "listed_revision": float64(3), "priority": false,
		"listed_to_dispatch_ms": float64(7000), "enrollment_ms": float64(3000),
		"schedule_reason": "retry", "listed_to_queue_ms": float64(1000), "queued_before_schedule_ms": float64(1000),
		"schedule_delay_ms": float64(3000), "queued_until_due_ms": float64(3000), "ready_queue_ms": float64(1000), "worker_handoff_ms": float64(1000),
		"ready_report_accepted": false, "reconcile_started": false, "failed": true,
	}
	if !maps.Equal(got, want) {
		t.Errorf("unexpected native installation timing fields: %v", got)
	}
}

func TestInstallationBatchCancelsScannerAndReleasesWaitingOwners(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		working, scanning, scanCanceled := make(chan struct{}), make(chan struct{}), make(chan struct{})
		controller := pollTestController(func(ctx context.Context) (*ioriv1.ListTargetsResponse, error) {
			close(scanning)
			<-ctx.Done()
			close(scanCanceled)
			return nil, ctx.Err()
		}, func(ctx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
			close(working)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		var batch []enrolledTarget
		var releases []int
		for index := 1; index <= 3; index++ {
			candidate := targetCandidate{summary: pollTestRow(index, 1)}
			enrollment := Enrollment{Address: candidate.address(), releaseInstallationOwner: func() { releases = append(releases, index) }}
			batch = append(batch, enrolledTarget{candidate, enrollment})
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			controller.reconcileInstallationBatch(ctx, pollTestInterval, batch, nil, true, func(event Event) {
				if !errors.Is(event.Err, context.Canceled) {
					t.Errorf("unexpected reconciliation event: %+v", event)
				}
			}, func(err error) { t.Errorf("canceled supplemental scan changed readiness: %v", err) })
		}()
		<-working
		<-scanning
		cancel()
		<-done
		<-scanCanceled
		if !slices.Equal(releases, []int{1, 2, 3}) {
			t.Fatalf("released owners %v, want all three once", releases)
		}
	})
}

func TestInstallationBatchReleasesSupersededOwnerBeforeSuccessiveUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		targetID := pollTestRow(4, 1).GetAddress().GetEnvironmentId()
		liveRevision := func() int64 {
			if time.Since(started) >= 11*time.Second {
				return 3
			}
			return 2
		}
		var stable, released int
		var attempted []int64
		controller := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) {
			return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{pollTestRow(4, liveRevision())}}, nil
		}, func(ctx context.Context, id string) (*ioriv1.ControllerTarget, error) {
			if id == targetID {
				if released != 1 {
					t.Errorf("priority reconciliation retained the preceding owner, release count %d", released)
				}
				attempted = append(attempted, liveRevision())
				return nil, errPollTestStatus
			}
			if waitForPoll(ctx, 10*time.Second) {
				stable++
			}
			return nil, errPollTestAttempt
		})
		var batch []enrolledTarget
		for index := 1; index <= 4; index++ {
			candidate := targetCandidate{summary: pollTestRow(index, 1)}
			enrollment := Enrollment{Address: candidate.address()}
			if index == 4 {
				enrollment.releaseInstallationOwner = func() { released++ }
			}
			batch = append(batch, enrolledTarget{candidate, enrollment})
		}
		controller.reconcileInstallationBatch(t.Context(), pollTestInterval, batch, nil, true, func(event Event) {
			if event.Err != errPollTestAttempt && event.Err != errPollTestStatus {
				t.Errorf("unexpected event: %+v", event)
			}
		}, func(err error) { t.Errorf("unexpected discovery failure: %v", err) })
		if !slices.Equal(attempted, []int64{2, 3}) || stable != 3 || released != 1 {
			t.Fatalf("priority revisions %v, ordinary targets %d, superseded owner releases %d", attempted, stable, released)
		}
	})
}

func TestRunInstallationSupplementalListingFailureInvalidatesReadiness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		unavailable := errors.New("fixture target list unavailable")
		var lists, gets int
		controller := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) {
			lists++
			if lists > 1 {
				return nil, unavailable
			}
			return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{pollTestRow(1, 1), pollTestRow(2, 1)}}, nil
		}, func(ctx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
			gets++
			<-ctx.Done()
			return nil, ctx.Err()
		})
		var readiness []error
		var discoveryEvents int
		err := controller.RunInstallation(ctx, pollTestInterval, func(event Event) {
			if errors.Is(event.Err, unavailable) {
				discoveryEvents++
			}
		}, func(err error) {
			readiness = append(readiness, err)
			if err != nil {
				cancel()
			}
		})
		if err != nil || !slices.Equal(readiness, []error{nil, unavailable}) || controller.account.ready ||
			lists != 2 || gets != 1 || discoveryEvents != 1 {
			t.Fatalf("run error %v, readiness %v, ready %t, listings %d, target reads %d, discovery events %d",
				err, readiness, controller.account.ready, lists, gets, discoveryEvents)
		}
	})
}

func TestRunInstallationRefreshesReadinessDuringLongEffects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			time.Sleep(170 * time.Second)
			cancel()
		}()

		unavailable := errors.New("fixture final discovery page unavailable")
		gets, failures := 0, 0
		pages := make(map[time.Duration][]int)
		reader := accountDiscoveryReader{
			discoveryReader: discoveryReader{
				list: func(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
					if request.GetProjectId() == "project" {
						return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{pollTestRow(1, 1)}}, nil
					}
					return &ioriv1.ListTargetsResponse{}, nil
				},
				get: func(ctx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
					gets++
					<-ctx.Done()
					return nil, ctx.Err()
				},
			},
			listProjects: func(_ context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
				elapsed := time.Since(started)
				index, _ := strconv.Atoi(request.GetPageToken())
				pages[elapsed] = append(pages[elapsed], index)
				if request.GetPageSize() != assignedProjectPageSize {
					t.Errorf("unexpected discovery page size: %d", request.GetPageSize())
				}
				if elapsed == 0 {
					return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"project"}}, nil
				}
				if elapsed == 92*time.Second && index == 4 {
					return nil, unavailable
				}
				if index == 4 {
					return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{"project"}}, nil
				}
				return &ioriv1.ListAssignedProjectsResponse{
					ProjectIds:    []string{fmt.Sprintf("earlier-project-%d", index)},
					NextPageToken: proto.String(strconv.Itoa(index + 1)),
				}, nil
			},
		}
		template := Enrollment{Address: fenceproof.Address{AccountID: "account"}}
		controller := &Controller{reader: reader, account: &accountDiscovery{reader: reader, template: template}}
		type observation struct {
			elapsed time.Duration
			err     error
		}
		var observations []observation
		err := controller.RunInstallation(ctx, pollTestInterval, func(event Event) {
			if event.Err == unavailable {
				failures++
			} else if !errors.Is(event.Err, context.Canceled) {
				t.Errorf("unexpected event: %+v", event)
			}
		}, func(err error) {
			observations = append(observations, observation{elapsed: time.Since(started), err: err})
		})
		want := []observation{{0, nil}, {46 * time.Second, nil}, {92 * time.Second, unavailable},
			{95 * time.Second, nil}, {141 * time.Second, nil}}
		if err != nil || !slices.Equal(observations, want) || gets != 1 || failures != 1 || !controller.account.ready {
			t.Fatalf("run error %v, readiness %v, ready %t, reconcile reads %d, discovery events %d",
				err, observations, controller.account.ready, gets, failures)
		}
		wantFirstPages, wantLastPage := []int{0, 1, 2, 3}, []int{4}
		for _, second := range []time.Duration{45, 91, 94, 140} {
			start := second * time.Second
			if !slices.Equal(pages[start], wantFirstPages) || !slices.Equal(pages[start+time.Second], wantLastPage) {
				t.Fatalf("unexpected project walk at %v: %v / %v", start, pages[start], pages[start+time.Second])
			}
		}
		if !slices.Equal(pages[93*time.Second], wantLastPage) || len(pages) != 10 {
			t.Fatalf("unexpected project listing times: %v", pages)
		}
	})
}

func TestInstallationUpdatePrefersAdvanceAndRetriesOnlyUnconfirmedPairs(t *testing.T) {
	now := time.Now()
	candidate := func(index int, revision int64) targetCandidate {
		return targetCandidate{summary: pollTestRow(index, revision)}
	}
	initial, newer, latest := candidate(1, 1), candidate(1, 2), candidate(1, 3)
	ready, unconfirmed := candidate(2, 1), candidate(3, 1)
	attempts := map[string]installationAttempt{
		initial.address().EnvironmentID:     {hint: newer, retryAfter: now.Add(time.Second)},
		ready.address().EnvironmentID:       {hint: ready},
		unconfirmed.address().EnvironmentID: {hint: unconfirmed, retryAfter: now},
	}
	for _, tc := range []struct {
		name  string
		hints []targetCandidate
		want  targetCandidate
		found bool
	}{
		{"advanced version ahead of retry", []targetCandidate{unconfirmed, initial, latest}, latest, true},
		{"no repeated ready pair, older version or early retry", []targetCandidate{ready, initial, newer}, targetCandidate{}, false},
		{"retry pending readiness", []targetCandidate{ready, initial, newer, unconfirmed}, unconfirmed, true},
		{"find new workload", []targetCandidate{candidate(4, 1)}, candidate(4, 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, found := nextInstallationUpdate(tc.hints, attempts, now)
			if found != tc.found || !proto.Equal(got.summary, tc.want.summary) {
				t.Fatalf("priority %v, %t, want %v, %t", got.summary, found, tc.want.summary, tc.found)
			}
		})
	}
}

func TestInstallationReadinessSchedulesNewRevisionsAheadOfConfirmedTargets(t *testing.T) {
	candidate := func(index int, revision int64) targetCandidate {
		return targetCandidate{summary: pollTestRow(index, revision)}
	}
	active, updated, other, lost, deleted := candidate(1, 1), candidate(2, 1), candidate(3, 1), candidate(4, 1), candidate(5, 1)
	previous := installationReadiness{}
	for _, hint := range []targetCandidate{active, updated, other, lost, deleted} {
		if previous.record(hint, true) {
			t.Fatal("confirmed revisions should not be retried immediately")
		}
	}
	updated.summary.Revision = proto.Int64(2)
	moved := candidate(3, 1)
	moved.summary.Address.ProjectId = "different-project"
	generation := candidate(4, 1)
	generation.summary.Generation++
	fresh := candidate(6, 1)
	confirmed := candidate(7, 1)
	previous.record(confirmed, true)
	batch := []enrolledTarget{{candidate: active}, {candidate: updated}, {candidate: confirmed}, {candidate: moved}, {candidate: generation}, {candidate: fresh}}
	ready := previous.orderBatch(batch)
	if len(ready) != 2 {
		t.Fatalf("retained outdated or unrelated readiness: %v", ready)
	}
	for i, want := range []targetCandidate{updated, moved, generation, fresh, active, confirmed} {
		if !proto.Equal(batch[i].candidate.summary, want.summary) {
			t.Fatalf("wrong slot %d: got %v, want %v", i, batch[i].candidate.summary, want.summary)
		}
	}
	if ready.record(active, false) {
		t.Fatal("transient failure on an already ready revision stole a priority retry")
	}
	if !ready.record(active, false) {
		t.Fatal("a second failed ordinary pass must remain eligible for retry")
	}
	if !ready.record(updated, false) || !ready.record(generation, false) || !ready.record(moved, false) {
		t.Fatal("old readiness granted to a new assignment")
	}
	if ready.record(updated, true) || ready.record(updated, false) {
		t.Fatal("priority retry ignored a fresh receipt")
	}
	if stale := ready.orderBatch(nil); len(stale) > 0 {
		t.Fatal("readiness retained after discovery removed the target")
	}
}

func TestInstallationReadyHintsNeverSkipOrdinaryReconciliation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var order []string
		c := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) { return &ioriv1.ListTargetsResponse{}, nil },
			func(_ context.Context, id string) (*ioriv1.ControllerTarget, error) {
				order = append(order, id)
				time.Sleep(12 * time.Second)
				return nil, errPollTestAttempt
			})
		var batch []enrolledTarget
		schedule := installationReadiness{}
		for n := 1; n <= 5; n++ {
			candidate := targetCandidate{summary: pollTestRow(n, 1)}
			batch = append(batch, enrolledTarget{candidate, Enrollment{Address: candidate.address()}})
			if n < 5 {
				schedule.record(candidate, true)
			}
		}
		start := time.Now()
		recent := schedule.orderBatch(batch)
		c.reconcileInstallationBatch(ctx, pollTestInterval, batch, recent, true, func(e Event) {
			if e.Err != errPollTestAttempt {
				t.Fatalf("unexpected reconciliation error: %v", e.Err)
			}
			if len(order) == 1 && time.Since(start) != 12*time.Second {
				t.Error("new target waited for the existing batch")
			}
		}, func(err error) {
			if err != nil {
				t.Errorf("unexpected discovery error: %v", err)
			}
		})
		want := []string{}
		for _, n := range []int{5, 1, 2, 3, 4} {
			want = append(want, pollTestRow(n, 1).Address.EnvironmentId)
		}
		if !slices.Equal(order, want) || len(recent) != 0 {
			t.Fatalf("expected each target exactly once, got %v and retained %v", order, recent)
		}
	})
}
