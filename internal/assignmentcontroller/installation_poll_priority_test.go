// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstallationRetryUsesNextPrioritySlotWhenOrdinaryIsConfirmed(t *testing.T) {
	type attempt struct {
		target int
		second int
	}
	for _, tc := range []struct {
		name        string
		confirmed   bool
		firstEffect time.Duration
		want        []attempt
	}{
		{"long confirmed ordinary", true, 20 * time.Second, []attempt{{1, 0}, {4, 10}, {4, 35}, {2, 39}, {3, 72}, {5, 82}}},
		{"unknown ordinary", false, 20 * time.Second, []attempt{{1, 0}, {4, 10}, {2, 30}, {4, 63}, {3, 67}, {5, 77}}},
		{"unconfirmed without a newer listing", true, 3 * time.Second, []attempt{{1, 0}, {4, 10}, {2, 13}, {4, 46}, {3, 50}, {5, 60}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				var order []attempt
				var revisionAttempts atomic.Int32
				targetNumber := make(map[string]int, 5)
				for index := 1; index <= 5; index++ {
					targetNumber[pollTestRow(index, 1).GetAddress().GetEnvironmentId()] = index
				}
				controller := pollTestController(func(context.Context) (*ioriv1.ListTargetsResponse, error) {
					newest := pollTestRow(4, 2)
					if revisionAttempts.Load() > 1 {
						newest = pollTestRow(5, 1)
					}
					return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{newest}}, nil
				}, func(_ context.Context, id string) (*ioriv1.ControllerTarget, error) {
					number := targetNumber[id]
					order = append(order, attempt{number, int(time.Since(started) / time.Second)})
					switch number {
					case 1, 3:
						time.Sleep(10 * time.Second)
					case 2:
						time.Sleep(33 * time.Second)
					case 4:
						if revisionAttempts.Add(1) == 1 {
							time.Sleep(tc.firstEffect)
						} else {
							time.Sleep(4 * time.Second)
						}
					}
					return nil, errPollTestAttempt
				})
				controller.account.template.installationStatus = &InstallationWorkloadStatus{}
				controller.account.template.StatusReporter = statusReportFunc(func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error) {
					t.Error("fixture unexpectedly reported a status after a failed target read")
					return nil, errPollTestAttempt
				})
				var batch []enrolledTarget
				recent := installationReadiness{}
				for index := 1; index <= 4; index++ {
					candidate := targetCandidate{summary: pollTestRow(index, 1)}
					batch = append(batch, enrolledTarget{candidate, Enrollment{Address: candidate.address()}})
					if index == 2 && tc.confirmed {
						recent.record(candidate, true)
					}
				}
				controller.reconcileInstallationBatch(t.Context(), 5*time.Second, batch, recent, true, func(event Event) {
					if event.Err != errPollTestAttempt {
						t.Errorf("unexpected reconciliation event: %+v", event)
					}
				}, func(err error) {
					if err != nil {
						t.Errorf("unexpected discovery error: %v", err)
					}
				})
				if !slices.Equal(order, tc.want) {
					t.Fatalf("reconciliation starts %v, want %v", order, tc.want)
				}
			})
		})
	}
}

func TestInstallationRetryDoesNotWaitForMovedOrCanceledTarget(t *testing.T) {
	for _, stop := range []string{"moved target", "changed ordinary", "another priority", "canceled"} {
		t.Run(stop, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				onHold := targetCandidate{summary: pollTestRow(4, 2), listedAt: started.Add(-10 * time.Second)}
				confirmed := targetCandidate{summary: pollTestRow(2, 1), listedAt: started.Add(-10 * time.Second)}
				retry := installationAttempt{hint: onHold, retryAfter: started.Add(5 * time.Second)}
				attempts := map[string]installationAttempt{
					onHold.address().EnvironmentID:    retry,
					confirmed.address().EnvironmentID: {hint: confirmed},
				}
				current := onHold
				current.listedAt = started.Add(-5 * time.Second)
				hints := []targetCandidate{current}
				updates := make(chan []targetCandidate, 1)
				go func() {
					time.Sleep(2 * time.Second)
					switch stop {
					case "moved target":
						moved := targetCandidate{summary: proto.CloneOf(current.summary), listedAt: time.Now()}
						moved.summary.Address.ApplicationId = pollTestRow(5, 1).GetAddress().GetApplicationId()
						updates <- []targetCandidate{current, moved}
					case "changed ordinary":
						changed := targetCandidate{summary: pollTestRow(2, 1), listedAt: time.Now()}
						changed.summary.Address.ApplicationId = pollTestRow(6, 1).GetAddress().GetApplicationId()
						updates <- []targetCandidate{current, changed}
					case "another priority":
						updates <- []targetCandidate{current, {summary: pollTestRow(5, 1), listedAt: time.Now()}}
					case "canceled":
						cancel()
					}
				}()
				if hint, found := waitForInstallationRetry(ctx, updates, &hints, attempts, retry, confirmed); found || time.Since(started) != 2*time.Second {
					t.Fatalf("retry %v at %v after %s, context %v", hint.summary, time.Since(started), stop, ctx.Err())
				}
			})
		})
	}
}
