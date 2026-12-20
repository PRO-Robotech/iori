// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

func TestInstallationHTTPSRefreshSharesTheWorkerLimitAndApplicationLock(t *testing.T) {
	now := time.Now()
	s := installationScheduler{targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool)}
	var hints []targetCandidate
	for i := 1; i <= 7; i++ {
		hints = append(hints, targetCandidate{summary: pollTestRow(i, 1)})
		hints[i-1].summary.Mode = activeMode
	}
	hints[1].summary.Address.ApplicationId = hints[0].address().ApplicationID
	if err := s.accept(now, hints); err != nil {
		t.Fatal(err)
	}
	first := s.targets[hints[0].address().EnvironmentID]
	other := s.targets[hints[2].address().EnvironmentID]
	work := &installationHTTPSWork{workload: ManagedHTTPSWorkload{ReadyAt: now}}
	s.queueHTTPS(now, first, installationHTTPSResult{pending: work})
	if s.nextHTTPS(now) != nil {
		t.Fatal("HTTPS was deferred before its first successful publication")
	}
	s.queueHTTPS(now, first, installationHTTPSResult{published: true})
	s.queueHTTPS(now, other, installationHTTPSResult{published: true})
	s.queueHTTPS(now, first, installationHTTPSResult{pending: work})
	s.queueHTTPS(now, other, installationHTTPSResult{pending: work})
	selected := s.nextHTTPS(now)
	if selected != first {
		t.Fatal("the oldest HTTPS task was not selected")
	}
	hint, _, routeCtx := s.startHTTPS(t.Context(), selected)
	defer s.cancelHTTPS(hint.address().EnvironmentID)
	if s.nextHTTPS(now) != nil {
		t.Fatal("an unrelated HTTPS refresh started while the HTTPS worker was busy")
	}
	for len(s.apps) < installationWorkers {
		workload, _ := s.next(now)
		if workload == nil || workload.hint.address().ApplicationID == hint.address().ApplicationID {
			t.Fatal("slow HTTPS held an independent worker or released its own Application")
		}
		s.start(workload, now)
	}
	if len(s.apps) != installationWorkers {
		t.Fatal("HTTPS escaped the installation concurrency limit")
	}
	hints[0] = targetCandidate{summary: pollTestRow(1, 2)}
	hints[0].summary.Mode = activeMode
	if err := s.accept(now.Add(time.Second), hints); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(routeCtx.Err(), context.Canceled) || !s.apps[installationApplicationOf(hint.address())] {
		t.Fatal("the successor did not cancel HTTPS while retaining the Application lock until completion")
	}
	if s.finishHTTPS(hint) || s.apps[installationApplicationOf(hint.address())] || first.httpsPublished {
		t.Fatal("superseded HTTPS completion affected the successor or retained its lock")
	}
}

func TestInstallationHTTPSRefreshCoalescesOnlyFreshAcceptedWork(t *testing.T) {
	now := time.Now()
	s := installationScheduler{targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool)}
	hint := targetCandidate{summary: pollTestRow(1, 1)}
	hint.summary.Mode = activeMode
	if err := s.accept(now, []targetCandidate{hint}); err != nil {
		t.Fatal(err)
	}
	target := s.targets[hint.address().EnvironmentID]
	s.queueHTTPS(now, target, installationHTTPSResult{published: true})
	s.queueHTTPS(now, target, installationHTTPSResult{pending: &installationHTTPSWork{workload: ManagedHTTPSWorkload{ReadyAt: now}}})
	fresh := now.Add(30 * time.Second)
	s.queueHTTPS(fresh, target, installationHTTPSResult{pending: &installationHTTPSWork{workload: ManagedHTTPSWorkload{ReadyAt: fresh}}})
	if !target.pendingHTTPS.queuedAt.Equal(now) || !target.pendingHTTPS.work.workload.ReadyAt.Equal(fresh) {
		t.Fatal("a repeated accepted report lost the queue position or left the stale evidence queued")
	}
	if s.nextHTTPS(fresh.Add(statusevidence.Freshness)) != nil || target.pendingHTTPS != nil {
		t.Fatal("expired readiness could still dispatch HTTPS")
	}
	s.queueHTTPS(now, target, installationHTTPSResult{pending: &installationHTTPSWork{workload: ManagedHTTPSWorkload{ReadyAt: now}}})
	s.queueHTTPS(now, target, installationHTTPSResult{})
	if target.pendingHTTPS != nil {
		t.Fatal("a newer attempt without accepted HTTPS evidence left a previously queued sample dispatchable")
	}
}

func TestInstallationHTTPSRefreshMakesCapacityAvailableAfterWorkloadReports(t *testing.T) {
	at := time.Now()
	s := installationScheduler{targets: make(map[string]*queuedInstallationTarget), apps: make(map[installationApplication]bool)}
	var hints []targetCandidate
	for i := 1; i <= installationWorkers; i++ {
		hint := targetCandidate{summary: pollTestRow(i, 1)}
		hint.summary.Mode = activeMode
		hints = append(hints, hint)
	}
	if err := s.accept(at, hints); err != nil {
		t.Fatal(err)
	}
	for _, hint := range hints {
		target := s.targets[hint.address().EnvironmentID]
		s.queueHTTPS(at, target, installationHTTPSResult{published: true})
		s.start(target, at)
	}
	waiting := targetCandidate{summary: pollTestRow(installationWorkers+1, 1)}
	waiting.summary.Mode = activeMode
	if err := s.accept(at.Add(time.Second), append(hints, waiting)); err != nil {
		t.Fatal(err)
	}
	reported := at.Add(15 * time.Second)
	for _, hint := range hints {
		s.finish(reported, time.Second, installationAttempt{hint: hint, convergedAt: reported,
			https: installationHTTPSResult{pending: &installationHTTPSWork{workload: ManagedHTTPSWorkload{ReadyAt: reported}}}})
	}
	route := s.nextHTTPS(reported)
	if route == nil {
		t.Fatal("previously published HTTPS refresh was lost")
	}
	hint, _, _ := s.startHTTPS(t.Context(), route)
	defer s.cancelHTTPS(hint.address().EnvironmentID)
	workload, _ := s.next(reported)
	if workload == nil || workload.hint.address() != waiting.address() || len(s.apps) != 1 || s.nextHTTPS(reported) != nil {
		t.Fatal("independent reconciliation still had to wait for all repeated HTTPS phases after the workload reports")
	}
}
