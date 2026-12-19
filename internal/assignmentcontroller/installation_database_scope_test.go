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

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func databaseScopeTestCandidate(index int, generation, revision int64) targetCandidate {
	row := pollTestRow(index, revision)
	row.Address.AccountId = "tenant"
	row.Generation = generation
	return targetCandidate{summary: row, foreign: true}
}

func TestInstallationDatabaseScopeRetriesOnlyAfterAnAcceptedInventory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failing := databaseScopeTestCandidate(1, 1, 1)
		healthy := databaseScopeTestCandidate(2, 1, 1)
		pending := databaseScopeTestCandidate(3, 1, 1)
		pending.summary.Mode = pendingMode
		empty := databaseScopeTestCandidate(4, 1, 0)
		home := targetCandidate{summary: pollTestRow(5, 1)}
		candidates := []targetCandidate{failing, healthy, pending, empty, home}
		var calls []fenceproof.Address
		var failures int
		worker := newInstallationDatabaseScopeWorker(func(_ context.Context, address fenceproof.Address) error {
			calls = append(calls, address)
			if address == failing.address() && failures < 2 {
				failures++
				return errors.New("database unavailable")
			}
			return nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go worker.run(ctx)
		scheduler := installationScheduler{
			targets:        make(map[string]*queuedInstallationTarget),
			databaseScopes: worker,
		}
		accept := func(rows []targetCandidate) {
			t.Helper()
			if err := scheduler.accept(time.Now(), rows); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}

		accept(candidates)
		if want := []fenceproof.Address{failing.address(), healthy.address()}; !slices.Equal(calls, want) {
			t.Fatalf("database scope calls = %v, want %v", calls, want)
		}
		accept(candidates)
		time.Sleep(installationDatabaseScopeRetryDelay)
		synctest.Wait()
		if len(calls) != 2 {
			t.Fatal("clock or early inventory caused a retry")
		}
		regressed := databaseScopeTestCandidate(1, 1, 0)
		if err := scheduler.accept(time.Now(), []targetCandidate{databaseScopeTestCandidate(6, 1, 1), regressed}); !errors.Is(err, errAssignedProjects) {
			t.Fatalf("regressed inventory returned %v", err)
		}
		synctest.Wait()
		if len(calls) != 2 {
			t.Fatal("rejected inventory caused work")
		}

		accept(candidates)
		time.Sleep(installationDatabaseScopeRetryDelay)
		accept(candidates)
		if len(calls) != 3 {
			t.Fatal("second retry did not honor increased backoff")
		}
		time.Sleep(installationDatabaseScopeRetryDelay)
		accept(candidates)
		if len(calls) != 4 || calls[2] != failing.address() || calls[3] != failing.address() {
			t.Fatalf("retry calls = %v", calls)
		}
		time.Sleep(installationDatabaseScopeRetryCap)
		accept(candidates)
		accept([]targetCandidate{databaseScopeTestCandidate(1, 1, 2), healthy})
		if len(calls) != 4 {
			t.Fatal("a successful scope ran again for the same assignment generation")
		}
		accept([]targetCandidate{databaseScopeTestCandidate(1, 2, 2), healthy})
		if len(calls) != 5 || calls[4] != failing.address() {
			t.Fatal("new assignment generation did not reset the successful scope")
		}
	})
}

func TestInstallationDatabaseScopeUsesLatestInventoryAndDropsRemovedCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reappears := databaseScopeTestCandidate(1, 1, 1)
		replaced := databaseScopeTestCandidate(2, 1, 1)
		latest := databaseScopeTestCandidate(3, 1, 1)
		started := make(chan struct{})
		canceled := make(chan struct{})
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		var calls []fenceproof.Address
		worker := newInstallationDatabaseScopeWorker(func(ctx context.Context, address fenceproof.Address) error {
			calls = append(calls, address)
			if len(calls) == 1 {
				close(started)
				<-ctx.Done()
				close(canceled)
				<-release
			}
			return nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go worker.run(ctx)

		worker.accept(time.Now(), []targetCandidate{reappears, replaced})
		<-started
		worker.accept(time.Now(), nil)
		worker.accept(time.Now(), []targetCandidate{reappears, latest})
		<-canceled
		synctest.Wait()
		if len(calls) != 1 {
			t.Fatal("overlapping database scope calls")
		}
		unblock()
		synctest.Wait()
		if want := []fenceproof.Address{reappears.address(), reappears.address(), latest.address()}; !slices.Equal(calls, want) {
			t.Fatalf("database scope calls = %v, want %v", calls, want)
		}
	})
}

func TestInstallationDatabaseScopeTimeoutLetsAnotherEnvironmentProceed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		blocked := databaseScopeTestCandidate(1, 1, 1)
		healthy := databaseScopeTestCandidate(2, 1, 1)
		start := time.Now()
		var healthyAt time.Time
		worker := newInstallationDatabaseScopeWorker(func(ctx context.Context, address fenceproof.Address) error {
			if address == blocked.address() {
				<-ctx.Done()
				return ctx.Err()
			}
			healthyAt = time.Now()
			return nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go worker.run(ctx)

		worker.accept(start, []targetCandidate{blocked, healthy})
		time.Sleep(installationDatabaseScopeTimeout)
		synctest.Wait()
		if want := start.Add(installationDatabaseScopeTimeout); !healthyAt.Equal(want) {
			t.Fatalf("healthy scope ran at %v, want %v", healthyAt, want)
		}
	})
}

func TestNativeInstallationDatabaseScopeWaitsForCompleteInventoryAndDrainsOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		candidate := databaseScopeTestCandidate(1, 1, 1)
		unavailable := errors.New("inventory tail unavailable")
		effectFailure := errors.New("workload attempt reached GetTarget")
		scopeStarted, scopeCanceled := make(chan struct{}), make(chan struct{})
		waitTail, cleanScope := make(chan struct{}), make(chan struct{})
		unblockTail := sync.OnceFunc(func() { close(waitTail) })
		unblockScope := sync.OnceFunc(func() { close(cleanScope) })
		defer unblockTail()
		defer unblockScope()

		var discoveryCtx context.Context
		var ctxMu sync.Mutex
		listProjects := 0
		reader := &installationDiscoveryFixture{controller: "controller", account: "account"}
		reader.listProjects = func(ctx context.Context, req *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
			if req.GetPageToken() == "tail" {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-waitTail:
					return nil, unavailable
				}
			}
			listProjects++
			page := &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{candidate.address().ProjectID}}
			if listProjects == 1 {
				cursor := "tail"
				page.NextPageToken = &cursor
			}
			return page, nil
		}
		reader.list = func(ctx context.Context, _ *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
			ctxMu.Lock()
			discoveryCtx = ctx
			ctxMu.Unlock()
			return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{candidate.summary}}, nil
		}
		reader.get = func(ctx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
			ctxMu.Lock()
			isDiscovery := ctx == discoveryCtx
			ctxMu.Unlock()
			if isDiscovery {
				return nil, errPollTestAttempt
			}
			return nil, effectFailure
		}
		controller := &Controller{reader: reader, account: &accountDiscovery{
			reader: reader, installation: reader,
			template: Enrollment{Address: fenceproof.Address{AccountID: "account"}, Owners: []Owner{{Scope: ownercontrol.Scope{ControllerID: "controller"}}}},
			workloadFactory: &InstallationWorkloadFactory{ReconcileDatabaseScope: func(ctx context.Context, address fenceproof.Address) error {
				if address != candidate.address() {
					t.Error("database scope callback received an unexpected Environment")
				}
				close(scopeStarted)
				<-ctx.Done()
				close(scopeCanceled)
				<-cleanScope
				return ctx.Err()
			}},
		}}
		workload := make(chan struct{})
		workloadSeen := sync.OnceFunc(func() { close(workload) })
		done := make(chan error, 1)
		go func() {
			done <- controller.RunInstallation(ctx, pollTestInterval, func(event Event) {
				if errors.Is(event.Err, effectFailure) {
					workloadSeen()
				}
			}, nil)
		}()

		synctest.Wait()
		select {
		case <-scopeStarted:
			t.Fatal("an incomplete inventory reached the database scope callback")
		default:
		}
		unblockTail()
		synctest.Wait()
		select {
		case <-scopeStarted:
			t.Fatal("a failed inventory reached the database scope callback")
		default:
		}
		time.Sleep(pollTestInterval)
		<-scopeStarted
		synctest.Wait()
		select {
		case <-workload:
		default:
			t.Fatal("database scope callback impeded workload scheduling")
		}
		cancel()
		<-scopeCanceled
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("scheduler returned before the database scope worker drained")
		default:
		}
		unblockScope()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestInstallationDatabaseScopeIsOptional(t *testing.T) {
	worker := newInstallationDatabaseScopeWorker(nil)
	if worker != nil {
		t.Fatal("scheduler allocated a database scope worker without a callback")
	}
	scheduler := installationScheduler{
		targets:        make(map[string]*queuedInstallationTarget),
		databaseScopes: worker,
	}
	now := time.Now()
	candidate := databaseScopeTestCandidate(1, 1, 1)
	if err := scheduler.accept(now, []targetCandidate{candidate}); err != nil {
		t.Fatal(err)
	}
	if target, _ := scheduler.next(now); target == nil || target.hint.address() != candidate.address() {
		t.Fatal("omitting database scope callback prevented workload scheduling")
	}
}
