// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

func TestRouteLedgerPostgres(t *testing.T) {
	admin, config := routeLedgerTestConfig(t)
	wal := new(routeLedgerTestWAL)
	checkConfig := testpostgres.TraceAdmission(t, config)
	first := openRouteLedgerForTest(t, config, wal)
	second := openRouteLedgerForTest(t, config, wal)
	checkConfig()
	initial := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: routeLedgerTestDigest("a")}
	oldBackend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}
	newBackend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-b"}

	t.Run("trusted fence owner", func(t *testing.T) {
		testTrustedFenceOwner(t, admin, first, second, wal, oldBackend)
	})
	t.Run("verified pool owner", func(t *testing.T) {
		testVerifiedPoolOwner(t, admin, config, second, wal)
	})

	t.Run("bootstrap r0 fences one route per target without serving", func(t *testing.T) {
		ctx := t.Context()
		scope := routeLedgerTestScope("bootstrap")
		bootstrap := initial
		bootstrap.Revision = 0
		activateRouteLedgerForTest(t, first, scope, bootstrap)
		start := routeLedgerSnapshotForTest(t, second, scope)
		checkRouteLedgerDestinations(t, start)
		if _, err := first.SwitchPool(ctx, scope, bootstrap, start.EdgeVersion, "early", []Backend{oldBackend}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("bootstrap accepted a pool: %v", err)
		}
		if _, err := second.Admit(ctx, scope, "early"); !errors.Is(err, ErrNoBackend) {
			t.Fatalf("bootstrap dispatched a request: %v", err)
		}
		if _, err := first.LookupClaim(ctx, scope, "early"); !errors.Is(err, ErrRequestMissing) {
			t.Fatalf("bootstrap dispatch lookup: %v", err)
		}
		alias := scope
		alias.RouteVersion = "v2"
		if _, err := second.CloseFence(ctx, alias, initial); !errors.Is(err, ErrConflict) {
			t.Fatalf("one target accepted another independent route fence: %v", err)
		}
		activateRouteLedgerForTest(t, first, scope, initial)
		routeLedgerSwitchForTest(t, second, scope, initial, "first-declaration", []Backend{oldBackend})
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, first, scope), Destination{Backend: oldBackend, Accepting: true})
	})

	t.Run("switch accounts for admitted requests until exact completion", func(t *testing.T) {
		ctx := t.Context()
		scope := routeLedgerTestScope("switch")
		activateRouteLedgerForTest(t, first, scope, initial)
		firstVersion := routeLedgerSwitchForTest(t, first, scope, initial, "select-old", []Backend{oldBackend})
		held := routeLedgerAdmitForTest(t, second, scope, initial, "held", oldBackend)

		expectedVersion := routeLedgerSnapshotForTest(t, first, scope).EdgeVersion
		newVersion, err := first.SwitchPool(ctx, scope, initial, expectedVersion, "select-new", []Backend{newBackend})
		if err != nil || newVersion <= expectedVersion || newVersion <= firstVersion {
			t.Fatalf("edge version after switch = %d, expected previous = %d: %v", newVersion, expectedVersion, err)
		}
		if replay, err := second.SwitchPool(ctx, scope, initial, expectedVersion, "select-new", []Backend{newBackend}); err != nil || replay != newVersion {
			t.Fatalf("switch replay version = %d, original = %d: %v", replay, newVersion, err)
		}
		if _, err := second.SwitchPool(ctx, scope, initial, expectedVersion, "select-new", []Backend{oldBackend}); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed switch replay: %v", err)
		}
		if _, err := second.SwitchPool(ctx, scope, initial, expectedVersion, "late-switch", []Backend{oldBackend}); !errors.Is(err, ErrStale) {
			t.Fatalf("late new command with a stale version changed the current pool: %v", err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope),
			Destination{Backend: oldBackend, InFlight: 1}, Destination{Backend: newBackend, Accepting: true})
		current := routeLedgerAdmitForTest(t, second, scope, initial, "current", newBackend)

		wrong := held
		wrong.Backend = newBackend
		if err := first.Finish(ctx, scope, wrong); !errors.Is(err, ErrConflict) {
			t.Fatalf("completion with a different backend: %v", err)
		}
		wrongVersion := held
		wrongVersion.EdgeVersion++
		if err := first.Finish(ctx, scope, wrongVersion); !errors.Is(err, ErrConflict) {
			t.Fatalf("completion with a different dispatch version: %v", err)
		}
		wrongFence := held
		wrongFence.Fence.Revision++
		if err := first.Finish(ctx, scope, wrongFence); !errors.Is(err, ErrConflict) {
			t.Fatalf("completion with a different dispatch fence: %v", err)
		}
		if err := first.Finish(ctx, routeLedgerTestScope("foreign"), held); !errors.Is(err, ErrInvalid) {
			t.Fatalf("completion with a different route scope: %v", err)
		}
		before := routeLedgerSnapshotForTest(t, first, scope)
		checkRouteLedgerDestinations(t, before,
			Destination{Backend: oldBackend, InFlight: 1}, Destination{Backend: newBackend, Accepting: true, InFlight: 1})
		if err := first.Finish(ctx, scope, held); err != nil {
			t.Fatalf("complete held request: %v", err)
		}
		finished := routeLedgerSnapshotForTest(t, second, scope)
		if finished.EdgeVersion <= before.EdgeVersion {
			t.Fatalf("removing a drained backend did not advance the edge version: %d then %d", before.EdgeVersion, finished.EdgeVersion)
		}
		checkRouteLedgerDestinations(t, finished, Destination{Backend: newBackend, Accepting: true, InFlight: 1})
		if err := second.Finish(ctx, scope, held); err != nil {
			t.Fatalf("repeat exact completion: %v", err)
		}
		if err := second.Finish(ctx, scope, wrong); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed replay of completed request: %v", err)
		}
		if replay := routeLedgerSnapshotForTest(t, second, scope); replay.EdgeVersion != finished.EdgeVersion {
			t.Fatalf("completion replay changed the edge version: %d then %d", finished.EdgeVersion, replay.EdgeVersion)
		}

		routeLedgerSwitchForTest(t, first, scope, initial, "drain", []Backend{})
		if claim, err := second.Admit(ctx, scope, "after-drain"); !errors.Is(err, ErrNoBackend) || claim != (Claim{}) {
			t.Fatalf("new admission after drain: %+v, %v", claim, err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), Destination{Backend: newBackend, InFlight: 1})
		if err := first.Finish(ctx, scope, current); err != nil {
			t.Fatalf("complete last draining request: %v", err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope))
	})

	t.Run("competing fence publications reject previous pairs", func(t *testing.T) {
		ctx := t.Context()
		scope := routeLedgerTestScope("fence")
		activateRouteLedgerForTest(t, first, scope, initial)
		routeLedgerSwitchForTest(t, first, scope, initial, "old-pool", []Backend{oldBackend})
		candidates := []Fence{
			{Generation: 2, Revision: 1, ControllerID: "controller-b", TargetsDigest: initial.TargetsDigest},
			{Generation: 2, Revision: 1, ControllerID: "controller-c", TargetsDigest: routeLedgerTestDigest("c")},
		}
		type result struct {
			state FenceState
			err   error
		}
		start, results := make(chan struct{}), make(chan result, len(candidates))
		for index, ledger := range []*Store{first, second} {
			go func() {
				<-start
				state, err := ledger.CloseFence(ctx, scope, candidates[index])
				results <- result{state, err}
			}()
		}
		close(start)
		a, b := <-results, <-results
		if a.err != nil {
			a, b = b, a
		}
		if a.err != nil || a.state.Open || (!errors.Is(b.err, ErrStale) && !errors.Is(b.err, ErrConflict)) {
			t.Fatalf("competing publications: %+v, %+v", a, b)
		}
		closed := routeLedgerSnapshotForTest(t, second, scope)
		if closed.FenceState != a.state {
			t.Fatalf("durable fence = %+v, winner = %+v", closed.FenceState, a.state)
		}
		if _, err := first.OpenFence(ctx, scope, initial, routeLedgerTestPermit(scope, initial)); !errors.Is(err, ErrStale) {
			t.Fatalf("previous generation reopened the fence: %v", err)
		}
		if _, err := first.SwitchPool(ctx, scope, initial, closed.EdgeVersion, "stale-generation", []Backend{newBackend}); !errors.Is(err, ErrStale) {
			t.Fatalf("previous generation switched the pool: %v", err)
		}
		winner := a.state.Fence
		whileClosed := routeLedgerAdmitForTest(t, second, scope, winner, "during-handoff", oldBackend)
		if err := second.Finish(ctx, scope, whileClosed); err != nil {
			t.Fatalf("finish the traffic preserved during handoff: %v", err)
		}
		activateRouteLedgerForTest(t, second, scope, winner)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), Destination{Backend: oldBackend, Accepting: true})

		nextRevision := winner
		nextRevision.Revision++
		activateRouteLedgerForTest(t, first, scope, nextRevision)
		version := routeLedgerSnapshotForTest(t, second, scope).EdgeVersion
		if _, err := second.SwitchPool(ctx, scope, winner, version, "stale-revision", []Backend{newBackend}); !errors.Is(err, ErrStale) {
			t.Fatalf("previous revision switched the pool at the same generation: %v", err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), Destination{Backend: oldBackend, Accepting: true})
		routeLedgerSwitchForTest(t, first, scope, nextRevision, "new-pool", []Backend{newBackend})
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), Destination{Backend: newBackend, Accepting: true})
	})

	t.Run("opening permit stays bound and must be fresh after lock", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		scope := routeLedgerTestScope("permit")
		closed, err := first.CloseFence(ctx, scope, initial)
		if err != nil || closed.Open || closed.Fence != initial {
			t.Fatalf("install closed fence: %+v, %v", closed, err)
		}
		foreign := routeLedgerTestPermit(routeLedgerTestScope("foreign"), initial)
		if _, err := first.OpenFence(ctx, scope, initial, foreign); !errors.Is(err, ErrInvalid) {
			t.Fatalf("foreign permit accepted: %v", err)
		}
		locked, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer locked.Rollback(ctx)
		permit := routeLedgerTestPermit(scope, initial)
		var blocker int32
		const lock = `SELECT pg_catalog.pg_backend_pid(), pg_catalog.clock_timestamp() + interval '2 seconds'
			FROM ONLY iori_route.routes WHERE scope->>'RouteID' = $1 FOR UPDATE`
		if err := locked.QueryRow(ctx, lock, scope.RouteID).Scan(&blocker, &permit.ExpiresAt); err != nil {
			t.Fatal(err)
		}
		attempt := make(chan error, 1)
		go func() {
			_, err := second.OpenFence(ctx, scope, initial, permit)
			attempt <- err
		}()
		awaitRouteLedgerLockWait(t, ctx, admin, blocker, permit.ExpiresAt)
		if _, err := locked.Exec(ctx, `SELECT pg_catalog.pg_sleep_until($1)`, permit.ExpiresAt); err != nil {
			t.Fatal(err)
		}
		if err := locked.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-attempt; !errors.Is(err, ErrStale) {
			t.Fatalf("opening permit expired while waiting for the lock: %v", err)
		}
		if persisted := routeLedgerSnapshotForTest(t, first, scope); persisted.FenceState != closed {
			t.Fatalf("expired permit changed the fence: %+v, want %+v", persisted.FenceState, closed)
		}
		opened, err := first.OpenFence(ctx, scope, initial, routeLedgerTestPermit(scope, initial))
		if err != nil || !opened.Open {
			t.Fatalf("fresh permit did not open the fence: %+v, %v", opened, err)
		}
		replayed, err := second.OpenFence(ctx, scope, initial, permit)
		if err != nil || replayed != opened {
			t.Fatalf("opening replay did not return the persisted fence: %+v, %v", replayed, err)
		}
	})

	t.Run("one admission across two pools", func(t *testing.T) {
		ctx := t.Context()
		scope := routeLedgerTestScope("duplicate")
		activateRouteLedgerForTest(t, first, scope, initial)
		version := routeLedgerSwitchForTest(t, first, scope, initial, "pool", []Backend{oldBackend})
		type result struct {
			claim Claim
			err   error
		}
		start, results := make(chan struct{}), make(chan result, 2)
		for _, ledger := range []*Store{first, second} {
			go func() {
				<-start
				claim, err := ledger.Admit(ctx, scope, "one-dispatch")
				results <- result{claim, err}
			}()
		}
		close(start)
		a, b := <-results, <-results
		if a.err != nil {
			a, b = b, a
		}
		if a.err != nil || a.claim != (Claim{Scope: scope, Fence: initial, EdgeVersion: version, RequestID: "one-dispatch", Backend: oldBackend}) ||
			!errors.Is(b.err, ErrConflict) || b.claim != (Claim{}) {
			t.Fatalf("competing admissions: %+v, %+v", a, b)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope),
			Destination{Backend: oldBackend, Accepting: true, InFlight: 1})
		if err := second.Finish(ctx, scope, a.claim); err != nil {
			t.Fatalf("complete accepted request: %v", err)
		}
		if claim, err := first.Admit(ctx, scope, "one-dispatch"); !errors.Is(err, ErrConflict) || claim != (Claim{}) {
			t.Fatalf("duplicate request after completion: %+v, %v", claim, err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), Destination{Backend: oldBackend, Accepting: true})
	})

	t.Run("unknown WAL outcome stays reserved", func(t *testing.T) {
		ctx := t.Context()
		scope := routeLedgerTestScope("wal")
		activateRouteLedgerForTest(t, first, scope, initial)
		version := routeLedgerSwitchForTest(t, first, scope, initial, "pool", []Backend{oldBackend})
		defer wal.denyOpen.Store(false)
		defer wal.denyConfirm.Store(false)

		wal.denyConfirm.Store(true)
		claim, err := first.Admit(ctx, scope, "unknown-dispatch")
		if !errors.Is(err, ErrUnavailable) || claim != (Claim{}) {
			t.Fatalf("admission before remote confirmation: %+v, %v", claim, err)
		}
		var completed bool
		if err := admin.QueryRow(ctx, `SELECT completed FROM ONLY iori_route.requests WHERE request_id = $1`,
			"unknown-dispatch").Scan(&completed); err != nil || completed {
			t.Fatalf("the locally committed dispatch must still be unresolved: completed=%t, %v", completed, err)
		}
		checkRouteLedgerReadUnavailable(t, second, scope)
		if recorded, err := second.LookupClaim(ctx, scope, "unknown-dispatch"); !errors.Is(err, ErrUnavailable) || recorded != (RecordedClaim{}) {
			t.Fatalf("dispatch lookup before remote confirmation: %+v, %v", recorded, err)
		}
		wal.denyConfirm.Store(false)
		wal.denyOpen.Store(true)
		checkRouteLedgerReadUnavailable(t, second, scope)
		wal.denyOpen.Store(false)

		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope),
			Destination{Backend: oldBackend, Accepting: true, InFlight: 1})
		if claim, err := second.Admit(ctx, scope, "unknown-dispatch"); !errors.Is(err, ErrConflict) || claim != (Claim{}) {
			t.Fatalf("duplicate after unknown WAL outcome: %+v, %v", claim, err)
		}
		routeLedgerSwitchForTest(t, second, scope, initial, "next-pool", []Backend{newBackend})
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope),
			Destination{Backend: oldBackend, InFlight: 1}, Destination{Backend: newBackend, Accepting: true})
		original := Claim{Scope: scope, Fence: initial, EdgeVersion: version, RequestID: "unknown-dispatch", Backend: oldBackend}
		recovered, err := second.LookupClaim(ctx, scope, original.RequestID)
		if err != nil || recovered != (RecordedClaim{Claim: original}) {
			t.Fatalf("recovered unknown dispatch: %+v, %v", recovered, err)
		}
		// An independent conclusion that the original dispatch never reached the
		// backend permits completion using the exact durable identity.
		if err := first.Finish(ctx, scope, recovered.Claim); err != nil {
			t.Fatalf("complete independently stopped dispatch: %v", err)
		}
		if recorded, err := second.LookupClaim(ctx, scope, original.RequestID); err != nil ||
			recorded != (RecordedClaim{Claim: original, Completed: true}) {
			t.Fatalf("read back recovered completion: %+v, %v", recorded, err)
		}
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), Destination{Backend: newBackend, Accepting: true})
	})

	t.Run("HTTP completion survives uncertain WAL without changing the witness", func(t *testing.T) {
		ctx := t.Context()
		scope := routeLedgerTestScope("http-outcome")
		activateRouteLedgerForTest(t, first, scope, initial)
		routeLedgerSwitchForTest(t, first, scope, initial, "old-pool", []Backend{oldBackend})
		claim := routeLedgerAdmitForTest(t, first, scope, initial, "response", oldBackend)
		defer wal.denyConfirm.Store(false)

		wal.denyConfirm.Store(true)
		if recorded, err := second.LookupHTTP(ctx, scope, "unknown"); !errors.Is(err, ErrUnavailable) || recorded != (RecordedHTTP{}) {
			t.Fatalf("unconfirmed absence was reported as definitive: %+v, %v", recorded, err)
		}
		wal.denyConfirm.Store(false)
		for _, requestID := range []string{"unknown", claim.RequestID} {
			if recorded, err := second.LookupHTTP(ctx, scope, requestID); !errors.Is(err, ErrHTTPOutcomeMissing) || recorded != (RecordedHTTP{}) {
				t.Fatalf("unexpected witness for %s: %+v, %v", requestID, recorded, err)
			}
		}

		startedAt := time.Date(2026, 12, 5, 13, 0, 0, 123456000, time.UTC)
		outcome := HTTPOutcome{
			StartedAt:   startedAt.In(time.FixedZone("test offset", 3600)).Add(789 * time.Nanosecond),
			CompletedAt: startedAt.Add(time.Second),
			Status:      201, SandboxID: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64),
		}
		invalid := outcome
		invalid.CompletedAt = invalid.StartedAt.Add(-time.Nanosecond)
		if err := first.CompleteHTTP(ctx, scope, claim, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("reversed timestamps accepted: %v", err)
		}
		wrongClaim := claim
		wrongClaim.EdgeVersion++
		if err := first.CompleteHTTP(ctx, scope, wrongClaim, outcome); !errors.Is(err, ErrConflict) {
			t.Fatalf("different dispatch accepted: %v", err)
		}

		version := routeLedgerSwitchForTest(t, second, scope, initial, "new-pool", []Backend{newBackend})
		wal.denyConfirm.Store(true)
		if err := first.CompleteHTTP(ctx, scope, claim, outcome); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("completion succeeded before remote WAL confirmation: %v", err)
		}
		if recorded, err := second.LookupHTTP(ctx, scope, claim.RequestID); !errors.Is(err, ErrUnavailable) || recorded != (RecordedHTTP{}) {
			t.Fatalf("read exposed an unconfirmed witness: %+v, %v", recorded, err)
		}
		wal.denyConfirm.Store(false)
		if err := second.CompleteHTTP(ctx, scope, claim, outcome); err != nil {
			t.Fatalf("exact completion replay failed: %v", err)
		}
		expected := outcome
		expected.StartedAt = startedAt
		if recorded, err := second.LookupHTTP(ctx, scope, claim.RequestID); err != nil || recorded != (RecordedHTTP{Claim: claim, Outcome: expected}) {
			t.Fatalf("durable witness: %+v, %v", recorded, err)
		}
		settled := routeLedgerSnapshotForTest(t, second, scope)
		if settled.EdgeVersion != version+1 {
			t.Fatalf("completion and replay produced version %d, want %d", settled.EdgeVersion, version+1)
		}
		checkRouteLedgerDestinations(t, settled, Destination{Backend: newBackend, Accepting: true})
		different := outcome
		different.Status = 202
		if err := second.CompleteHTTP(ctx, scope, claim, different); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed completion replay accepted: %v", err)
		}
		if err := second.Finish(ctx, scope, claim); !errors.Is(err, ErrConflict) {
			t.Fatalf("stopped disposition replaced HTTP completion: %v", err)
		}

		stopped := routeLedgerAdmitForTest(t, first, scope, initial, "stopped", newBackend)
		if err := first.Finish(ctx, scope, stopped); err != nil {
			t.Fatal(err)
		}
		if err := second.CompleteHTTP(ctx, scope, stopped, outcome); !errors.Is(err, ErrConflict) {
			t.Fatalf("HTTP completion replaced stopped disposition: %v", err)
		}
		if recorded, err := second.LookupHTTP(ctx, scope, stopped.RequestID); !errors.Is(err, ErrHTTPOutcomeMissing) || recorded != (RecordedHTTP{}) {
			t.Fatalf("unexpected witness for stopped request: %+v, %v", recorded, err)
		}
	})

	t.Run("active limit includes draining backends", func(t *testing.T) {
		ctx := t.Context()
		scope := routeLedgerTestScope("active-limit")
		activateRouteLedgerForTest(t, first, scope, initial)
		routeLedgerSwitchForTest(t, first, scope, initial, "old-pool", []Backend{oldBackend})
		held := routeLedgerAdmitForTest(t, second, scope, initial, "held", oldBackend)
		pool := make([]Backend, 100)
		for i := range pool {
			pool[i] = Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: fmt.Sprintf("new-pod-%03d", i)}
		}
		version := routeLedgerSwitchForTest(t, first, scope, initial, "below-limit", pool[:99])
		want := make([]Destination, 0, 100)
		for _, backend := range pool {
			want = append(want, Destination{Backend: backend, Accepting: true})
		}
		withDrainingBackend := append([]Destination{{Backend: oldBackend, InFlight: 1}}, want[:99]...)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), withDrainingBackend...)
		if _, err := first.SwitchPool(ctx, scope, initial, version, "at-limit", pool); !errors.Is(err, ErrDrainRequired) {
			t.Fatalf("101 accepting or draining targets: %v", err)
		}
		unchanged := routeLedgerSnapshotForTest(t, second, scope)
		if unchanged.EdgeVersion != version {
			t.Fatalf("refused switch changed the edge version: %d then %d", version, unchanged.EdgeVersion)
		}
		checkRouteLedgerDestinations(t, unchanged, withDrainingBackend...)
		if err := second.Finish(ctx, scope, held); err != nil {
			t.Fatalf("drain at capacity: %v", err)
		}
		routeLedgerSwitchForTest(t, first, scope, initial, "at-limit", pool)
		checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, second, scope), want...)
	})

	t.Run("startup rejects a substituted SQL guard", func(t *testing.T) {
		routeLedgerTestExec(t, admin, `CREATE OR REPLACE FUNCTION iori_route.guard_request_completion()
			RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN NEW; END $$;`)
		if candidate, err := Open(t.Context(), config, wal); !errors.Is(err, ErrUnavailable) || candidate != nil {
			if candidate != nil {
				candidate.Close()
			}
			t.Fatalf("substituted SQL trigger body admitted: %v", err)
		}
	})
}

func routeLedgerTestScope(id string) Scope {
	return Scope{
		InstallationID: "install-a", TargetID: "routes-" + id, RouteID: id, RouteVersion: "v1",
		Address: store.Address{AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"},
	}
}

func routeLedgerTestDigest(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }

func routeLedgerTestPermit(scope Scope, fence Fence) OpeningPermit {
	return OpeningPermit{Scope: scope, Fence: fence, ExpiresAt: time.Now().Add(time.Minute), BarrierDigest: routeLedgerTestDigest("b")}
}

func activateRouteLedgerForTest(t *testing.T, ledger *Store, scope Scope, fence Fence) {
	t.Helper()
	closed, err := ledger.CloseFence(t.Context(), scope, fence)
	if err != nil || closed.Open || closed.Fence != fence {
		t.Fatalf("close fence %+v: %+v, %v", fence, closed, err)
	}
	opened, err := ledger.OpenFence(t.Context(), scope, fence, routeLedgerTestPermit(scope, fence))
	if err != nil || !opened.Open || opened.Fence != fence {
		t.Fatalf("open fence %+v: %+v, %v", fence, opened, err)
	}
}

func routeLedgerSwitchForTest(t *testing.T, ledger *Store, scope Scope, fence Fence, command string, pool []Backend) int64 {
	t.Helper()
	expected := routeLedgerSnapshotForTest(t, ledger, scope).EdgeVersion
	version, err := ledger.SwitchPool(t.Context(), scope, fence, expected, command, pool)
	if err != nil || version < 1 {
		t.Fatalf("switch %q: version %d, %v", command, version, err)
	}
	return version
}

func routeLedgerAdmitForTest(t *testing.T, ledger *Store, scope Scope, fence Fence, id string, backend Backend) Claim {
	t.Helper()
	claim, err := ledger.Admit(t.Context(), scope, id)
	if err != nil || claim.Scope != scope || claim.Fence != fence || claim.EdgeVersion < 1 || claim.RequestID != id || claim.Backend != backend {
		t.Fatalf("admit %q: %+v, %v", id, claim, err)
	}
	return claim
}

func routeLedgerSnapshotForTest(t *testing.T, ledger *Store, scope Scope) Snapshot {
	t.Helper()
	snapshot, err := ledger.Snapshot(t.Context(), scope)
	if err != nil || snapshot.MeasuredAt.IsZero() {
		t.Fatalf("snapshot: %+v, %v", snapshot, err)
	}
	return snapshot
}

func checkRouteLedgerReadUnavailable(t *testing.T, ledger *Store, scope Scope) {
	t.Helper()
	snapshot, err := ledger.Snapshot(t.Context(), scope)
	if !errors.Is(err, ErrUnavailable) || snapshot.FenceState != (FenceState{}) ||
		len(snapshot.Destinations) != 0 || !snapshot.MeasuredAt.IsZero() {
		t.Fatalf("route read without WAL approval: %+v, %v", snapshot, err)
	}
}

func awaitRouteLedgerLockWait(t *testing.T, ctx context.Context, admin *pgxpool.Pool, blocker int32, expiry time.Time) {
	t.Helper()
	const query = `SELECT EXISTS (SELECT FROM pg_catalog.pg_stat_activity AS activity
		WHERE activity.wait_event_type = 'Lock' AND $1 = ANY(pg_catalog.pg_blocking_pids(activity.pid))),
		pg_catalog.clock_timestamp() < $2`
	interval := time.NewTicker(10 * time.Millisecond)
	defer interval.Stop()
	for {
		var waiting, fresh bool
		if err := admin.QueryRow(ctx, query, blocker, expiry).Scan(&waiting, &fresh); err != nil {
			t.Fatal(err)
		}
		if !fresh {
			t.Fatal("deadline expired before PostgreSQL reported the lock wait")
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-interval.C:
		}
	}
}

func checkRouteLedgerDestinations(t *testing.T, snapshot Snapshot, destinations ...Destination) {
	t.Helper()
	if len(snapshot.Destinations) != len(destinations) {
		t.Fatalf("wanted %d destinations, got %d: %+v", len(destinations), len(snapshot.Destinations), snapshot.Destinations)
	}
	wanted := make(map[Backend]Destination, len(destinations))
	for _, destination := range destinations {
		wanted[destination.Backend] = destination
	}
	for _, actual := range snapshot.Destinations {
		expected, found := wanted[actual.Backend]
		if !found || actual != expected {
			t.Fatalf("destination %+v, expected %+v (present %t)", actual, expected, found)
		}
		delete(wanted, actual.Backend)
	}
}

type routeLedgerTestWAL struct {
	denyOpen, denyConfirm atomic.Bool
	newGeneration         atomic.Bool
}

func (wal *routeLedgerTestWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if wal.denyOpen.Load() || primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("route test WAL authorization unavailable")
	}
	generation := uint64(1)
	if wal.newGeneration.Load() {
		generation++
	}
	return store.WALApproval{Generation: generation, Primary: primary, Standby: "route-test-standby"}, nil
}

func (wal *routeLedgerTestWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if wal.denyConfirm.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("route test WAL confirmation unavailable")
	}
	return nil
}

func openRouteLedgerForTest(t *testing.T, config *pgxpool.Config, wal store.WALAuthority) *Store {
	t.Helper()
	ledger, err := OpenWithDeclarations(t.Context(), config.Copy(), wal, allowRouteLedgerTestDeclaration{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Close)
	return ledger
}

type allowRouteLedgerTestDeclaration struct{}

func (allowRouteLedgerTestDeclaration) AuthorizeRoute(context.Context, DeclarationIntent) error {
	return nil
}

func routeLedgerTestConfig(t *testing.T) (*pgxpool.Pool, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const admin, login, database = "iori_dl01_admin", "iori_route_go_login", "iori_route_ledger_go"
	parse := func(role, db string) *pgxpool.Config {
		t.Helper()
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, role, db))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	connect := func(db string) *pgxpool.Pool {
		t.Helper()
		pool, err := pgxpool.NewWithConfig(t.Context(), parse(admin, db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := connect("postgres")
	var isolated bool
	err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated)
	if err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	routeLedgerTestExec(t, cluster, `DO $group$
		BEGIN
			PERFORM pg_catalog.pg_advisory_xact_lock(20261205170000);
			IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_route_runtime') THEN
				CREATE ROLE iori_route_runtime NOLOGIN;
			END IF;
			IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_route_snapshot_reader') THEN
				CREATE ROLE iori_route_snapshot_reader NOLOGIN;
			END IF;
			IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_route_snapshot_collector') THEN
				CREATE ROLE iori_route_snapshot_collector NOLOGIN;
			END IF;
			IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_route_active_reader') THEN
				CREATE ROLE iori_route_active_reader NOLOGIN;
			END IF;
			IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_route_active_collector') THEN
				CREATE ROLE iori_route_active_collector NOLOGIN;
			END IF;
		END
	$group$`)
	cleanup := func(query string) {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := cluster.Exec(ctx, query); err != nil {
				t.Error(err)
			}
		})
	}
	routeLedgerTestExec(t, cluster, "CREATE ROLE "+login+" LOGIN IN ROLE iori_route_runtime")
	cleanup("DROP ROLE " + login)
	routeLedgerTestExec(t, cluster, "CREATE DATABASE "+database)
	cleanup("DROP DATABASE " + database)

	owner := connect(database)
	migration, err := os.ReadFile("../../deploy/postgresql/20261205170000_route_ledger.sql")
	if err != nil {
		t.Fatal(err)
	}
	routeLedgerTestExec(t, owner, string(migration), pgx.QueryExecModeSimpleProtocol)
	routeLedgerTestExec(t, owner, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system()
		TO iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector,
			iori_route_active_reader, iori_route_active_collector`)
	return owner, parse(login, database)
}

func routeLedgerSnapshotLoginForTest(t *testing.T, admin *pgxpool.Pool, edge *pgxpool.Config, suffix string, scope Scope, controllerID *string) *pgxpool.Config {
	t.Helper()
	group := "iori_route_snapshot_reader"
	if controllerID != nil {
		group = "iori_route_snapshot_collector"
	}
	return routeLedgerObserverLoginForTest(t, admin, edge, suffix, scope, controllerID, group)
}

func routeLedgerObserverLoginForTest(t *testing.T, admin *pgxpool.Pool, edge *pgxpool.Config, suffix string, scope Scope, controllerID *string, group string) *pgxpool.Config {
	t.Helper()
	login := "iori_route_go_" + suffix
	quoted := pgx.Identifier{login}.Sanitize()
	routeLedgerTestExec(t, admin, "CREATE ROLE "+quoted+" LOGIN IN ROLE "+group)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP ROLE "+quoted); err != nil {
			t.Errorf("drop snapshot fixture login %s: %v", login, err)
		}
	})
	body, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	routeLedgerTestExec(t, admin, `INSERT INTO iori_route.snapshot_access (login_oid, scope, controller_id)
		VALUES ($1::text::regrole::oid, $2::jsonb, $3)`, login, body, controllerID)
	config := edge.Copy()
	config.ConnConfig.User = login
	return config
}

func routeLedgerTestExec(t *testing.T, pool *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}
