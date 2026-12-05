// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"errors"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestRetiredRoutePostgres(t *testing.T) {
	_, config := routeLedgerTestConfig(t)
	wal := new(routeLedgerTestWAL)
	edge := openRouteLedgerForTest(t, config, wal)
	owner := openRouteLedgerForTest(t, config, wal)
	ctx := t.Context()
	scope := routeLedgerTestScope("retired")
	first := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: routeLedgerTestDigest("a")}
	second := first
	second.Revision = 2
	backend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}
	query := RetiredQuery{Scope: scope, Generation: second.Generation, Revision: second.Revision,
		RemovedAtRevision: 2, TargetsDigest: second.TargetsDigest}

	activateRouteLedgerForTest(t, edge, scope, first)
	routeLedgerSwitchForTest(t, edge, scope, first, "publish", []Backend{backend})
	held := routeLedgerAdmitForTest(t, edge, scope, first, "held", backend)
	activateRouteLedgerForTest(t, edge, scope, second)
	if _, err := owner.CaptureRetired(ctx, query, "pending", second.ControllerID); !errors.Is(err, ErrStale) {
		t.Fatalf("captured before withdrawal: %v", err)
	}
	version := routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion
	if _, err := edge.Withdraw(ctx, scope, second, 2, version+1, "withdraw-2"); !errors.Is(err, ErrStale) {
		t.Fatalf("withdrawal with stale version: %v", err)
	}
	withdrawn, err := edge.Withdraw(ctx, scope, second, 2, version, "withdraw-2")
	if err != nil || withdrawn != version+1 {
		t.Fatalf("withdrawal version = %d, previous = %d: %v", withdrawn, version, err)
	}
	if replayed, err := owner.Withdraw(ctx, scope, second, 2, version, "withdraw-2"); err != nil || replayed != withdrawn {
		t.Fatalf("withdrawal replay = %d, want %d: %v", replayed, withdrawn, err)
	}
	if _, err := owner.SwitchPool(ctx, scope, second, withdrawn, "withdraw-2", []Backend{backend}); !errors.Is(err, ErrConflict) {
		t.Fatalf("command ID reset for switch: %v", err)
	}
	if _, err := edge.Admit(ctx, scope, "new"); !errors.Is(err, ErrNoBackend) {
		t.Fatalf("new admission after withdrawal: %v", err)
	}
	if _, err := edge.SwitchPool(ctx, scope, second, withdrawn, "publish-again", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("switch bypassed withdrawal: %v", err)
	}
	if _, err := edge.Restore(ctx, scope, second, 2, withdrawn, "restore-too-early", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("withdrawal reversed under the same revision: %v", err)
	}
	if _, err := owner.CaptureRetired(ctx, query, "pending", "controller-b"); !errors.Is(err, ErrStale) {
		t.Fatalf("different controller collected a snapshot: %v", err)
	}

	wantPending := RetiredLookup{Query: query, SnapshotID: "pending"}
	wal.denyConfirm.Store(true)
	if unknown, err := owner.CaptureRetired(ctx, query, wantPending.SnapshotID, second.ControllerID); !errors.Is(err, ErrUnavailable) || unknown.SnapshotID != "" {
		t.Fatalf("capture published a fact without WAL confirmation: %+v, %v", unknown, err)
	}
	if unknown, err := owner.ReadRetired(ctx, []RetiredLookup{wantPending}); !errors.Is(err, ErrUnavailable) || unknown != nil {
		t.Fatalf("read published a fact without WAL confirmation: %+v, %v", unknown, err)
	}
	wal.denyConfirm.Store(false)
	if err := edge.Finish(ctx, scope, held); err != nil {
		t.Fatalf("complete old admission: %v", err)
	}
	pending, err := owner.CaptureRetired(ctx, query, wantPending.SnapshotID, second.ControllerID)
	wantDestination := Destination{Backend: backend, InFlight: 1}
	if err != nil || pending.EdgeVersion != withdrawn || len(pending.Destinations) != 1 || pending.Destinations[0] != wantDestination {
		t.Fatalf("retry lost the original measurement: %+v, %v", pending, err)
	}
	zero, err := owner.CaptureRetired(ctx, query, "zero", second.ControllerID)
	if err != nil || zero.Destinations == nil || len(zero.Destinations) != 0 || zero.EdgeVersion <= pending.EdgeVersion || zero.MeasuredAt.Before(pending.MeasuredAt) {
		t.Fatalf("drained snapshot = %+v, pending = %+v: %v", zero, pending, err)
	}

	third := Fence{Generation: 2, Revision: 3, ControllerID: "controller-b", TargetsDigest: routeLedgerTestDigest("b")}
	activateRouteLedgerForTest(t, edge, scope, third)
	if _, err := owner.CaptureRetired(ctx, query, "old-controller", second.ControllerID); !errors.Is(err, ErrStale) {
		t.Fatalf("previous controller captured after handoff: %v", err)
	}
	version = routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion
	if _, err := edge.SwitchPool(ctx, scope, third, version, "new-controller", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("new controller bypassed withdrawal: %v", err)
	}
	if _, err := edge.Restore(ctx, scope, third, 3, version, "wrong-episode", []Backend{backend}); !errors.Is(err, ErrStale) {
		t.Fatalf("restored another episode: %v", err)
	}
	if restored, err := edge.Restore(ctx, scope, third, 2, version, "restore-3", []Backend{backend}); err != nil || restored != version+1 {
		t.Fatalf("restore = %d, previous = %d: %v", restored, version, err)
	}
	checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, edge, scope), Destination{Backend: backend, Accepting: true})

	fourth := third
	fourth.Revision = 4
	activateRouteLedgerForTest(t, edge, scope, fourth)
	version = routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion
	if _, err := edge.Withdraw(ctx, scope, fourth, 4, version, "withdraw-4"); err != nil {
		t.Fatal(err)
	}
	next := RetiredQuery{Scope: scope, Generation: fourth.Generation, Revision: fourth.Revision,
		RemovedAtRevision: 4, TargetsDigest: fourth.TargetsDigest}
	if _, err := owner.CaptureRetired(ctx, next, wantPending.SnapshotID, fourth.ControllerID); !errors.Is(err, ErrConflict) {
		t.Fatalf("new episode replaced old snapshot ID: %v", err)
	}
	latest, err := owner.CaptureRetired(ctx, next, "zero-four", fourth.ControllerID)
	if err != nil || latest.Destinations == nil || len(latest.Destinations) != 0 {
		t.Fatalf("new episode could not be captured: %+v, %v", latest, err)
	}
	lookups := []RetiredLookup{wantPending, {Query: next, SnapshotID: "zero"}, {Query: query, SnapshotID: "zero"},
		{Query: next, SnapshotID: latest.SnapshotID}}
	results, err := owner.ReadRetired(ctx, lookups)
	if want := []*RetiredSnapshot{&pending, nil, &zero, &latest}; err != nil || !reflect.DeepEqual(results, want) {
		t.Fatalf("historical exact batch = %+v, want %+v: %v", results, want, err)
	}
	if _, err := owner.pool.Exec(ctx, `UPDATE ONLY iori_route.retired_snapshots SET snapshot = '{}' WHERE snapshot_id = 'pending'`); err == nil {
		t.Fatal("runtime changed an immutable snapshot")
	} else if pgErr := new(pgconn.PgError); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("snapshot update did not fail on privileges: %v", err)
	}
}
