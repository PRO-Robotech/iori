// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

type routeFenceAssignment struct {
	current Fence
	active  bool
	targets []store.FenceTarget
}

func (a *routeFenceAssignment) AuthorizeRouteFence(_ context.Context, _ Scope, fence Fence, preparing bool) ([]store.FenceTarget, error) {
	if fence != a.current || (!preparing && !a.active) {
		return nil, ErrStale
	}
	return a.targets, nil
}

func (a *routeFenceAssignment) AuthorizeRouteOpening(ctx context.Context, scope Scope, checkpoint ClosedFence,
	measuredAt time.Time, submission BarrierSubmission, verifier *fenceproof.Verifier) (OpeningPermit, error) {
	targets, err := a.AuthorizeRouteFence(ctx, scope, checkpoint.Fence, false)
	if err != nil {
		return OpeningPermit{}, err
	}
	return VerifyRouteBarrier(measuredAt, scope, checkpoint, submission, targets, verifier)
}

func (a *routeFenceAssignment) AuthorizeOpenRouteFence(ctx context.Context, scope Scope, fence Fence, _ string) ([]store.FenceTarget, error) {
	return a.AuthorizeRouteFence(ctx, scope, fence, false)
}

func testTrustedFenceOwner(t *testing.T, admin *pgxpool.Pool, first, second *Store, wal *routeLedgerTestWAL, backend Backend) {
	t.Helper()
	ctx := t.Context()
	scope := routeLedgerTestScope("trusted")
	route := store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}
	workload := store.FenceTarget{Kind: "workloads", TargetID: "other-owner"}
	targets, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{workload, route})
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []fenceproof.Scope{
		{Kind: route.Kind, TargetID: route.TargetID, Mechanism: FenceMechanism},
		{Kind: workload.Kind, TargetID: workload.TargetID, Mechanism: FenceMechanism},
	}
	signer, err := fenceproof.NewSigner("fixture", "fixture", "key", priv, scopes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier("fixture", []fenceproof.TrustedKey{{Issuer: "fixture", KeyID: "key", PublicKey: pub, Scopes: scopes}})
	if err != nil {
		t.Fatal(err)
	}
	old := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: digest}
	assignment := &routeFenceAssignment{current: old, active: true, targets: targets}
	newOwner := func(ledger *Store, controller string) *FenceOwner {
		t.Helper()
		owner, err := NewFenceOwner(ledger, FenceOwnerConfig{Scope: scope, ControllerID: controller,
			Authority: assignment, Signer: signer, Verifier: verifier})
		if err != nil {
			t.Fatal(err)
		}
		return owner
	}
	previous := newOwner(first, old.ControllerID)
	if _, err := first.Admit(ctx, scope, "before-bootstrap"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("absent route dispatched a request: %v", err)
	}
	activateRouteLedgerForTest(t, first, scope, old)
	oldVersion := routeLedgerSwitchForTest(t, first, scope, old, "old-pool", []Backend{backend})
	next := Fence{Generation: 2, Revision: 2, ControllerID: "controller-b", TargetsDigest: digest}
	assignment.current, assignment.active = next, false
	successor := newOwner(second, next.ControllerID)
	if _, err := previous.Close(ctx, next); !errors.Is(err, ErrStale) {
		t.Fatalf("old installation closed a successor fence: %v", err)
	}
	closed, err := successor.Close(ctx, next)
	if err != nil || closed.Fence != next || closed.Open || closed.EdgeVersion != oldVersion {
		t.Fatalf("successor close: %+v, %v", closed, err)
	}
	key, _, err := hashedJSON("iori/route-scope/v1", scope)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err := lock.Exec(ctx, `SELECT 1 FROM ONLY iori_route.routes WHERE scope_key = $1 FOR UPDATE`, key); err != nil {
		t.Fatal(err)
	}
	probe, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	oldFuture := old
	oldFuture.Generation, oldFuture.Revision = next.Generation+1, next.Revision+1
	for _, attempt := range []Fence{old, oldFuture} {
		if _, err := previous.Close(probe, attempt); !errors.Is(err, ErrStale) {
			t.Fatalf("displaced controller waited on the traffic lock for %+v: %v", attempt, err)
		}
	}
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := first.SwitchPool(ctx, scope, old, oldVersion, "late-pool", []Backend{}); !errors.Is(err, ErrStale) {
		t.Fatalf("old pool mutation crossed the close: %v", err)
	}
	routeLedgerAdmitForTest(t, first, scope, next, "retiring-request", backend)
	checkpoint, err := successor.MeasureClosed(ctx, next)
	if err != nil || checkpoint.ClosedAt.IsZero() {
		t.Fatalf("measure successor checkpoint: %+v, %v", checkpoint, err)
	}
	if _, err := successor.Close(ctx, next); err != nil {
		t.Fatal(err)
	}
	if repeated, err := successor.MeasureClosed(ctx, next); err != nil || repeated != checkpoint {
		t.Fatalf("close replay changed checkpoint: %+v, %v", repeated, err)
	}
	observed := checkpoint.ClosedAt.Add(time.Millisecond - time.Nanosecond).Truncate(time.Millisecond)
	if _, err := successor.AttestClosed(ctx, next, observed.Add(-time.Millisecond)); !errors.Is(err, ErrStale) {
		t.Fatalf("attested before the physical close: %v", err)
	}
	// The second checkpoint read and the signing transaction use the same
	// fixture database clock. Allow the rounded-up millisecond to elapse.
	time.Sleep(time.Millisecond)
	proof, err := successor.AttestClosed(ctx, next, observed)
	if err != nil || proof.EvidenceRef != checkpoint.EvidenceRef || proof.Target != route {
		t.Fatalf("owner checkpoint proof: %+v, %v", proof, err)
	}
	makeProof := func(target store.FenceTarget, ref string) fenceproof.Proof {
		t.Helper()
		encoded, err := signer.Sign(time.Now(), fenceproof.Attempt{Address: fenceproof.Address(scope.Address),
			Generation: next.Generation, Revision: next.Revision, TargetsDigest: next.TargetsDigest,
			RequestedAt: checkpoint.ClosedAt, ObservedAt: observed, Kind: target.Kind, TargetID: target.TargetID,
			Mechanism: FenceMechanism, EvidenceRef: ref})
		if err != nil {
			t.Fatal(err)
		}
		return fenceproof.Proof{Target: target, Mechanism: FenceMechanism, EvidenceRef: ref, Attestation: encoded}
	}
	full := BarrierSubmission{ObservedAt: observed, Proofs: []fenceproof.Proof{proof, makeProof(workload, "workload-checkpoint")}}
	if _, err := successor.Open(ctx, next, full); !errors.Is(err, ErrStale) {
		t.Fatalf("pending assignment opened the fence: %v", err)
	}
	assignment.active = true
	for _, proofs := range [][]fenceproof.Proof{{proof}, {makeProof(route, "different-checkpoint"), full.Proofs[1]}} {
		if _, err := successor.Open(ctx, next, BarrierSubmission{ObservedAt: observed, Proofs: proofs}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("opened with incomplete coverage or a signed foreign checkpoint: %v", err)
		}
	}
	wal.denyConfirm.Store(true)
	_, err = successor.Open(ctx, next, full)
	wal.denyConfirm.Store(false)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed WAL returned a successful open: %v", err)
	}
	opened, err := successor.ReadOpen(ctx, next)
	if err != nil || !opened.Open || opened.Fence != next || opened.EdgeVersion != oldVersion {
		t.Fatalf("read back already-open fence: %+v, %v", opened, err)
	}
	if replay, err := successor.Close(ctx, next); err != nil || replay != opened {
		t.Fatalf("close replay changed the open fence: %+v, %v", replay, err)
	}
	if _, err := successor.AttestClosed(ctx, next, observed); !errors.Is(err, ErrStale) {
		t.Fatalf("open fence produced a closed proof: %v", err)
	}
	if _, err := successor.Withdraw(ctx, next, 2, opened.EdgeVersion, "withdraw"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Admit(ctx, scope, "after-withdraw"); !errors.Is(err, ErrNoBackend) {
		t.Fatalf("withdrawn route admitted new traffic: %v", err)
	}
	checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, first, scope), Destination{Backend: backend, InFlight: 1})
	assignment.active = false
	if _, err := successor.Withdraw(ctx, next, 2, opened.EdgeVersion, "withdraw"); !errors.Is(err, ErrStale) {
		t.Fatalf("withdrawal replay bypassed the current assignment: %v", err)
	}
	later := next
	later.Revision++
	assignment.current = later
	var beforeAdvance time.Time
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&beforeAdvance); err != nil {
		t.Fatal(err)
	}
	// A previous route writer advances the pair without updating closed_at.
	routeLedgerTestExec(t, admin, `UPDATE ONLY iori_route.routes SET revision = $2, opened = false, barrier_digest = NULL
		WHERE scope_key = $1`, key, later.Revision)
	advanced, err := successor.MeasureClosed(ctx, later)
	if err != nil || advanced.ClosedAt.Before(beforeAdvance) || advanced.EvidenceRef == checkpoint.EvidenceRef {
		t.Fatalf("pair advance reused historical closure: %+v, %v", advanced, err)
	}
}
