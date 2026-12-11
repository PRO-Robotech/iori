// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

type testRoutePoolAuthority func(context.Context, PoolQuery) (*PoolEvidence, error)

func (f testRoutePoolAuthority) AuthorizeRoutePool(ctx context.Context, query PoolQuery) (*PoolEvidence, error) {
	return f(ctx, query)
}

type testRouteDeclarationAuthority func(context.Context, DeclarationIntent) error

func (f testRouteDeclarationAuthority) AuthorizeRoute(ctx context.Context, intent DeclarationIntent) error {
	return f(ctx, intent)
}

func testVerifiedPoolOwner(t *testing.T, admin *pgxpool.Pool, config *pgxpool.Config, traffic *Store, wal *routeLedgerTestWAL) {
	t.Helper()
	ctx := t.Context()
	scope := routeLedgerTestScope("verified-pool")
	target := store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}
	covered, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{target})
	fence := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: digest}
	assignment := &routeFenceAssignment{current: fence, active: true, targets: covered}
	keys := []fenceproof.Scope{{Kind: target.Kind, TargetID: target.TargetID, Mechanism: FenceMechanism}}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := fenceproof.NewSigner("fixture", "fixture", "key", priv, keys)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier("fixture", []fenceproof.TrustedKey{{Issuer: "fixture", KeyID: "key", PublicKey: pub, Scopes: keys}})
	if err != nil {
		t.Fatal(err)
	}
	var checkDeclaration testRouteDeclarationAuthority
	ledger, err := OpenWithDeclarations(ctx, config.Copy(), wal, testRouteDeclarationAuthority(func(ctx context.Context, intent DeclarationIntent) error {
		if checkDeclaration != nil {
			return checkDeclaration(ctx, intent)
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Close)
	seed := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "seed"}
	a := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-a"}
	b := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "pod-b"}
	var observations int
	var verify func(context.Context, PoolQuery) ([]Backend, error)
	makeOwner := func(controller string) *FenceOwner {
		t.Helper()
		owner, err := NewFenceOwner(ledger, FenceOwnerConfig{Scope: scope, ControllerID: controller, Authority: assignment,
			PoolAuthority: testRoutePoolAuthority(func(ctx context.Context, query PoolQuery) (*PoolEvidence, error) {
				observations++
				if query.AllowPartial {
					return nil, ErrInvalid
				}
				backends, err := verify(ctx, query)
				if err != nil {
					return nil, err
				}
				evidence := &PoolEvidence{TargetID: "workloads", ComponentID: "web", SnapshotID: "snapshot",
					ObservedAt: query.Selection.ObservedAt, DeclaredReplicas: len(query.Selection.InstanceIDs)}
				for _, backend := range backends {
					evidence.Instances = append(evidence.Instances, RouteInstance{Backend: backend,
						Generation: query.Fence.Generation, Revision: query.Fence.Revision,
						ImageDigest: digest, RuntimeImageDigest: digest, AppliedFingerprint: digest})
				}
				return evidence, nil
			}), Signer: signer, Verifier: verifier,
		})
		if err != nil {
			t.Fatal(err)
		}
		return owner
	}
	owner := makeOwner(fence.ControllerID)
	activateRouteLedgerForTest(t, traffic, scope, fence)
	seedVersion := routeLedgerSwitchForTest(t, traffic, scope, fence, "seed", []Backend{seed})
	routeLedgerAdmitForTest(t, traffic, scope, fence, "held-seed", seed)
	observedNow := func() time.Time {
		t.Helper()
		var now time.Time
		if err := admin.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		return now.UTC().Truncate(time.Millisecond)
	}
	command := func(id string, version int64) VerifiedPoolCommand {
		return VerifiedPoolCommand{CommandID: id, ExpectedEdgeVersion: version,
			Selection: PoolSelection{InstanceIDs: []string{b.PodUID, a.PodUID}, ObservedAt: observedNow()}}
	}
	publish := command("publish", seedVersion)
	assertFailure := func(owner *FenceOwner, exact Fence, cmd VerifiedPoolCommand, want error, lookups int) {
		t.Helper()
		before := observations
		if got, err := owner.ChangeVerifiedPool(ctx, exact, cmd); got != 0 || !errors.Is(err, want) {
			t.Fatalf("command %q returned %d, %v, want %v", cmd.CommandID, got, err, want)
		}
		if observations != before+lookups {
			t.Fatalf("command %q used %d workload reads, want %d", cmd.CommandID, observations-before, lookups)
		}
	}
	verify = func(ctx context.Context, query PoolQuery) ([]Backend, error) {
		if query.Scope != scope || query.Fence != fence || query.Selection.ObservedAt != publish.Selection.ObservedAt ||
			!slices.Equal(query.Selection.InstanceIDs, []string{a.PodUID, b.PodUID}) {
			t.Errorf("unexpected workload query: %+v", query)
			return nil, ErrUnavailable
		}
		probe, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if state, err := traffic.Snapshot(probe, scope); err != nil || state.EdgeVersion != seedVersion {
			t.Errorf("traffic ledger blocked during workload observation: %+v, %v", state, err)
			return nil, ErrUnavailable
		}
		return []Backend{b, a}, nil
	}
	checkDeclaration = func(_ context.Context, intent DeclarationIntent) error {
		if intent != (DeclarationIntent{Scope: scope, Fence: fence, Action: DeclareRoute}) {
			t.Errorf("unexpected publication declaration: %+v", intent)
			return ErrStale
		}
		// Lose confirmation after the verification transaction has committed.
		wal.denyConfirm.Store(true)
		return nil
	}
	assertFailure(owner, fence, publish, ErrUnavailable, 1)
	wal.denyConfirm.Store(false)
	checkDeclaration = nil
	published := routeLedgerSnapshotForTest(t, traffic, scope)
	if published.EdgeVersion != seedVersion+1 {
		t.Fatalf("uncertain publish version = %d, want %d", published.EdgeVersion, seedVersion+1)
	}
	checkRouteLedgerDestinations(t, published, Destination{Backend: a, Accepting: true},
		Destination{Backend: b, Accepting: true}, Destination{Backend: seed, InFlight: 1})

	changed := publish
	changed.Selection.ObservedAt = changed.Selection.ObservedAt.Add(time.Millisecond)
	assertFailure(owner, fence, changed, ErrConflict, 0)
	changed = publish
	changed.Selection.InstanceIDs = []string{a.PodUID}
	assertFailure(owner, fence, changed, ErrConflict, 0)
	changed = publish
	changed.ExpectedEdgeVersion++
	assertFailure(owner, fence, changed, ErrConflict, 0)
	assertFailure(owner, fence, command("stale-cas", seedVersion), ErrStale, 0)
	stale := command("expired", published.EdgeVersion)
	stale.Selection.ObservedAt = stale.Selection.ObservedAt.Add(-PoolObservationLifetime)
	assertFailure(owner, fence, stale, ErrStale, 0)
	stale.Selection.ObservedAt = observedNow().Add(PoolObservationLifetime)
	assertFailure(owner, fence, stale, ErrStale, 0)
	for _, ids := range [][]string{nil, {a.PodUID, a.PodUID}, {"invalid/pod"}, make([]string, MaxPoolInstances+1)} {
		invalid := command("invalid-selection", published.EdgeVersion)
		invalid.Selection.InstanceIDs = ids
		assertFailure(owner, fence, invalid, ErrInvalid, 0)
	}
	invalidTime := command("invalid-time", published.EdgeVersion)
	invalidTime.Selection.ObservedAt = invalidTime.Selection.ObservedAt.Add(time.Nanosecond)
	assertFailure(owner, fence, invalidTime, ErrInvalid, 0)

	alias := a
	alias.ClusterID = "foreign-cluster"
	for _, backends := range [][]Backend{{a}, {a, alias}, {a, seed}, {a, {PodUID: b.PodUID}}} {
		verify = func(context.Context, PoolQuery) ([]Backend, error) { return backends, nil }
		assertFailure(owner, fence, command("invalid-backends", published.EdgeVersion), ErrUnavailable, 1)
	}
	verify = func(context.Context, PoolQuery) ([]Backend, error) {
		routeLedgerSwitchForTest(t, traffic, scope, fence, "concurrent-writer", []Backend{a, b})
		return []Backend{a, b}, nil
	}
	assertFailure(owner, fence, command("concurrent", published.EdgeVersion), ErrStale, 1)
	currentVersion := published.EdgeVersion + 1
	verify = func(context.Context, PoolQuery) ([]Backend, error) { return []Backend{a, b}, nil }
	// Receipt reads can still take ACCESS SHARE, but preparing the final
	// INSERT must wait. Expiry here must abort the entire pool transition.
	receiptLock, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer receiptLock.Rollback(ctx)
	if _, err := receiptLock.Exec(ctx, `LOCK TABLE iori_route.commands IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	var blocker int32
	if err := receiptLock.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid()`).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	expiring := command("expires-during-receipt", currentVersion)
	expiring.Selection.ObservedAt = expiring.Selection.ObservedAt.Add(-3 * time.Second)
	attempt := make(chan error, 1)
	go func() {
		_, err := owner.ChangeVerifiedPool(ctx, fence, expiring)
		attempt <- err
	}()
	deadline := expiring.Selection.ObservedAt.Add(PoolObservationLifetime)
	awaitRouteLedgerLockWait(t, ctx, admin, blocker, deadline)
	select {
	case err := <-attempt:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("command waiting for its receipt past the deadline returned %v", err)
		}
	case <-time.After(time.Until(deadline) + 2*time.Second):
		t.Fatal("expired command kept waiting on the locked receipt table")
	}
	if err := receiptLock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if snapshot := routeLedgerSnapshotForTest(t, traffic, scope); snapshot.EdgeVersion != currentVersion {
		t.Fatalf("expired observation changed traffic: %+v", snapshot)
	}
	var recorded bool
	if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY iori_route.commands WHERE command_id = $1)`,
		expiring.CommandID).Scan(&recorded); err != nil || recorded {
		t.Fatalf("expired observation recorded its receipt: %t, %v", recorded, err)
	}

	verify = func(context.Context, PoolQuery) ([]Backend, error) { return nil, ErrUnavailable }
	replay := publish
	replay.Selection = PoolSelection{InstanceIDs: []string{a.PodUID, b.PodUID},
		ObservedAt: publish.Selection.ObservedAt.In(time.FixedZone("UTC+03", 10800))}
	wal.denyConfirm.Store(true)
	assertFailure(owner, fence, replay, ErrUnavailable, 0)
	wal.denyConfirm.Store(false)
	before := observations
	if got, err := owner.ChangeVerifiedPool(ctx, fence, replay); err != nil || got != published.EdgeVersion || observations != before {
		t.Fatalf("reordered replay after expiry with unavailable readiness returned %d, %v, workload reads %d", got, err, observations-before)
	}

	racingReplay := command("same-command-won-during-readback", currentVersion)
	firstRead := true
	verify = func(ctx context.Context, _ PoolQuery) ([]Backend, error) {
		if !firstRead {
			return []Backend{a, b}, nil
		}
		firstRead = false
		if got, err := owner.ChangeVerifiedPool(ctx, fence, racingReplay); err != nil || got != racingReplay.ExpectedEdgeVersion+1 {
			t.Fatalf("winning identical command returned %d, %v", got, err)
		}
		return nil, ErrStale
	}
	before = observations
	currentVersion++
	if got, err := owner.ChangeVerifiedPool(ctx, fence, racingReplay); err != nil || got != currentVersion || observations != before+2 {
		t.Fatalf("failed readback missed the concurrent receipt: %d, %v, reads %d", got, err, observations-before)
	}

	next := Fence{Generation: 2, Revision: 2, ControllerID: "controller-b", TargetsDigest: digest}
	assignment.current = next
	successor := makeOwner(next.ControllerID)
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
	if _, err := owner.ChangeVerifiedPool(probe, fence, replay); !errors.Is(err, ErrStale) || probe.Err() != nil {
		t.Fatalf("previous owner recovered a displaced receipt or waited for the traffic lock: %v", err)
	}
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := successor.Close(ctx, next); err != nil {
		t.Fatal(err)
	}
	assertFailure(successor, next, command("closed-fence", currentVersion), ErrStale, 0)
	if _, err := traffic.OpenFence(ctx, scope, next, routeLedgerTestPermit(scope, next)); err != nil {
		t.Fatal(err)
	}
	withdrawn, err := successor.Withdraw(ctx, next, 2, currentVersion, "withdraw")
	if err != nil {
		t.Fatal(err)
	}
	restore := command("restore", withdrawn)
	restore.RemovedAtRevision = 2
	assertFailure(successor, next, restore, ErrStale, 0)
	later := next
	later.Revision = 4
	assignment.current = later
	activateRouteLedgerForTest(t, traffic, scope, later)
	wrongEpisode := restore
	wrongEpisode.RemovedAtRevision = 3
	assertFailure(successor, later, wrongEpisode, ErrStale, 0)
	wrongEpisode.RemovedAtRevision = 0
	assertFailure(successor, later, wrongEpisode, ErrStale, 0)
	checkDeclaration = func(_ context.Context, intent DeclarationIntent) error {
		if intent != (DeclarationIntent{Scope: scope, Fence: later, Action: RestoreRoute, RemovedAtRevision: 2}) {
			t.Errorf("unexpected restore declaration: %+v", intent)
			return ErrStale
		}
		return nil
	}
	verify = func(context.Context, PoolQuery) ([]Backend, error) { return []Backend{a, b}, nil }
	restored, err := successor.ChangeVerifiedPool(ctx, later, restore)
	if err != nil || restored != withdrawn+1 {
		t.Fatalf("restore returned %d, %v, want %d", restored, err, withdrawn+1)
	}
	assertFailure(successor, later, wrongEpisode, ErrConflict, 0)
	checkRouteLedgerDestinations(t, routeLedgerSnapshotForTest(t, traffic, scope), Destination{Backend: a, Accepting: true},
		Destination{Backend: b, Accepting: true}, Destination{Backend: seed, InFlight: 1})

	authority := &testVerifiedPoolWriteAuthority{routeFenceAssignment: assignment, fusedErr: ErrStale}
	successor.config.Authority = authority
	ledger.declarations = authority
	verified := command("publish-with-combined-authorization", restored)
	assertFailure(successor, later, verified, ErrStale, 1)
	if !slices.Equal(authority.calls, []string{"fence", "combined"}) ||
		routeLedgerSnapshotForTest(t, traffic, scope).EdgeVersion != restored {
		t.Fatalf("failed combined authorization reached a fallback or changed the pool: %v", authority.calls)
	}
	authority.calls, authority.fusedErr = nil, nil
	combinedVersion, err := successor.ChangeVerifiedPool(ctx, later, verified)
	if err != nil || combinedVersion != restored+1 || !slices.Equal(authority.calls, []string{"fence", "combined"}) ||
		authority.intent != (DeclarationIntent{Scope: scope, Fence: later, Action: DeclareRoute}) ||
		authority.barrierDigest != routeLedgerTestPermit(scope, later).BarrierDigest {
		t.Fatalf("combined publication = %d, %v, calls %v, intent %+v", combinedVersion, err, authority.calls, authority.intent)
	}

	authority.calls, authority.fusedErr = nil, ErrUnavailable
	before = observations
	if got, err := successor.ChangeVerifiedPool(ctx, later, verified); err != nil || got != combinedVersion || observations != before ||
		!slices.Equal(authority.calls, []string{"fence", "open"}) {
		t.Fatalf("exact replay = %d, %v, calls %v, workload reads %d", got, err, authority.calls, observations-before)
	}
	authority.calls, authority.openErr = nil, ErrStale
	assertFailure(successor, later, verified, ErrStale, 0)
	if !slices.Equal(authority.calls, []string{"fence", "open"}) {
		t.Fatalf("denied replay consulted declaration or combined policy: %v", authority.calls)
	}

	authority.calls, authority.openErr = nil, nil
	otherDeclaration := &testVerifiedPoolWriteAuthority{routeFenceAssignment: assignment}
	ledger.declarations = otherDeclaration
	distinct := command("publish-with-separate-declaration-authority", combinedVersion)
	if got, err := successor.ChangeVerifiedPool(ctx, later, distinct); err != nil || got != combinedVersion+1 ||
		!slices.Equal(authority.calls, []string{"fence", "open"}) || !slices.Equal(otherDeclaration.calls, []string{"declaration"}) {
		t.Fatalf("separate authorities publication = %d, %v, fence calls %v, declaration calls %v", got, err, authority.calls, otherDeclaration.calls)
	}
}

type testVerifiedPoolWriteAuthority struct {
	*routeFenceAssignment
	calls             []string
	fusedErr, openErr error
	intent            DeclarationIntent
	barrierDigest     string
}

func (a *testVerifiedPoolWriteAuthority) AuthorizeRouteFence(ctx context.Context, scope Scope, fence Fence, preparing bool) ([]store.FenceTarget, error) {
	a.calls = append(a.calls, "fence")
	return a.routeFenceAssignment.AuthorizeRouteFence(ctx, scope, fence, preparing)
}

func (a *testVerifiedPoolWriteAuthority) AuthorizeOpenRouteFence(ctx context.Context, scope Scope, fence Fence, barrierDigest string) ([]store.FenceTarget, error) {
	a.calls = append(a.calls, "open")
	if a.openErr != nil {
		return nil, a.openErr
	}
	return a.routeFenceAssignment.AuthorizeOpenRouteFence(ctx, scope, fence, barrierDigest)
}

func (a *testVerifiedPoolWriteAuthority) AuthorizeRoute(context.Context, DeclarationIntent) error {
	a.calls = append(a.calls, "declaration")
	return nil
}

func (a *testVerifiedPoolWriteAuthority) AuthorizeVerifiedPoolWrite(ctx context.Context, intent DeclarationIntent, barrierDigest string) ([]store.FenceTarget, error) {
	a.calls = append(a.calls, "combined")
	a.intent, a.barrierDigest = intent, barrierDigest
	if a.fusedErr != nil {
		return nil, a.fusedErr
	}
	return a.routeFenceAssignment.AuthorizeOpenRouteFence(ctx, intent.Scope, intent.Fence, barrierDigest)
}
