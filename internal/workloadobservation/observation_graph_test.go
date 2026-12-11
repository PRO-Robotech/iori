// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type graphJournal struct {
	now          time.Time
	calls        int
	predecessors []walauthority.ObservationClaim
	err          error
	sealed       bool
}

func (j *graphJournal) Claim(_ context.Context, _ walauthority.ObservationWindow, step uint16,
	binding [sha256.Size]byte, predecessors []walauthority.ObservationClaim) (walauthority.ObservationClaim, error) {
	j.calls++
	j.predecessors = slices.Clone(predecessors)
	if j.err != nil {
		return walauthority.ObservationClaim{}, j.err
	}
	return walauthority.ObservationClaim{Step: step, Nonce: uuid.New(), Binding: binding, ClaimedAt: j.now}, nil
}

func (j *graphJournal) SealOnce(_ context.Context, _ walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, result [sha256.Size]byte) error {
	j.calls++
	j.predecessors = slices.Clone(claims)
	if result == ([sha256.Size]byte{}) {
		return errors.New("missing seal result")
	}
	if j.err != nil {
		return j.err
	}
	if j.sealed {
		return walauthority.ErrObservationConflict
	}
	j.sealed = true
	return nil
}

type graphFixture struct {
	*ObservationGraph
	scope     ObservationScope
	steps     []ObservationStep
	selectors []string
	signers   []*OwnerReceiptSigner
	window    walauthority.ObservationWindow
	bound     BoundObservation
	opened    time.Time
	journal   *graphJournal
}

func newGraphFixture(t *testing.T) graphFixture {
	t.Helper()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	roles := []ReceiptRole{ReceiptEffectRole, ReceiptPlanRole, ReceiptProfileRole, ReceiptProjectionRole}
	dependencies := [][]uint16{nil, nil, {1, 2}, {3}}
	fixture := graphFixture{opened: now, journal: &graphJournal{now: now}}
	for i, role := range roles {
		owner := ReceiptOwner{Role: role, Identity: "spiffe://site.test/" + string(role)}
		key := ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune('a'+i)), ed25519.SeedSize)))
		signer, verifier := ownerReceiptPair(t, owner, receiptKeyID, key)
		fixture.signers = append(fixture.signers, signer)
		fixture.steps = append(fixture.steps, ObservationStep{Verifier: verifier, Predecessors: dependencies[i]})
		fixture.selectors = append(fixture.selectors, receiptTestDigest(string(rune('1'+i))))
	}
	var err error
	fixture.ObservationGraph, err = NewObservationGraph("installation-a", "spiffe://site.test/guard", fixture.steps)
	if err != nil {
		t.Fatal(err)
	}
	fixture.scope = ObservationScope{
		Target: ObservationTarget{
			ClusterID: "cluster-a", Scope: statusevidence.Scope{
				Address: store.Address{AccountID: "account-a", ProjectID: "project-a",
					ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"},
				AssignmentGeneration: 5, SpecRevision: 7, ProtectedTargetsDigest: receiptTestDigest("5"),
			},
			ControllerID: "controller-a", SpecDigest: receiptTestDigest("6"), WorkloadTargetID: "workloads-a", NormalizationVersion: 1,
			ComponentID: "component-a", ProfileID: "profile-a", ProfileDigest: receiptTestDigest("7"),
			TrustedBuildDigest: receiptTestDigest("a"),
		},
		ProofDigest: receiptTestDigest("8"), RequestDigest: receiptTestDigest("9"), OpenedAt: now, Deadline: now.Add(3 * time.Second),
	}
	prepared, err := fixture.Prepare(now, fixture.scope, sha256.Sum256([]byte("quota")), 1, fixture.selectors)
	if err != nil {
		t.Fatal(err)
	}
	fixture.window = walauthority.ObservationWindow{
		ObservationOpening: prepared.JournalOpening(),
		ID:                 uuid.New(), Authority: sha256.Sum256([]byte("authority")), AdmissionRevision: 1, LeaseID: 1,
	}
	fixture.bound, err = prepared.BindAuthenticatedWindow(now, fixture.window)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f graphFixture) claim(t *testing.T, step uint16, predecessors ...ObservationOutcome) ObservationOutcome {
	t.Helper()
	f.journal.now = f.journal.now.Add(time.Millisecond)
	reserved, err := f.bound.Claim(t.Context(), f.journal, f.journal.now,
		f.signers[step-1].owner, step, f.selectors[step-1], predecessors)
	if err != nil {
		t.Fatal(err)
	}
	result := OwnerReceipt{Slot: reserved.Slot, ResultDigest: receiptTestDigest("9"), MeasuredAt: f.journal.now}
	signature, err := f.signers[step-1].Sign(f.journal.now, result)
	if err != nil {
		t.Fatal(err)
	}
	return ObservationOutcome{Claim: reserved.Claim, ResultDigest: result.ResultDigest, MeasuredAt: result.MeasuredAt, Receipt: signature}
}

func TestObservationGraphClaimRequiresExactPredecessors(t *testing.T) {
	f := newGraphFixture(t)
	one := f.claim(t, 1)
	two := f.claim(t, 2)
	foreign := newGraphFixture(t).claim(t, 1)
	badNonce, badTime, lateTime, badDigest, badSignature, badBinding := one, one, one, one, one, one
	badNonce.Claim.Nonce = uuid.New()
	badTime.Claim.ClaimedAt = one.Claim.ClaimedAt.Add(-time.Nanosecond)
	lateTime.Claim.ClaimedAt = one.MeasuredAt.Add(time.Nanosecond)
	badDigest.ResultDigest = receiptTestDigest("a")
	badSignature.Receipt += "x"
	badBinding.Claim.Binding = sha256.Sum256([]byte("unrelated input"))
	for _, tt := range []struct {
		name     string
		outcomes []ObservationOutcome
	}{
		{"none", nil}, {"missing", []ObservationOutcome{one}}, {"extra", []ObservationOutcome{one, two, foreign}},
		{"duplicate", []ObservationOutcome{one, one}}, {"foreign window", []ObservationOutcome{foreign, two}},
		{"claim nonce", []ObservationOutcome{badNonce, two}}, {"changed claim time", []ObservationOutcome{badTime, two}},
		{"claim after measurement", []ObservationOutcome{lateTime, two}},
		{"result digest", []ObservationOutcome{badDigest, two}}, {"signature", []ObservationOutcome{badSignature, two}},
		{"claim binding", []ObservationOutcome{badBinding, two}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := f.bound.Claim(t.Context(), f.journal, f.journal.now,
				f.signers[2].owner, 3, f.selectors[2], tt.outcomes)
			if err != walauthority.ErrObservationInvalid || got != (ReservedObservationStep{}) || f.journal.calls != 2 {
				t.Fatalf("invalid predecessors reached CAS or returned a slot: calls=%d, err=%v", f.journal.calls, err)
			}
		})
	}
	for _, tt := range []struct {
		name string
		act  ReceiptOwner
		sel  string
	}{
		{"role", ReceiptOwner{Role: ReceiptGuardRole, Identity: f.signers[2].owner.Identity}, f.selectors[2]},
		{"peer", ReceiptOwner{Role: ReceiptProfileRole, Identity: "spiffe://site.test/other-profile"}, f.selectors[2]},
		{"selector", f.signers[2].owner, f.selectors[1]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.bound.Claim(t.Context(), f.journal, f.journal.now, tt.act, 3, tt.sel, []ObservationOutcome{one, two})
			if err != walauthority.ErrObservationInvalid || f.journal.calls != 2 {
				t.Fatalf("foreign step reached CAS: calls=%d, err=%v", f.journal.calls, err)
			}
		})
	}
	three := f.claim(t, 3, two, one)
	if three.Claim.Step != 3 || !slices.Equal(f.journal.predecessors, []walauthority.ObservationClaim{one.Claim, two.Claim}) {
		t.Fatal("CAS did not get the exact declared claims in installed order")
	}
	f.journal.err = walauthority.ErrObservationUnavailable
	got, err := f.bound.Claim(t.Context(), f.journal, f.journal.now,
		f.signers[3].owner, 4, f.selectors[3], []ObservationOutcome{three})
	if err != f.journal.err || got != (ReservedObservationStep{}) {
		t.Fatalf("unconfirmed claim returned a slot or changed the backend outcome: %v", err)
	}
}

func TestObservationGraphSealRequiresCompleteChainBeforeTargetComparison(t *testing.T) {
	f := newGraphFixture(t)
	one, two := f.claim(t, 1), f.claim(t, 2)
	three := f.claim(t, 3, one, two)
	four := f.claim(t, 4, three)
	coordinator := "spiffe://site.test/guard"
	all := []ObservationOutcome{four, two, three, one}
	forged := three
	forged.Claim.Binding = one.Claim.Binding
	forged.Receipt, _ = f.signers[2].Sign(f.journal.now, OwnerReceipt{Slot: f.bound.receiptSlot(forged.Claim),
		ResultDigest: forged.ResultDigest, MeasuredAt: forged.MeasuredAt})
	if forged.Receipt == "" {
		t.Fatal("fixture did not sign alternate claim")
	}
	for _, tt := range []struct {
		name        string
		now         time.Time
		coordinator string
		outcomes    []ObservationOutcome
	}{
		{"wrong caller", f.journal.now, "spiffe://site.test/other-guard", all},
		{"expired", f.scope.Deadline, coordinator, all},
		{"incomplete", f.journal.now, coordinator, all[:3]},
		{"duplicate", f.journal.now, coordinator, []ObservationOutcome{one, two, three, three}},
		{"signed different causal chain", f.journal.now, coordinator, []ObservationOutcome{one, two, forged, four}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sealed, err := f.bound.SealOnce(t.Context(), f.journal, tt.now, tt.coordinator, tt.outcomes)
			if err != walauthority.ErrObservationInvalid || sealed != (SealedObservation{}) || f.journal.calls != 4 {
				t.Fatalf("invalid seal reached CAS: calls=%d, err=%v", f.journal.calls, err)
			}
		})
	}
	f.journal.err = walauthority.ErrObservationUnavailable
	if sealed, err := f.bound.SealOnce(t.Context(), f.journal, f.journal.now, coordinator, all); err != f.journal.err ||
		sealed != (SealedObservation{}) || sealed.MatchesTarget(f.journal.now, f.scope.Target) {
		t.Fatalf("indeterminate CAS allowed closing target comparison: %v", err)
	}
	f.journal.err = nil
	sealed, err := f.bound.SealOnce(t.Context(), f.journal, f.journal.now, coordinator, all)
	if err != nil {
		t.Fatal(err)
	}
	want := []walauthority.ObservationClaim{one.Claim, two.Claim, three.Claim, four.Claim}
	if !f.journal.sealed || !slices.Equal(f.journal.predecessors, want) {
		t.Fatal("seal CAS did not get every exact claim in installed order")
	}
	current := f.scope.Target
	stale := current
	stale.Scope.SpecRevision++
	changedNormalization := current
	changedNormalization.NormalizationVersion++
	changedTrustedBuild := current
	changedTrustedBuild.TrustedBuildDigest = receiptTestDigest("b")
	checkedAt := f.journal.now.Add(time.Millisecond)
	if !sealed.MatchesTarget(checkedAt, current) || sealed.MatchesTarget(checkedAt, stale) ||
		sealed.MatchesTarget(checkedAt, changedNormalization) || sealed.MatchesTarget(checkedAt, changedTrustedBuild) ||
		sealed.MatchesTarget(f.scope.Deadline, current) || sealed.MatchesTarget(f.opened, current) {
		t.Fatal("closing comparison did not require the exact opening target within the observation lifetime")
	}
	if loser, err := f.bound.SealOnce(t.Context(), f.journal, f.journal.now, coordinator, all); err != walauthority.ErrObservationConflict ||
		loser != (SealedObservation{}) || loser.MatchesTarget(checkedAt, current) {
		t.Fatalf("losing CAS allowed closing target comparison: %v", err)
	}
}

func TestObservationGraphBindsImmutableInstalledOpening(t *testing.T) {
	f := newGraphFixture(t)
	prepare := func(g *ObservationGraph, scope ObservationScope, selectors []string) PreparedObservation {
		t.Helper()
		prepared, err := g.Prepare(f.opened, scope, f.window.Partition, f.window.Slot, selectors)
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	alternateScope := f.scope
	alternateScope.ProofDigest = receiptTestDigest("a")
	alternateRequest := f.scope
	alternateRequest.RequestDigest = receiptTestDigest("b")
	alternateNormalization := f.scope
	alternateNormalization.Target.NormalizationVersion++
	alternateTrustedBuild := f.scope
	alternateTrustedBuild.Target.TrustedBuildDigest = receiptTestDigest("c")
	alternateSelectors := slices.Clone(f.selectors)
	alternateSelectors[0] = receiptTestDigest("a")
	alternateSteps := slices.Clone(f.steps)
	alternateSteps[2].Predecessors = []uint16{1}
	alternateGraph, err := NewObservationGraph("installation-a", "spiffe://site.test/guard", alternateSteps)
	if err != nil {
		t.Fatal(err)
	}
	for _, prepared := range []PreparedObservation{
		prepare(f.ObservationGraph, alternateScope, f.selectors),
		prepare(f.ObservationGraph, alternateRequest, f.selectors),
		prepare(f.ObservationGraph, alternateNormalization, f.selectors),
		prepare(f.ObservationGraph, alternateTrustedBuild, f.selectors),
		prepare(f.ObservationGraph, f.scope, alternateSelectors),
		prepare(alternateGraph, f.scope, f.selectors),
	} {
		if _, err := prepared.BindAuthenticatedWindow(f.opened, f.window); err != walauthority.ErrObservationInvalid {
			t.Fatalf("changed opening accepted: %v", err)
		}
	}
	prepared := prepare(f.ObservationGraph, f.scope, f.selectors)
	copyOfTarget := prepared.Target()
	copyOfTarget.Scope.SpecRevision++
	if copyOfTarget == prepared.Target() || prepared.Target() != f.scope.Target || f.bound.Target() != f.scope.Target {
		t.Fatal("target accessor changed the immutable opening")
	}
	missingRequest := f.scope
	missingRequest.RequestDigest = ""
	missingNormalization := f.scope
	missingNormalization.Target.NormalizationVersion = 0
	missingTrustedBuild := f.scope
	missingTrustedBuild.Target.TrustedBuildDigest = ""
	for _, invalid := range []ObservationScope{missingRequest, missingNormalization, missingTrustedBuild} {
		if _, err := f.Prepare(f.opened, invalid, f.window.Partition, f.window.Slot, f.selectors); err != walauthority.ErrObservationInvalid {
			t.Fatalf("incomplete opening scope was accepted: %v", err)
		}
	}
	reorderedSteps := slices.Clone(f.steps)
	reorderedSteps[0].Predecessors = []uint16{}
	reorderedSteps[2].Predecessors = []uint16{2, 1}
	reorderedGraph, err := NewObservationGraph("installation-a", "spiffe://site.test/guard", reorderedSteps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(reorderedGraph, f.scope, f.selectors).BindAuthenticatedWindow(f.opened, f.window); err != nil {
		t.Fatalf("equivalent installed predecessor set changed the opening: %v", err)
	}
	f.steps[2].Predecessors[0] = 2
	f.selectors[0] = alternateSelectors[0]
	*f.steps[0].Verifier = *f.steps[1].Verifier
	if _, err := prepared.BindAuthenticatedWindow(f.opened, f.window); err != nil {
		t.Fatalf("installation or opened selector mutated through caller storage: %v", err)
	}
	if f.bound.prepared.graph.steps[2].Predecessors[0] != 1 || f.bound.prepared.selectors[0] != receiptTestDigest("1") ||
		f.bound.prepared.graph.steps[0].Verifier.owner != f.signers[0].owner {
		t.Fatal("prepared opening retained mutable caller storage")
	}
	changed := f.window
	changed.Deadline = f.scope.Deadline.Add(-time.Millisecond)
	if _, err := prepared.BindAuthenticatedWindow(f.opened, changed); err != walauthority.ErrObservationInvalid {
		t.Fatalf("changed native deadline accepted: %v", err)
	}
}
