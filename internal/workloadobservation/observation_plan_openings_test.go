// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type planOpeningsFixture struct {
	*guardCoordinatorFixture
	coordinator *GuardCoordinator
	signer      *ObservationOpeningSigner
	verifier    *ObservationOpeningVerifier
	req         workloadgrant.Request
	metadata    workloadgrant.VerifiedSignedMetadata
	layout      PlanOpeningLayout
}

func newPlanOpeningsFixture(t *testing.T, edit func([]ObservationStep)) planOpeningsFixture {
	t.Helper()
	f, c, req, openingSigner, _ := signedGuardFixture(t)
	steps := []ObservationStep{
		{Verifier: f.steps[2].Verifier},
		{Verifier: f.steps[0].Verifier},
		{Verifier: f.steps[1].Verifier, Predecessors: []uint16{2}},
		{Verifier: f.steps[2].Verifier, Predecessors: []uint16{1}},
		{Verifier: f.steps[3].Verifier, Predecessors: []uint16{3}},
	}
	if edit != nil {
		edit(steps)
	}
	graph, err := NewObservationGraph(c.config.Key.InstallationID, c.config.Graph.coordinator, steps)
	if err != nil {
		t.Fatal(err)
	}
	c.config.Graph, f.ObservationGraph, f.steps = graph, graph, steps
	f.selectors = append(f.selectors, receiptTestDigest("5"))
	trust := openingSigner.trust
	trust.Graph = graph
	signer, err := NewObservationOpeningSigner(trust, openingSigner.key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewObservationOpeningVerifier(trust, openingSigner.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return planOpeningsFixture{guardCoordinatorFixture: f, coordinator: c, signer: signer, verifier: verifier, req: req,
		metadata: signedGuardMetadata(t, f.journal.now, req), layout: PlanOpeningLayout{Before: 2, Material: 3, After: 5}}
}

func (f planOpeningsFixture) open(t *testing.T) (PlanOpeningSet, string) {
	t.Helper()
	opened, err := f.coordinator.BeginSigned(t.Context(), f.metadata, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	return PlanOpeningSet{Before: opened.Openings[f.layout.Before-1], Material: opened.Openings[f.layout.Material-1],
		After: opened.Openings[f.layout.After-1]}, opened.CloseHandle
}

func (f planOpeningsFixture) wantSelectors() [3]string {
	return [3]string{f.selectors[f.layout.Before-1], f.selectors[f.layout.Material-1], f.selectors[f.layout.After-1]}
}

func TestPlanOpeningsBindInstalledRolesAndExactOperation(t *testing.T) {
	f := newPlanOpeningsFixture(t, nil)
	signed, _ := f.open(t)
	owners, ok := f.verifier.PlanOpeningOwners(f.layout)
	wantOwners := [3]ReceiptOwner{f.steps[1].Verifier.owner, f.steps[2].Verifier.owner, f.steps[4].Verifier.owner}
	if !ok || owners != wantOwners {
		t.Fatalf("owners = %+v, want %+v", owners, wantOwners)
	}
	calls := 0
	result, err := f.verifier.VerifyPlanOpenings(f.journal.now, signed, f.metadata, f.layout,
		func(target ObservationTarget, read GuardReadScope) ([3]string, error) {
			calls++
			if target.Scope.Address != f.scope.Target.Scope.Address ||
				target.Scope.AssignmentGeneration != f.target.GetTarget().GetGeneration() ||
				target.Scope.SpecRevision != f.target.GetTarget().GetRevision() ||
				target.Scope.ProtectedTargetsDigest != f.req.Approval.ProtectedTargetsDigest ||
				read.Approval != f.req.Approval || read.Endpoint != f.req.Endpoint || read.Reference != f.req.Reference ||
				!slices.Equal(read.Keys, f.req.Keys) {
				t.Fatal("selector derivation did not receive the authenticated target and exact proof request")
			}
			return f.wantSelectors(), nil
		})
	if err != nil || calls != 1 {
		t.Fatalf("valid Plan opening group: calls=%d, err=%v", calls, err)
	}
	if got := [3]ReceiptOwner{result.Before.Owner(), result.Material.Owner(), result.After.Owner()}; got != owners {
		t.Fatalf("verified result has different recipients: %+v", got)
	}
	if got := [3]string{result.Before.SelectorDigest(), result.Material.SelectorDigest(), result.After.SelectorDigest()}; got != f.wantSelectors() ||
		result.Before.bound.window != result.Material.bound.window || result.Before.bound.window != result.After.bound.window {
		t.Fatal("verified result lost its selectors or complete window")
	}
}

func TestPlanOpeningsRejectSubstitutionBeforeSelectors(t *testing.T) {
	f := newPlanOpeningsFixture(t, nil)
	first, closeHandle := f.open(t)
	second, _ := f.open(t)
	foreign := f.req
	foreign.AttemptID = uuid.NewString()
	foreignProof := signedGuardMetadata(t, f.journal.now, foreign)
	for _, tt := range []struct {
		name     string
		signed   PlanOpeningSet
		metadata workloadgrant.VerifiedSignedMetadata
	}{
		{"cross-window material", PlanOpeningSet{Before: first.Before, Material: second.Material, After: first.After}, f.metadata},
		{"cross-window after", PlanOpeningSet{Before: first.Before, Material: first.Material, After: second.After}, f.metadata},
		{"reordered Effect openings", PlanOpeningSet{Before: first.After, Material: first.Material, After: first.Before}, f.metadata},
		{"close handle", PlanOpeningSet{Before: first.Before, Material: first.Material, After: closeHandle}, f.metadata},
		{"tampered Plan opening", PlanOpeningSet{Before: first.Before, Material: first.Material + "x", After: first.After}, f.metadata},
		{"foreign proof", first, foreignProof},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.verifier.VerifyPlanOpenings(f.journal.now, tt.signed, tt.metadata, f.layout,
				func(ObservationTarget, GuardReadScope) ([3]string, error) {
					t.Fatal("unverified bracket reached local selector derivation")
					return [3]string{}, nil
				})
			if err != ErrObservationOpening {
				t.Fatalf("invalid bracket accepted: %v", err)
			}
		})
	}
	for _, derive := range []func(ObservationTarget, GuardReadScope) ([3]string, error){
		func(ObservationTarget, GuardReadScope) ([3]string, error) {
			return [3]string{}, errors.New("local selector error")
		},
		func(ObservationTarget, GuardReadScope) ([3]string, error) {
			want := f.wantSelectors()
			want[1] = receiptTestDigest("f")
			return want, nil
		},
	} {
		if _, err := f.verifier.VerifyPlanOpenings(f.journal.now, first, f.metadata, f.layout, derive); err != ErrObservationOpening {
			t.Fatalf("wrong selector derivation accepted: %v", err)
		}
	}
}

func TestPlanOpeningsRejectTrustedWindowsWithDifferentPins(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*planOpeningsFixture)
	}{
		{"generation", func(f *planOpeningsFixture) { f.target.Target.Generation++ }},
		{"inventory", func(f *planOpeningsFixture) {
			newTarget := "other-workloads"
			_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: f.req.Approval.FenceTargetID},
				{Kind: "workloads", TargetID: newTarget}})
			f.target.ProtectedTargets = append(f.target.ProtectedTargets, &ioriv1.FenceTarget{Kind: "workloads", TargetId: newTarget})
			f.target.ProtectedTargetsDigest = digest
		}},
		{"partition", func(f *planOpeningsFixture) { f.coordinator.partition[0] ^= 1 }},
		{"request digest", func(f *planOpeningsFixture) { f.req.Keys = []string{"different"} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newPlanOpeningsFixture(t, nil)
			tt.edit(&f)
			opened, err := f.coordinator.Begin(t.Context(), f.req, f.metadata.ProofDigest())
			if err != nil {
				t.Fatal(err)
			}
			sign := func(step uint16) string {
				compact, err := f.signer.Sign(f.journal.now, opened, step)
				if err != nil {
					t.Fatal(err)
				}
				return compact
			}
			signed := PlanOpeningSet{Before: sign(f.layout.Before), Material: sign(f.layout.Material), After: sign(f.layout.After)}
			if _, err := f.verifier.VerifyPlanOpenings(f.journal.now, signed, f.metadata, f.layout,
				func(ObservationTarget, GuardReadScope) ([3]string, error) { return f.wantSelectors(), nil }); err != ErrObservationOpening {
				t.Fatalf("trusted signature accepted a foreign scope: %v", err)
			}
		})
	}
}

func TestPlanOpeningsRejectOtherInstalledDependenciesAndOwners(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func([]ObservationStep)
	}{
		{"Before has predecessor", func(steps []ObservationStep) { steps[1].Predecessors = []uint16{1} }},
		{"Material lacks Before", func(steps []ObservationStep) { steps[2].Predecessors = nil }},
		{"Material has extra predecessor", func(steps []ObservationStep) { steps[2].Predecessors = []uint16{1, 2} }},
		{"After lacks Material", func(steps []ObservationStep) { steps[4].Predecessors = []uint16{2} }},
		{"After directly uses Before as well", func(steps []ObservationStep) { steps[4].Predecessors = []uint16{2, 3} }},
		{"Material uses Profile role", func(steps []ObservationStep) { steps[2].Verifier = steps[0].Verifier }},
		{"After uses another Effect identity", func(steps []ObservationStep) {
			key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
			steps[4].Verifier, _ = NewOwnerReceiptVerifier(ReceiptOwner{Role: ReceiptEffectRole, Identity: "spiffe://site.test/other-effect"}, "other", key)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newPlanOpeningsFixture(t, tt.edit)
			signed, _ := f.open(t)
			if _, ok := f.verifier.PlanOpeningOwners(f.layout); ok {
				t.Fatal("startup accepted an invalid Plan bracket")
			}
			if _, err := f.verifier.VerifyPlanOpenings(f.journal.now, signed, f.metadata, f.layout,
				func(ObservationTarget, GuardReadScope) ([3]string, error) { return f.wantSelectors(), nil }); err != ErrObservationOpening {
				t.Fatalf("runtime accepted an invalid Plan bracket: %v", err)
			}
		})
	}
}
