// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"crypto/ed25519"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type profileOpeningsFixture struct {
	*guardCoordinatorFixture
	coordinator *GuardCoordinator
	signer      *ObservationOpeningSigner
	verifier    *ObservationOpeningVerifier
	request     workloadgrant.Request
	metadata    workloadgrant.VerifiedSignedMetadata
	layout      ProfileOpeningLayout
}

func newProfileOpeningsFixture(t *testing.T, edit func([]ObservationStep)) profileOpeningsFixture {
	t.Helper()
	fixture, coordinator, request, oldSigner, _ := signedGuardFixture(t)
	steps := []ObservationStep{
		{Verifier: fixture.steps[0].Verifier},
		{Verifier: fixture.steps[1].Verifier, Predecessors: []uint16{1}},
		{Verifier: fixture.steps[0].Verifier, Predecessors: []uint16{2}},
		{Verifier: fixture.steps[2].Verifier, Predecessors: []uint16{3}},
	}
	if edit != nil {
		edit(steps)
	}
	graph, err := NewObservationGraph(coordinator.config.Key.InstallationID, coordinator.config.Graph.coordinator, steps)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.config.Graph, fixture.ObservationGraph, fixture.steps = graph, graph, steps
	fixture.signers[2], fixture.signers[3] = fixture.signers[3], fixture.signers[2]
	trust := oldSigner.trust
	trust.Graph = graph
	signer, err := NewObservationOpeningSigner(trust, oldSigner.key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewObservationOpeningVerifier(trust, oldSigner.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return profileOpeningsFixture{guardCoordinatorFixture: fixture, coordinator: coordinator, signer: signer, verifier: verifier,
		request: request, metadata: signedGuardMetadata(t, fixture.journal.now, request),
		layout: ProfileOpeningLayout{After: 3, Profile: 4}}
}

func (f profileOpeningsFixture) open(t *testing.T) GuardOpenings {
	t.Helper()
	signed, err := f.coordinator.BeginSigned(t.Context(), f.metadata, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (f profileOpeningsFixture) derive(target ObservationTarget, read GuardReadScope) ([2]string, error) {
	if target.Scope.Address != f.scope.Target.Scope.Address || target.ClusterID != f.request.Approval.Scope.ClusterID ||
		target.ProfileID != f.request.Approval.Scope.ProfileID || read.Approval != f.request.Approval ||
		read.Reference != f.request.Reference {
		return [2]string{}, ErrObservationOpening
	}
	return [2]string{f.selectors[f.layout.After-1], f.selectors[f.layout.Profile-1]}, nil
}

func TestProfileOpeningsVerifyExactProofAndWindow(t *testing.T) {
	f := newProfileOpeningsFixture(t, nil)
	first, second := f.open(t), f.open(t)
	signed := ProfileOpeningSet{After: first.Openings[2], Profile: first.Openings[3]}
	verified, err := f.verifier.VerifyProfileOpenings(f.journal.now, signed, f.metadata, f.layout, f.derive)
	if err != nil || verified.Profile.Owner() != f.steps[3].Verifier.owner || verified.After.Owner() != f.steps[2].Verifier.owner {
		t.Fatalf("ordered Profile openings failed: %v", err)
	}
	other := f.request
	other.AttemptID = uuid.NewString()
	foreignProof := signedGuardMetadata(t, f.journal.now, other)
	if !verified.Profile.BindsGuardOperation(f.metadata) || verified.Profile.BindsGuardOperation(foreignProof) {
		t.Fatal("addressed Profile opening does not bind the exact proof and attempt")
	}
	for _, test := range []struct {
		name     string
		openings ProfileOpeningSet
		metadata workloadgrant.VerifiedSignedMetadata
	}{
		{"different window", ProfileOpeningSet{After: signed.After, Profile: second.Openings[3]}, f.metadata},
		{"first Effect from same window", ProfileOpeningSet{After: first.Openings[0], Profile: signed.Profile}, f.metadata},
		{"close handle", ProfileOpeningSet{After: signed.After, Profile: first.CloseHandle}, f.metadata},
		{"tampered Profile", ProfileOpeningSet{After: signed.After, Profile: signed.Profile + "a"}, f.metadata},
		{"different proof", signed, foreignProof},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := f.verifier.VerifyProfileOpenings(f.journal.now, test.openings, test.metadata, f.layout,
				func(ObservationTarget, GuardReadScope) ([2]string, error) {
					t.Fatal("foreign inputs reached selector derivation")
					return [2]string{}, nil
				}); err != ErrObservationOpening {
				t.Fatalf("foreign inputs accepted: %v", err)
			}
		})
	}
	if _, err := f.verifier.VerifyProfileOpenings(f.journal.now, signed, f.metadata, f.layout,
		func(ObservationTarget, GuardReadScope) ([2]string, error) {
			return [2]string{f.selectors[2], receiptTestDigest("f")}, nil
		}); err != ErrObservationOpening {
		t.Fatalf("different Profile selector accepted: %v", err)
	}
}

func TestProfileOpeningOwnersRequireClosingPlanEffect(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func([]ObservationStep)
	}{
		{"Profile directly depends on Plan", func(steps []ObservationStep) { steps[3].Predecessors = []uint16{2} }},
		{"Profile has extra predecessor", func(steps []ObservationStep) { steps[3].Predecessors = []uint16{2, 3} }},
		{"closing Effect lacks Plan", func(steps []ObservationStep) { steps[2].Predecessors = []uint16{1} }},
		{"Plan lacks opening Effect", func(steps []ObservationStep) { steps[1].Predecessors = nil }},
		{"wrong Profile owner role", func(steps []ObservationStep) { steps[3].Verifier = steps[1].Verifier }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newProfileOpeningsFixture(t, test.edit)
			if _, ok := f.verifier.ProfileOpeningOwners(f.layout); ok {
				t.Fatal("invalid Profile graph accepted")
			}
		})
	}
}

func TestProfileClaimBindsExactClosingEffectOutcome(t *testing.T) {
	f := newProfileOpeningsFixture(t, nil)
	signed := f.open(t)
	openings := ProfileOpeningSet{After: signed.Openings[2], Profile: signed.Openings[3]}
	verified, err := f.verifier.VerifyProfileOpenings(f.journal.now, openings, f.metadata, f.layout, f.derive)
	if err != nil {
		t.Fatal(err)
	}
	f.bound = verified.Profile.bound
	before := f.claim(t, 1)
	material := f.claim(t, 2, before)
	after := f.claim(t, 3, material)
	differentAfter := f.claim(t, 3, material)
	profile := f.claim(t, 4, after)
	if verified.After.VerifyOutcome(f.journal.now, differentAfter) != nil {
		t.Fatal("replacement closing Effect receipt is independently signed in the same window")
	}
	if err := verified.VerifyClaim(f.journal.now, after, profile.Claim); err != nil {
		t.Fatalf("original closing Effect outcome rejected: %v", err)
	}
	if err := verified.VerifyClaim(f.journal.now, differentAfter, profile.Claim); err != ErrObservationReservation {
		t.Fatalf("same-window Effect substitution accepted: %v", err)
	}
	if err := verified.VerifyClaim(f.journal.now, before, profile.Claim); err != ErrObservationReservation {
		t.Fatalf("opening Effect outcome substituted for closing Effect: %v", err)
	}
	if !f.verifier.MatchesReceiptSigner(f.layout.Profile, f.signers[3]) ||
		f.verifier.MatchesReceiptSigner(f.layout.Profile, f.signers[2]) {
		t.Fatal("Profile signer check failed to distinguish the installed signing keys")
	}
}
