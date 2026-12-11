// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"crypto/ed25519"
	"fmt"
	"testing"
)

func TestProfileOpeningLayoutsSelectAuthenticatedPhase(t *testing.T) {
	f := newProfileOpeningsFixture(t, nil)
	var steps []ObservationStep
	layouts := make([]ProfileOpeningLayout, MaxObservationOwnerLayouts)
	for i := range layouts {
		before := uint16(len(steps) + 1)
		steps = append(steps,
			ObservationStep{Verifier: f.steps[0].Verifier},
			ObservationStep{Verifier: f.steps[1].Verifier, Predecessors: []uint16{before}},
			ObservationStep{Verifier: f.steps[2].Verifier, Predecessors: []uint16{before + 1}},
			ObservationStep{Verifier: f.steps[3].Verifier, Predecessors: []uint16{before + 2}},
		)
		layouts[i] = ProfileOpeningLayout{After: before + 2, Profile: before + 3}
	}
	graph, err := NewObservationGraph(f.coordinator.config.Key.InstallationID, f.coordinator.config.Graph.coordinator, steps)
	if err != nil {
		t.Fatal(err)
	}
	f.coordinator.config.Graph = graph
	f.selectors = make([]string, len(steps))
	for i := range f.selectors {
		f.selectors[i] = fmt.Sprintf("sha256:%064x", i+1)
	}
	trust := f.signer.trust
	trust.Graph = graph
	f.signer, err = NewObservationOpeningSigner(trust, f.signer.key)
	if err != nil {
		t.Fatal(err)
	}
	f.verifier, err = NewObservationOpeningVerifier(trust, f.signer.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	batch, foreign := f.open(t), f.open(t)
	packet := func(batch GuardOpenings, layout ProfileOpeningLayout) ProfileOpeningSet {
		return ProfileOpeningSet{After: batch.Openings[layout.After-1], Profile: batch.Openings[layout.Profile-1]}
	}
	selected := layouts[3]
	signed := packet(batch, selected)
	derive := func(layout ProfileOpeningLayout, _ ObservationTarget, _ GuardReadScope) ([2]string, error) {
		if layout != selected {
			t.Fatalf("unexpected authenticated layout: %+v", layout)
		}
		return [2]string{f.selectors[layout.After-1], f.selectors[layout.Profile-1]}, nil
	}
	layout, verified, err := f.verifier.VerifyProfileOpeningLayouts(f.journal.now, signed, f.metadata, layouts[1:], derive)
	if err != nil || layout != selected || verified.Profile.SelectorDigest() != f.selectors[selected.Profile-1] {
		t.Fatalf("installed phase did not verify: layout=%+v, error=%v", layout, err)
	}
	for _, tc := range []struct {
		name    string
		signed  ProfileOpeningSet
		layouts []ProfileOpeningLayout
	}{
		{"other peer", signed, layouts[:1]},
		{"duplicate authorized anchor", signed, []ProfileOpeningLayout{selected, selected}},
		{"other signed phase", ProfileOpeningSet{After: packet(batch, layouts[1]).After, Profile: signed.Profile}, layouts[1:]},
		{"other signed window", ProfileOpeningSet{After: packet(foreign, selected).After, Profile: signed.Profile}, layouts[1:]},
		{"tampered signed anchor", ProfileOpeningSet{After: signed.After, Profile: signed.Profile + "x"}, layouts[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := f.verifier.VerifyProfileOpeningLayouts(f.journal.now, tc.signed, f.metadata, tc.layouts,
				func(ProfileOpeningLayout, ObservationTarget, GuardReadScope) ([2]string, error) {
					t.Fatal("failed enrollment verification reached selectors")
					return [2]string{}, nil
				}); err != ErrObservationOpening {
				t.Fatalf("failed enrollment verification: error=%v", err)
			}
		})
	}
}
