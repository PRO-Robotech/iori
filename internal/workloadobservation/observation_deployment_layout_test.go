// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func deploymentGraphFixture(t *testing.T) ([]ObservationStep, DeploymentOpeningOwners) {
	t.Helper()
	signers := make(map[ReceiptRole]*OwnerReceiptVerifier)
	for i, role := range []ReceiptRole{ReceiptEffectRole, ReceiptPlanRole, ReceiptProfileRole, ReceiptProjectionRole, ReceiptGuardRole} {
		owner := ReceiptOwner{Role: role, Identity: "spiffe://site.test/deployment-" + string(role)}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		verifier, err := NewOwnerReceiptVerifier(owner, "receipt-key", key)
		if err != nil {
			t.Fatal(err)
		}
		signers[role] = verifier
	}
	effect, plan, profile := signers[ReceiptEffectRole], signers[ReceiptPlanRole], signers[ReceiptProfileRole]
	projection, pod := signers[ReceiptProjectionRole], signers[ReceiptGuardRole]
	steps := []ObservationStep{
		{Verifier: effect},                                 // 1 Initial Plan begins with Effect.
		{Verifier: plan, Predecessors: []uint16{1}},        // 2
		{Verifier: effect, Predecessors: []uint16{2}},      // 3
		{Verifier: profile, Predecessors: []uint16{3}},     // 4
		{Verifier: effect, Predecessors: []uint16{4}},      // 5 Direct opening Effect.
		{Verifier: projection, Predecessors: []uint16{5}},  // 6 First Projection reservation.
		{Verifier: effect},                                 // 7 Before first ACL read.
		{Verifier: plan, Predecessors: []uint16{7}},        // 8
		{Verifier: effect, Predecessors: []uint16{8}},      // 9
		{Verifier: profile, Predecessors: []uint16{9}},     // 10
		{Verifier: effect, Predecessors: []uint16{10}},     // 11
		{Verifier: effect},                                 // 12 After first ACL read.
		{Verifier: plan, Predecessors: []uint16{12}},       // 13
		{Verifier: effect, Predecessors: []uint16{13}},     // 14
		{Verifier: profile, Predecessors: []uint16{14}},    // 15
		{Verifier: effect, Predecessors: []uint16{15}},     // 16
		{Verifier: pod, Predecessors: []uint16{6}},         // 17 Pod depends on the complete first Projection outcome.
		{Verifier: projection, Predecessors: []uint16{17}}, // 18 Second Projection reservation.
		{Verifier: effect},                                 // 19 Before second ACL read.
		{Verifier: plan, Predecessors: []uint16{19}},       // 20
		{Verifier: effect, Predecessors: []uint16{20}},     // 21
		{Verifier: profile, Predecessors: []uint16{21}},    // 22
		{Verifier: effect, Predecessors: []uint16{22}},     // 23
		{Verifier: effect},                                 // 24 After second ACL read.
		{Verifier: plan, Predecessors: []uint16{24}},       // 25
		{Verifier: effect, Predecessors: []uint16{25}},     // 26
		{Verifier: profile, Predecessors: []uint16{26}},    // 27
		{Verifier: effect, Predecessors: []uint16{27}},     // 28
		{Verifier: effect, Predecessors: []uint16{18}},     // 29 Direct closing Effect.
	}
	owners := DeploymentOpeningOwners{Effect: effect.owner, Plan: plan.owner, Profile: profile.owner,
		Projection: projection.owner, Pod: pod.owner}
	return steps, owners
}

func deploymentLayoutVerifier(t *testing.T, steps []ObservationStep) *ObservationOpeningVerifier {
	t.Helper()
	fixture := newGraphFixture(t)
	graph, err := NewObservationGraph(fixture.installationID, fixture.coordinator, steps)
	if err != nil {
		t.Fatalf("fixture must still be a structurally valid observation graph: %v", err)
	}
	target := fixture.scope.Target
	trust := ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/observation", KeyID: "opening-key",
		Authority: fixture.window.Authority, Scope: ObservationOpeningScopePin{Address: target.Scope.Address, ClusterID: target.ClusterID,
			ControllerID: target.ControllerID, WorkloadTargetID: target.WorkloadTargetID, ComponentID: target.ComponentID}}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	verifier, err := NewObservationOpeningVerifier(trust, key)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func TestDeploymentOpeningLayoutDerivesEveryExpectedRead(t *testing.T) {
	steps, owners := deploymentGraphFixture(t)
	verifier := deploymentLayoutVerifier(t, steps)
	got, ok := verifier.DeploymentOpeningLayout()
	want := DeploymentOpeningLayout{
		Plan: PlanOpeningLayout{Before: 1, Material: 2, After: 3}, Profile: 4, BeforeFence: 5, Pod: 17, AfterFence: 29,
		BeforeProjection: DeploymentProjectionOpeningLayout{Projection: 6,
			Before: DeploymentProjectionPhaseLayout{Plan: PlanOpeningLayout{Before: 7, Material: 8, After: 9}, Profile: 10, Fence: 11},
			After:  DeploymentProjectionPhaseLayout{Plan: PlanOpeningLayout{Before: 12, Material: 13, After: 14}, Profile: 15, Fence: 16}},
		AfterProjection: DeploymentProjectionOpeningLayout{Projection: 18,
			Before: DeploymentProjectionPhaseLayout{Plan: PlanOpeningLayout{Before: 19, Material: 20, After: 21}, Profile: 22, Fence: 23},
			After:  DeploymentProjectionPhaseLayout{Plan: PlanOpeningLayout{Before: 24, Material: 25, After: 26}, Profile: 27, Fence: 28}},
		Owners: owners,
	}
	if !ok || got != want {
		t.Fatalf("deployment layout = %+v, want %+v", got, want)
	}
	for _, witness := range []DeploymentProjectionPhaseLayout{got.BeforeProjection.Before, got.BeforeProjection.After,
		got.AfterProjection.Before, got.AfterProjection.After} {
		if _, ok := verifier.PlanOpeningOwners(witness.Plan); !ok {
			t.Fatal("derived witness is incompatible with the Plan role verifier")
		}
		if _, ok := verifier.ProfileOpeningOwners(ProfileOpeningLayout{After: witness.Plan.After, Profile: witness.Profile}); !ok {
			t.Fatal("derived witness is incompatible with the Profile role verifier")
		}
	}
}

func TestDeploymentOpeningLayoutRejectsIncompleteOrReusedPhases(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*[]ObservationStep)
	}{
		{"omitted final fence", func(steps *[]ObservationStep) { *steps = (*steps)[:28] }},
		{"unrelated extra read", func(steps *[]ObservationStep) { *steps = append(*steps, (*steps)[0]) }},
		{"opening fence loses Profile", func(steps *[]ObservationStep) { (*steps)[4].Predecessors = nil }},
		{"first Projection loses its outer fence", func(steps *[]ObservationStep) { (*steps)[5].Predecessors = []uint16{4} }},
		{"nested Plan root waits on earlier phase", func(steps *[]ObservationStep) { (*steps)[11].Predecessors = []uint16{11} }},
		{"nested Plan shares an earlier witness", func(steps *[]ObservationStep) { (*steps)[12].Predecessors = []uint16{7} }},
		{"Pod bypasses complete first Projection", func(steps *[]ObservationStep) { (*steps)[16].Predecessors = []uint16{16} }},
		{"second Projection bypasses Pod", func(steps *[]ObservationStep) { (*steps)[17].Predecessors = []uint16{6} }},
		{"second Projection requires an extra earlier witness", func(steps *[]ObservationStep) { (*steps)[17].Predecessors = []uint16{6, 17} }},
		{"closing fence bypasses second Projection", func(steps *[]ObservationStep) { (*steps)[28].Predecessors = []uint16{17} }},
		{"Profile substituted for a physical witness", func(steps *[]ObservationStep) { (*steps)[27].Verifier = (*steps)[26].Verifier }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			steps, _ := deploymentGraphFixture(t)
			tt.change(&steps)
			if layout, ok := deploymentLayoutVerifier(t, steps).DeploymentOpeningLayout(); ok || layout != (DeploymentOpeningLayout{}) {
				t.Fatalf("invalid deployment graph admitted: %+v", layout)
			}
		})
	}
}

func TestDeploymentOpeningLayoutPinsEachRoleOwnerAndKey(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func([]ObservationStep)
	}{
		{"different Effect URI", func(steps []ObservationStep) {
			changed := *steps[28].Verifier
			changed.owner.Identity = "spiffe://site.test/foreign-effect"
			changed.key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
			steps[28].Verifier = &changed
		}},
		{"different Plan key", func(steps []ObservationStep) {
			changed := *steps[24].Verifier
			changed.key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
			steps[24].Verifier = &changed
		}},
		{"different Projection key ID", func(steps []ObservationStep) {
			changed := *steps[17].Verifier
			changed.kid = "other-receipt-key"
			steps[17].Verifier = &changed
		}},
		{"shared Guard and Projection URI", func(steps []ObservationStep) {
			changed := *steps[16].Verifier
			changed.owner.Identity = steps[5].Verifier.owner.Identity
			steps[16].Verifier = &changed
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			steps, _ := deploymentGraphFixture(t)
			tt.change(steps)
			if _, ok := deploymentLayoutVerifier(t, steps).DeploymentOpeningLayout(); ok {
				t.Fatal("deployment graph admitted a foreign or reused owner")
			}
		})
	}
}
