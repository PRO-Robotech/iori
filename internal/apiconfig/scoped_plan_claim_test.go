// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
)

func TestScopedPlanClaimRequiresItsOwnInstalledPredecessor(t *testing.T) {
	plan := scopedObservationMetadataConfig{
		PeerURI: "spiffe://site.test/plan-claim", OwnerURI: "spiffe://site.test/plan-receipt",
		PeerKeySHA256: strings.Repeat("a", 64),
	}
	slot := scopedObservationSlot{
		Profile: apigrpc.ControllerProfile{PeerURI: "spiffe://site.test/effect-claim"},
		Guard: &scopedObservationGuardConfig{
			Profile: apigrpc.ControllerProfile{PeerURI: "spiffe://site.test/guard"},
		},
		Opening: scopedObservationOpeningConfig{
			IssuerURI: "spiffe://site.test/iori",
			Steps: []scopedObservationStepConfig{
				{Role: "effect", OwnerURI: "spiffe://site.test/effect-receipt"},
				{Role: "plan", OwnerURI: plan.OwnerURI, Predecessors: []int{1}},
			},
		},
		Plan: &plan,
	}
	claimant, err := slot.loadPlanClaim()
	if err != nil || claimant == nil || claimant.PeerURI != plan.PeerURI || claimant.OwnerURI != plan.OwnerURI ||
		claimant.PeerKeySHA256[0] != 0xaa {
		t.Fatalf("installed Plan claimant did not match its private role: %v", err)
	}
	for _, test := range []struct {
		name string
		edit func(*scopedObservationSlot)
	}{
		{"no Guard", func(s *scopedObservationSlot) { s.Guard = nil }},
		{"Effect transport", func(s *scopedObservationSlot) { s.Plan.PeerURI = s.Profile.PeerURI }},
		{"Guard transport", func(s *scopedObservationSlot) { s.Plan.PeerURI = s.Guard.Profile.PeerURI }},
		{"no key", func(s *scopedObservationSlot) { s.Plan.PeerKeySHA256 = "" }},
		{"no Effect predecessor", func(s *scopedObservationSlot) { s.Opening.Steps[1].Predecessors = nil }},
		{"non-Effect predecessor", func(s *scopedObservationSlot) { s.Opening.Steps[0].Role = "profile" }},
		{"other Plan signer", func(s *scopedObservationSlot) { s.Opening.Steps[1].OwnerURI = "spiffe://site.test/foreign-plan" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := slot
			planCopy := plan
			changed.Plan = &planCopy
			changed.Opening.Steps = append([]scopedObservationStepConfig(nil), slot.Opening.Steps...)
			test.edit(&changed)
			if claimant, err := changed.loadPlanClaim(); err == nil || claimant != nil {
				t.Fatal("Plan claimant accepted a conflicting role or graph")
			}
		})
	}
}

func TestScopedProfileClaimFollowsTheSameClosingEffectOwner(t *testing.T) {
	plan := scopedObservationMetadataConfig{
		PeerURI: "spiffe://site.test/plan-claim", OwnerURI: "spiffe://site.test/plan-receipt",
		PeerKeySHA256: strings.Repeat("a", 64),
	}
	profile := scopedObservationMetadataConfig{
		PeerURI: "spiffe://site.test/profile-claim", OwnerURI: "spiffe://site.test/profile-receipt",
		PeerKeySHA256: strings.Repeat("b", 64),
	}
	effect := scopedObservationStepConfig{Role: "effect", OwnerURI: "spiffe://site.test/effect-receipt", KeyID: "effect-key"}
	closing := effect
	closing.Predecessors = []int{2}
	slot := scopedObservationSlot{
		Profile: apigrpc.ControllerProfile{PeerURI: "spiffe://site.test/effect-claim"},
		Guard:   &scopedObservationGuardConfig{Profile: apigrpc.ControllerProfile{PeerURI: "spiffe://site.test/guard"}},
		Opening: scopedObservationOpeningConfig{IssuerURI: "spiffe://site.test/iori", Steps: []scopedObservationStepConfig{
			effect,
			{Role: "plan", OwnerURI: plan.OwnerURI, Predecessors: []int{1}},
			closing,
			{Role: "profile", OwnerURI: profile.OwnerURI, Predecessors: []int{3}},
		}},
		Plan: &plan, ProfileClaim: &profile,
	}
	claimant, err := slot.loadProfileClaim()
	if err != nil || claimant == nil || claimant.PeerURI != profile.PeerURI || claimant.OwnerURI != profile.OwnerURI ||
		claimant.PeerKeySHA256[0] != 0xbb {
		t.Fatalf("Profile claimant did not match the closing Effect: %v", err)
	}
	slot.Opening.Steps[3].Predecessors = []int{1}
	if claimant, err := slot.loadProfileClaim(); err == nil || claimant != nil {
		t.Fatal("first Effect accepted as the closed Plan bracket")
	}
	slot.Opening.Steps[3].Predecessors = []int{3}
	slot.Opening.Steps[2].KeyID = "other-key"
	if claimant, err := slot.loadProfileClaim(); err == nil || claimant != nil {
		t.Fatal("Profile claimant accepted a different closing Effect key")
	}
}

func TestScopedPlanLayoutDecodesBoundedJSONOrdinals(t *testing.T) {
	var layout scopedPlanLayout
	if err := decodeStrictJSON([]byte(`{"before":1,"material":2,"after":3}`), &layout, "Plan layout"); err != nil {
		t.Fatal(err)
	}
	signed, ok := layout.signed()
	if !ok || signed.Before != 1 || signed.Material != 2 || signed.After != 3 {
		t.Fatalf("layout changed at the config boundary: %+v", signed)
	}
	for _, input := range []scopedPlanLayout{
		{Before: -1, Material: 2, After: 3},
		{Before: 1, Material: 2, After: 2},
		{Before: 65537, Material: 65538, After: 65539},
	} {
		if _, ok := input.signed(); ok {
			t.Fatalf("accepted invalid layout %+v", input)
		}
	}
}
