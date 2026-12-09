// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
)

func TestScopedPlanClaimRequiresItsOwnInstalledPredecessor(t *testing.T) {
	plan := scopedObservationPlanConfig{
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
