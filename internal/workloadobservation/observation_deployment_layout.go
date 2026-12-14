// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import "slices"

// DeploymentProjectionPhaseLayout corresponds to one phase of a Projection
// read. Plan and Profile are the full Plan bracket and identity check, and
// Fence is an additional physical Effect read for this ACL observation.
type DeploymentProjectionPhaseLayout struct {
	Plan           PlanOpeningLayout
	Profile, Fence uint16
}

// DeploymentProjectionOpeningLayout corresponds to one Projection call.
// Projection is its reservation and signed outcome. Before and After are
// independent witness phases on the two sides of that call's native ACL read.
type DeploymentProjectionOpeningLayout struct {
	Projection    uint16
	Before, After DeploymentProjectionPhaseLayout
}

// DeploymentOpeningOwners are the exact installed receipt owners. The same
// owner and signing key are used for every occurrence of each role.
type DeploymentOpeningOwners struct {
	Effect, Plan, Profile, Projection, Pod ReceiptOwner
}

// DeploymentOpeningLayout is the complete installed Guard Deployment graph.
// Plan and Profile are the initial approved plan and live identity. BeforeFence
// and AfterFence are the direct Effect reads around both Projections and Pod.
// BeforeProjection precedes Pod provenance, and AfterProjection follows it.
type DeploymentOpeningLayout struct {
	Plan                                  PlanOpeningLayout
	Profile, BeforeFence, Pod, AfterFence uint16
	BeforeProjection, AfterProjection     DeploymentProjectionOpeningLayout
	Owners                                DeploymentOpeningOwners
}

type deploymentOpeningStep struct {
	role        ReceiptRole
	predecessor uint16
}

// DeploymentOpeningLayout accepts only the full ordered 29-step production
// topology. Each Projection claims its outer predecessor before running its
// own two witness phases. The phase Plan openings are roots, as required by the
// Plan protocol. The Projection transport verifies their order and includes
// their exact outcomes in the signed Projection result.
func (v *ObservationOpeningVerifier) DeploymentOpeningLayout() (DeploymentOpeningLayout, bool) {
	if v == nil || !v.trust.hasPhase(ReceiptGuardPhase) {
		return DeploymentOpeningLayout{}, false
	}
	var expected []deploymentOpeningStep
	add := func(role ReceiptRole, predecessor uint16) uint16 {
		expected = append(expected, deploymentOpeningStep{role: role, predecessor: predecessor})
		return uint16(len(expected))
	}
	plan := func() (PlanOpeningLayout, uint16) {
		before := add(ReceiptEffectRole, 0)
		material := add(ReceiptPlanRole, before)
		after := add(ReceiptEffectRole, material)
		return PlanOpeningLayout{Before: before, Material: material, After: after}, add(ReceiptProfileRole, after)
	}
	phase := func() DeploymentProjectionPhaseLayout {
		bracket, profile := plan()
		return DeploymentProjectionPhaseLayout{Plan: bracket, Profile: profile, Fence: add(ReceiptEffectRole, profile)}
	}
	projection := func(predecessor uint16) DeploymentProjectionOpeningLayout {
		leaf := add(ReceiptProjectionRole, predecessor)
		before, after := phase(), phase()
		return DeploymentProjectionOpeningLayout{Projection: leaf, Before: before, After: after}
	}
	var layout DeploymentOpeningLayout
	layout.Plan, layout.Profile = plan()
	layout.BeforeFence = add(ReceiptEffectRole, layout.Profile)
	layout.BeforeProjection = projection(layout.BeforeFence)
	layout.Pod = add(ReceiptGuardRole, layout.BeforeProjection.Projection)
	layout.AfterProjection = projection(layout.Pod)
	layout.AfterFence = add(ReceiptEffectRole, layout.AfterProjection.Projection)

	steps := v.trust.Graph.steps
	if len(steps) != len(expected) {
		return DeploymentOpeningLayout{}, false
	}
	signers := make(map[ReceiptRole]*OwnerReceiptVerifier)
	identities := make(map[string]struct{})
	for i, want := range expected {
		step := steps[i]
		owner := step.Verifier.owner
		var predecessors []uint16
		if want.predecessor != 0 {
			predecessors = []uint16{want.predecessor}
		}
		if owner.Role != want.role || !slices.Equal(step.Predecessors, predecessors) {
			return DeploymentOpeningLayout{}, false
		}
		if previous, exists := signers[owner.Role]; exists {
			if previous.owner != owner || previous.kid != step.Verifier.kid || !previous.key.Equal(step.Verifier.key) {
				return DeploymentOpeningLayout{}, false
			}
			continue
		}
		if _, exists := identities[owner.Identity]; exists {
			return DeploymentOpeningLayout{}, false
		}
		identities[owner.Identity] = struct{}{}
		signers[owner.Role] = step.Verifier
	}
	layout.Owners = DeploymentOpeningOwners{Effect: signers[ReceiptEffectRole].owner, Plan: signers[ReceiptPlanRole].owner,
		Profile: signers[ReceiptProfileRole].owner, Projection: signers[ReceiptProjectionRole].owner, Pod: signers[ReceiptGuardRole].owner}
	return layout, true
}
