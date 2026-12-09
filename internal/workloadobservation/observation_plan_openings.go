// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// PlanOpeningSet carries the three role-addressed openings for one Plan read.
type PlanOpeningSet struct {
	Before   string `json:"before"`
	Material string `json:"material"`
	After    string `json:"after"`
}

// PlanOpeningLayout contains the installed ordinals of the Plan read.
type PlanOpeningLayout struct {
	Before, Material, After uint16
}

type VerifiedPlanOpenings struct {
	Before, Material, After VerifiedObservationOpening
}

// PlanOpeningOwners identifies the owners in the installed Effect, Plan,
// Effect bracket and checks its exact predecessor chain.
func (v *ObservationOpeningVerifier) PlanOpeningOwners(layout PlanOpeningLayout) ([3]ReceiptOwner, bool) {
	if v == nil || v.trust.Graph == nil || layout.Before == 0 || layout.Before >= layout.Material ||
		layout.Material >= layout.After || int(layout.After) > len(v.trust.Graph.steps) {
		return [3]ReceiptOwner{}, false
	}
	steps := v.trust.Graph.steps
	before, material, after := steps[layout.Before-1], steps[layout.Material-1], steps[layout.After-1]
	owners := [3]ReceiptOwner{before.Verifier.owner, material.Verifier.owner, after.Verifier.owner}
	if owners[0].Role != ReceiptEffectRole || owners[1].Role != ReceiptPlanRole || owners[2] != owners[0] ||
		len(before.Predecessors) != 0 || !slices.Equal(material.Predecessors, []uint16{layout.Before}) ||
		!slices.Equal(after.Predecessors, []uint16{layout.Material}) {
		return [3]ReceiptOwner{}, false
	}
	return owners, true
}

// VerifyPlanOpenings authenticates the installed Effect, Plan, Effect bracket
// against the exact delivery proof. The locally configured selector function
// receives the authenticated target and checked operation and returns digests
// in Before, Material, After order. Owners still perform their live checks.
func (v *ObservationOpeningVerifier) VerifyPlanOpenings(now time.Time, signed PlanOpeningSet,
	metadata workloadgrant.VerifiedSignedMetadata, layout PlanOpeningLayout,
	selectors func(ObservationTarget, GuardReadScope) ([3]string, error)) (VerifiedPlanOpenings, error) {
	owners, ok := v.PlanOpeningOwners(layout)
	if !ok || selectors == nil {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	first, err := v.verifyOpening(now, signed.Before, owners[0], layout.Before)
	if err != nil {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	operation := guardOperationFromMetadata(metadata)
	if !first.bound.matchesOperation(operation) {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	middle, err := v.verifyOpening(now, signed.Material, owners[1], layout.Material)
	if err != nil || !first.bound.sameOpening(middle.bound) {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	last, err := v.verifyOpening(now, signed.After, owners[2], layout.After)
	if err != nil || !first.bound.sameOpening(last.bound) {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	want, err := selectors(first.Target(), operation.GuardReadScope)
	if err != nil || want != ([3]string{first.selector, middle.selector, last.selector}) {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	return VerifiedPlanOpenings{Before: first, Material: middle, After: last}, nil
}

// Digest identifies the ordered installed graph and its exact receipt keys.
func (g *ObservationGraph) Digest() [32]byte {
	return g.digest
}
