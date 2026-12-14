// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import "time"

// ProjectionMetadataPlanOpeningLayout identifies the two installed Plan brackets.
func ProjectionMetadataPlanOpeningLayout(before uint16) (PlanOpeningLayout, bool) {
	switch before {
	case 1, ProjectionMetadataTransitionStep + 1:
		return PlanOpeningLayout{Before: before, Material: before + 1, After: before + 2}, true
	default:
		return PlanOpeningLayout{}, false
	}
}

// VerifyProjectionMetadataPlanOpenings checks the three addressed openings and
// the exact predecessor of the opening Effect. The metadata Effect claim checks
// durable acceptance of the ACL result for the second bracket.
func (v *ObservationOpeningVerifier) VerifyProjectionMetadataPlanOpenings(now time.Time, signed PlanOpeningSet,
	openingStep uint16, requestDigest string, predecessors []ObservationOutcome,
	selectors func(PlanOpeningLayout, ObservationTarget) ([3]string, error),
) (VerifiedPlanOpenings, error) {
	layout, valid := ProjectionMetadataPlanOpeningLayout(openingStep)
	if !valid || v == nil || !v.trust.hasPhase(ReceiptProjectionMetadataPhase) || selectors == nil {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	steps := [...]uint16{layout.Before, layout.Material, layout.After}
	compacts := [...]string{signed.Before, signed.Material, signed.After}
	var verified [3]VerifiedObservationOpening
	for i, step := range steps {
		owner, ok := v.ProjectionMetadataStepOwner(step)
		if !ok {
			return VerifiedPlanOpenings{}, ErrObservationOpening
		}
		opening, err := v.verifyOpening(now, compacts[i], ReceiptProjectionMetadataPhase, projectionMetadataOpeningType, owner, step)
		if err != nil || (i != 0 && !opening.SameWindow(verified[0])) {
			return VerifiedPlanOpenings{}, ErrObservationOpening
		}
		verified[i] = opening
	}
	first := verified[0]
	if !first.BindsProjectionMetadata(requestDigest, ProjectionMetadataProofDigest(requestDigest)) ||
		first.VerifyPredecessors(now, predecessors) != nil {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	want, err := selectors(layout, first.Target())
	if err != nil || want != ([3]string{first.selector, verified[1].selector, verified[2].selector}) {
		return VerifiedPlanOpenings{}, ErrObservationOpening
	}
	return VerifiedPlanOpenings{Before: first, Material: verified[1], After: verified[2]}, nil
}
