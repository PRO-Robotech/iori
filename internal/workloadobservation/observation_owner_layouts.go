// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// MaxObservationOwnerLayouts bounds the initial Deployment read and the four
// inner reads from its two Projection calls.
const MaxObservationOwnerLayouts = 5

// VerifyPlanOpeningLayouts authenticates the Material ordinal once, then
// verifies that entire opening bracket against an enrollment for this caller.
func (v *ObservationOpeningVerifier) VerifyPlanOpeningLayouts(now time.Time, signed PlanOpeningSet,
	metadata workloadgrant.VerifiedSignedMetadata, layouts []PlanOpeningLayout,
	selectors func(PlanOpeningLayout, ObservationTarget, GuardReadScope) ([3]string, error),
) (PlanOpeningLayout, VerifiedPlanOpenings, error) {
	if v == nil || !v.trust.hasPhase(ReceiptGuardPhase) || len(layouts) == 0 || len(layouts) > MaxObservationOwnerLayouts || selectors == nil {
		return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
	}
	claims, ok := v.verifyOpeningSignature(signed.Material, observationOpeningType)
	if !ok || claims.Step == 0 {
		return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
	}
	var layout PlanOpeningLayout
	for _, candidate := range layouts {
		if candidate.Material == claims.Step {
			if layout.Material != 0 {
				return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
			}
			layout = candidate
		}
	}
	owners, ok := v.PlanOpeningOwners(layout)
	if !ok {
		return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
	}
	middle, err := v.bindSignedOpening(now, signed.Material, claims, owners[1], layout.Material)
	operation := guardOperationFromMetadata(metadata)
	if err != nil || !middle.bound.matchesOperation(operation) {
		return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
	}
	first, err := v.verifyOpening(now, signed.Before, ReceiptGuardPhase, observationOpeningType, owners[0], layout.Before)
	if err != nil || !middle.bound.sameOpening(first.bound) {
		return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
	}
	last, err := v.verifyOpening(now, signed.After, ReceiptGuardPhase, observationOpeningType, owners[2], layout.After)
	if err != nil || !middle.bound.sameOpening(last.bound) {
		return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
	}
	want, err := selectors(layout, middle.Target(), operation.GuardReadScope)
	if err != nil || want != ([3]string{first.selector, middle.selector, last.selector}) {
		return PlanOpeningLayout{}, VerifiedPlanOpenings{}, ErrObservationOpening
	}
	return layout, VerifiedPlanOpenings{Before: first, Material: middle, After: last}, nil
}

// VerifyProfileOpeningLayouts authenticates the Profile ordinal once, then
// verifies its exact same-window closing Effect opening against the enrollment.
func (v *ObservationOpeningVerifier) VerifyProfileOpeningLayouts(now time.Time, signed ProfileOpeningSet,
	metadata workloadgrant.VerifiedSignedMetadata, layouts []ProfileOpeningLayout,
	selectors func(ProfileOpeningLayout, ObservationTarget, GuardReadScope) ([2]string, error),
) (ProfileOpeningLayout, VerifiedProfileOpenings, error) {
	if v == nil || !v.trust.hasPhase(ReceiptGuardPhase) || len(layouts) == 0 || len(layouts) > MaxObservationOwnerLayouts || selectors == nil {
		return ProfileOpeningLayout{}, VerifiedProfileOpenings{}, ErrObservationOpening
	}
	claims, ok := v.verifyOpeningSignature(signed.Profile, observationOpeningType)
	if !ok || claims.Step == 0 {
		return ProfileOpeningLayout{}, VerifiedProfileOpenings{}, ErrObservationOpening
	}
	var layout ProfileOpeningLayout
	for _, candidate := range layouts {
		if candidate.Profile == claims.Step {
			if layout.Profile != 0 {
				return ProfileOpeningLayout{}, VerifiedProfileOpenings{}, ErrObservationOpening
			}
			layout = candidate
		}
	}
	owners, ok := v.ProfileOpeningOwners(layout)
	if !ok {
		return ProfileOpeningLayout{}, VerifiedProfileOpenings{}, ErrObservationOpening
	}
	profile, err := v.bindSignedOpening(now, signed.Profile, claims, owners[1], layout.Profile)
	operation := guardOperationFromMetadata(metadata)
	if err != nil || !profile.bound.matchesOperation(operation) {
		return ProfileOpeningLayout{}, VerifiedProfileOpenings{}, ErrObservationOpening
	}
	after, err := v.verifyOpening(now, signed.After, ReceiptGuardPhase, observationOpeningType, owners[0], layout.After)
	if err != nil || !profile.bound.sameOpening(after.bound) {
		return ProfileOpeningLayout{}, VerifiedProfileOpenings{}, ErrObservationOpening
	}
	want, err := selectors(layout, profile.Target(), operation.GuardReadScope)
	if err != nil || want != ([2]string{after.selector, profile.selector}) {
		return ProfileOpeningLayout{}, VerifiedProfileOpenings{}, ErrObservationOpening
	}
	return layout, VerifiedProfileOpenings{After: after, Profile: profile}, nil
}
