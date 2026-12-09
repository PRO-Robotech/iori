// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// ProfileOpeningSet carries the closing Effect and Profile step openings.
type ProfileOpeningSet struct {
	After   string `json:"after"`
	Profile string `json:"profile"`
}

type ProfileOpeningLayout struct {
	After, Profile uint16
}

type VerifiedProfileOpenings struct {
	After, Profile VerifiedObservationOpening
}

// ProfileOpeningOwners verifies that Profile depends on the closing Effect
// step of an installed Plan bracket.
func (v *ObservationOpeningVerifier) ProfileOpeningOwners(layout ProfileOpeningLayout) ([2]ReceiptOwner, bool) {
	if v == nil || v.trust.Graph == nil || layout.After < 3 || layout.After >= layout.Profile ||
		int(layout.Profile) > len(v.trust.Graph.steps) {
		return [2]ReceiptOwner{}, false
	}
	steps := v.trust.Graph.steps
	after, profile := steps[layout.After-1], steps[layout.Profile-1]
	owner := profile.Verifier.owner
	if owner.Role != ReceiptProfileRole || !slices.Equal(profile.Predecessors, []uint16{layout.After}) ||
		len(after.Predecessors) != 1 {
		return [2]ReceiptOwner{}, false
	}
	material := after.Predecessors[0]
	before := steps[material-1].Predecessors
	if len(before) != 1 {
		return [2]ReceiptOwner{}, false
	}
	plan, ok := v.PlanOpeningOwners(PlanOpeningLayout{Before: before[0], Material: material, After: layout.After})
	if !ok || owner.Identity == plan[0].Identity || owner.Identity == plan[1].Identity {
		return [2]ReceiptOwner{}, false
	}
	return [2]ReceiptOwner{plan[2], owner}, true
}

// VerifyProfileOpenings verifies both step openings against the original
// signed operation and independently derived selectors.
func (v *ObservationOpeningVerifier) VerifyProfileOpenings(now time.Time, signed ProfileOpeningSet,
	metadata workloadgrant.VerifiedSignedMetadata, layout ProfileOpeningLayout,
	selectors func(ObservationTarget, GuardReadScope) ([2]string, error),
) (VerifiedProfileOpenings, error) {
	owners, ok := v.ProfileOpeningOwners(layout)
	if !ok || selectors == nil {
		return VerifiedProfileOpenings{}, ErrObservationOpening
	}
	after, err := v.verifyOpening(now, signed.After, owners[0], layout.After)
	if err != nil {
		return VerifiedProfileOpenings{}, ErrObservationOpening
	}
	operation := guardOperationFromMetadata(metadata)
	if !after.bound.matchesOperation(operation) {
		return VerifiedProfileOpenings{}, ErrObservationOpening
	}
	profile, err := v.verifyOpening(now, signed.Profile, owners[1], layout.Profile)
	if err != nil || !after.bound.sameOpening(profile.bound) {
		return VerifiedProfileOpenings{}, ErrObservationOpening
	}
	want, err := selectors(profile.Target(), operation.GuardReadScope)
	if err != nil || want != ([2]string{after.selector, profile.selector}) {
		return VerifiedProfileOpenings{}, ErrObservationOpening
	}
	return VerifiedProfileOpenings{After: after, Profile: profile}, nil
}

// VerifyClaim verifies the authenticated closing Effect outcome and the
// Profile claim's direct dependency on its exact signed result.
func (o VerifiedProfileOpenings) VerifyClaim(now time.Time, after ObservationOutcome, claim walauthority.ObservationClaim) error {
	profile := o.Profile
	bound := profile.bound
	if o.After.step == 0 || o.After.step != after.Claim.Step || o.After.owner.Role != ReceiptEffectRole ||
		profile.step <= o.After.step || profile.step != claim.Step || profile.owner.Role != ReceiptProfileRole ||
		!bound.prepared.live(now) || !bound.sameOpening(o.After.bound) ||
		!slices.Equal(bound.prepared.graph.steps[profile.step-1].Predecessors, []uint16{o.After.step}) ||
		!jwsv1.ValidJTI(claim.Nonce.String()) || claim.ClaimedAt.Before(after.MeasuredAt) || claim.ClaimedAt.After(now) {
		return ErrObservationReservation
	}
	digest, ok := bound.verifyOutcome(now, after)
	if !ok {
		return ErrObservationReservation
	}
	digests := make([][sha256.Size]byte, bound.window.Steps+1)
	digests[o.After.step] = digest
	if claim.Binding != bound.stepBinding(profile.step, digests) {
		return ErrObservationReservation
	}
	return nil
}

// MatchesReceiptSigner checks whether the signer holds the configured key and
// identity of the addressed graph step.
func (v *ObservationOpeningVerifier) MatchesReceiptSigner(step uint16, signer *OwnerReceiptSigner) bool {
	if v == nil || v.trust.Graph == nil || step == 0 || int(step) > len(v.trust.Graph.steps) ||
		signer == nil || len(signer.key) != ed25519.PrivateKeySize {
		return false
	}
	verifier := v.trust.Graph.steps[step-1].Verifier
	return verifier.owner == signer.owner && verifier.kid == signer.kid && verifier.key.Equal(signer.key.Public())
}
