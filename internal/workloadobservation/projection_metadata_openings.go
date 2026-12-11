// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	projectionMetadataOpeningType = "iori-workload-observation-projection-metadata-opening+jwt"
	projectionMetadataCloseType   = "iori-workload-observation-projection-metadata-close+jwt"

	ProjectionMetadataTransitionStep uint16 = 4
)

// NewProjectionMetadataObservationGraph installs two Effect/Plan/Effect
// brackets separated by a Projection step. Every step after the first depends
// on its immediate predecessor. The roles have distinct identities and keys.
func NewProjectionMetadataObservationGraph(installationID, coordinator string, effect, plan, projection *OwnerReceiptVerifier) (*ObservationGraph, error) {
	if effect == nil || plan == nil || projection == nil ||
		effect.owner.Role != ReceiptEffectRole || plan.owner.Role != ReceiptPlanRole || projection.owner.Role != ReceiptProjectionRole ||
		effect.owner.Identity == plan.owner.Identity || effect.owner.Identity == projection.owner.Identity || plan.owner.Identity == projection.owner.Identity ||
		projection.owner.Identity != coordinator {
		return nil, walauthority.ErrObservationInvalid
	}
	roles := projectionMetadataRoles()
	owners := map[ReceiptRole]*OwnerReceiptVerifier{ReceiptEffectRole: effect, ReceiptPlanRole: plan, ReceiptProjectionRole: projection}
	steps := make([]ObservationStep, len(roles))
	for i, role := range roles {
		steps[i].Verifier = owners[role]
		if i > 0 {
			steps[i].Predecessors = []uint16{uint16(i)}
		}
	}
	return newObservationGraph(installationID, coordinator, ReceiptProjectionMetadataPhase, steps)
}

func projectionMetadataRoles() [7]ReceiptRole {
	return [...]ReceiptRole{ReceiptEffectRole, ReceiptPlanRole, ReceiptEffectRole, ReceiptProjectionRole,
		ReceiptEffectRole, ReceiptPlanRole, ReceiptEffectRole}
}

func projectionMetadataRoleAt(step uint16, role ReceiptRole) bool {
	roles := projectionMetadataRoles()
	return step > 0 && int(step) <= len(roles) && roles[step-1] == role
}

func projectionMetadataAcceptedSteps() []uint16 {
	var accepted []uint16
	for i, role := range projectionMetadataRoles() {
		if role != ReceiptPlanRole {
			accepted = append(accepted, uint16(i+1))
		}
	}
	return accepted
}

type observationAcceptedPredecessorJournal interface {
	ClaimAfterAcceptance(context.Context, walauthority.ObservationWindow, uint16, [sha256.Size]byte,
		[]walauthority.ObservationClaim) (walauthority.ObservationClaim, error)
}

var _ observationAcceptedPredecessorJournal = (*walauthority.EtcdObservationJournal)(nil)

type observationAcceptedResultJournal interface {
	ClaimAfterAcceptedObservationResult(context.Context, walauthority.ObservationWindow, uint16, [sha256.Size]byte,
		walauthority.ObservationClaim, [sha256.Size]byte) (walauthority.ObservationClaim, error)
}

func projectionMetadataRequiresAcceptedPredecessor(step uint16) bool {
	// Plan steps 2 and 6 depend on accepted opening Effect. Projection
	// depends on accepted closing Effect. The second bracket requires the
	// exact accepted Projection result. Closing Effect depends on a signed Plan.
	roles := projectionMetadataRoles()
	return step > 1 && int(step) <= len(roles) && roles[step-2] != ReceiptPlanRole
}

func NewProjectionMetadataOwnerReceiptSigner(owner ReceiptOwner, kid string, key ed25519.PrivateKey) (*OwnerReceiptSigner, error) {
	if owner.Role != ReceiptEffectRole && owner.Role != ReceiptPlanRole && owner.Role != ReceiptProjectionRole {
		return nil, ErrOwnerReceiptKey
	}
	return newOwnerReceiptSigner(ReceiptProjectionMetadataPhase, owner, kid, key)
}

func NewProjectionMetadataOwnerReceiptVerifier(owner ReceiptOwner, kid string, key ed25519.PublicKey) (*OwnerReceiptVerifier, error) {
	if owner.Role != ReceiptEffectRole && owner.Role != ReceiptPlanRole && owner.Role != ReceiptProjectionRole {
		return nil, ErrOwnerReceiptKey
	}
	return newOwnerReceiptVerifier(ReceiptProjectionMetadataPhase, owner, kid, key)
}

func NewProjectionMetadataOpeningSigner(trust ObservationOpeningTrust, key ed25519.PrivateKey) (*ObservationOpeningSigner, error) {
	return newObservationOpeningSigner(ReceiptProjectionMetadataPhase, trust, key)
}

func NewProjectionMetadataOpeningVerifier(trust ObservationOpeningTrust, key ed25519.PublicKey) (*ObservationOpeningVerifier, error) {
	return newObservationOpeningVerifier(ReceiptProjectionMetadataPhase, trust, key)
}

type ProjectionMetadataOpenings struct {
	Openings    []string `json:"openings"`
	CloseHandle string   `json:"closeHandle"`
}

// SignProjectionMetadataOpenings signs the bound journal window for the fixed
// metadata graph. The coordinator authenticates the opening attempt, anchors
// the target through an ordinary read and reserves the journal window first.
func (s *ObservationOpeningSigner) SignProjectionMetadataOpenings(now time.Time, bound BoundObservation) (ProjectionMetadataOpenings, error) {
	if s == nil || !s.trust.hasPhase(ReceiptProjectionMetadataPhase) || s.trust.Issuer == s.trust.Graph.coordinator {
		return ProjectionMetadataOpenings{}, ErrObservationOpening
	}
	graph := s.trust.Graph
	steps := make([]string, len(graph.steps))
	for i := range steps {
		compact, err := s.signStepOpening(now, bound, projectionMetadataOpeningType, uint16(i+1))
		if err != nil {
			return ProjectionMetadataOpenings{}, err
		}
		steps[i] = compact
	}
	closeHandle, err := s.signBoundOpening(now, bound, projectionMetadataCloseType, graph.coordinator, "", 0)
	if err != nil {
		return ProjectionMetadataOpenings{}, err
	}
	return ProjectionMetadataOpenings{Openings: steps, CloseHandle: closeHandle}, nil
}

func (v *ObservationOpeningVerifier) verifyProjectionMetadataClose(now time.Time, handle string) (BoundObservation, error) {
	return v.verifyClose(now, handle, ReceiptProjectionMetadataPhase, projectionMetadataCloseType)
}

type VerifiedProjectionMetadataOpenings struct {
	bound BoundObservation
	steps []VerifiedObservationOpening
}

func (o VerifiedProjectionMetadataOpenings) Deadline() time.Time { return o.bound.window.Deadline }

func (o VerifiedProjectionMetadataOpenings) Target() ObservationTarget { return o.bound.Target() }

func (o VerifiedProjectionMetadataOpenings) Step(step uint16) (VerifiedObservationOpening, bool) {
	if step == 0 || int(step) > len(o.steps) {
		return VerifiedObservationOpening{}, false
	}
	return o.steps[step-1], true
}

func (o VerifiedProjectionMetadataOpenings) VerifyOutcomes(now time.Time, outcomes []ObservationOutcome) error {
	_, _, err := o.bound.verifySeal(now, outcomes)
	return err
}

// VerifyProjectionMetadataOpenings checks the entire bundle against the local
// request and private ingress proof digests. It cannot verify a Guard bundle.
func (v *ObservationOpeningVerifier) VerifyProjectionMetadataOpenings(now time.Time, signed ProjectionMetadataOpenings,
	requestDigest, proofDigest string) (VerifiedProjectionMetadataOpenings, error) {
	if v == nil || !v.trust.hasPhase(ReceiptProjectionMetadataPhase) || len(signed.Openings) != len(v.trust.Graph.steps) {
		return VerifiedProjectionMetadataOpenings{}, ErrObservationOpening
	}
	bound, err := v.verifyProjectionMetadataClose(now, signed.CloseHandle)
	if err != nil {
		return VerifiedProjectionMetadataOpenings{}, err
	}
	if !bound.matchesProjectionMetadata(requestDigest, proofDigest) {
		return VerifiedProjectionMetadataOpenings{}, ErrObservationOpening
	}
	steps := make([]VerifiedObservationOpening, len(signed.Openings))
	for i, compact := range signed.Openings {
		owner := v.trust.Graph.steps[i].Verifier.owner
		step, err := v.VerifyProjectionMetadata(now, compact, owner, uint16(i+1), bound.prepared.selectors[i])
		if err != nil || !bound.sameOpening(step.bound) {
			return VerifiedProjectionMetadataOpenings{}, ErrObservationOpening
		}
		steps[i] = step
	}
	return VerifiedProjectionMetadataOpenings{bound: bound, steps: steps}, nil
}

func (v *ObservationOpeningVerifier) ProjectionMetadataStepOwner(step uint16) (ReceiptOwner, bool) {
	return v.stepOwner(ReceiptProjectionMetadataPhase, step)
}

// VerifyProjectionMetadata authenticates the addressed opening using the
// independently installed owner, ordinal and selector for this metadata read.
func (v *ObservationOpeningVerifier) VerifyProjectionMetadata(now time.Time, signed string, owner ReceiptOwner,
	step uint16, selector string) (VerifiedObservationOpening, error) {
	return v.verifyStep(now, signed, ReceiptProjectionMetadataPhase, projectionMetadataOpeningType, owner, step, selector)
}

func (b BoundObservation) matchesProjectionMetadata(requestDigest, proofDigest string) bool {
	graph, scope := b.prepared.graph, b.prepared.scope
	return graph != nil && graph.phase == ReceiptProjectionMetadataPhase &&
		scope.RequestDigest == requestDigest && scope.ProofDigest == proofDigest &&
		b.window.Partition == guardQuotaPartition(graph.installationID, scope.Target.Scope.Address, scope.Target.ControllerID)
}

func (b BoundObservation) projectionMetadataTransitionOutcome(now time.Time, outcomes []ObservationOutcome) (
	walauthority.ObservationClaim, [sha256.Size]byte, error) {
	if !b.prepared.live(now) || b.prepared.graph.phase != ReceiptProjectionMetadataPhase {
		return walauthority.ObservationClaim{}, [sha256.Size]byte{}, walauthority.ErrObservationInvalid
	}
	indexed, ok := b.indexOutcomes(outcomes)
	if !ok {
		return walauthority.ObservationClaim{}, [sha256.Size]byte{}, walauthority.ErrObservationInvalid
	}
	outcome := indexed[ProjectionMetadataTransitionStep]
	digest, ok := b.verifyOutcome(now, outcome)
	if !ok {
		return walauthority.ObservationClaim{}, [sha256.Size]byte{}, walauthority.ErrObservationInvalid
	}
	return outcome.Claim, digest, nil
}

// BindsProjectionMetadata compares the exact metadata request and authorized
// private ingress proof against the authenticated opening.
func (o VerifiedObservationOpening) BindsProjectionMetadata(requestDigest, proofDigest string) bool {
	return o.step != 0 && o.bound.matchesProjectionMetadata(requestDigest, proofDigest)
}

func (s *ObservationOpeningSigner) ClaimAndSignProjectionMetadata(ctx context.Context, journal ObservationClaimJournal, now time.Time,
	opening VerifiedObservationOpening, predecessors []ObservationOutcome) (ReservedObservationStep, string, error) {
	return s.claimAndSign(ctx, journal, now, ReceiptProjectionMetadataPhase, projectionMetadataReservationType, opening, predecessors)
}

func (v *ObservationOpeningVerifier) VerifyProjectionMetadataReservation(now time.Time, signed string,
	opening VerifiedObservationOpening) (ReservedObservationStep, error) {
	return v.verifyReservation(now, ReceiptProjectionMetadataPhase, projectionMetadataReservationType, signed, opening)
}

func (v *ObservationOpeningVerifier) MatchesProjectionMetadataReceiptSigner(step uint16, signer *OwnerReceiptSigner) bool {
	return v.matchesReceiptSigner(ReceiptProjectionMetadataPhase, step, signer)
}
