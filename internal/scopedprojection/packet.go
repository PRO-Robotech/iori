// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package scopedprojection serves one signed, read-only Projection leaf.
package scopedprojection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const Path = "/v1/scoped-workload-projection-observation"

const (
	packetVersion        = 1
	maxOpeningBytes      = 20 << 10
	maxDirectPredecessor = 8
	maxRequestBytes      = 320 << 10
	maxResponseBytes     = 128 << 10
	witnessesPerPhase    = 5
	decisionConfirmed    = "confirmed"
	decisionDenied       = "denied"
)

var (
	ErrConfig      = errors.New("invalid scoped workload Projection configuration")
	ErrClaimDenied = errors.New("scoped Projection authorization denied")
	errEvidence    = errors.New("invalid scoped workload Projection evidence")
)

// PhaseOpenings addresses a Plan bracket, its independently checked Profile,
// and a separate physical fence. Profile uses the same Plan closing opening.
type PhaseOpenings struct {
	Plan    workloadobservation.PlanOpeningSet `json:"plan"`
	Profile string                             `json:"profile"`
	Fence   string                             `json:"fence"`
}

type Openings struct {
	Projection string        `json:"projection"`
	Before     PhaseOpenings `json:"before"`
	After      PhaseOpenings `json:"after"`
}

type PhaseLayout struct {
	Plan    workloadobservation.PlanOpeningLayout
	Profile uint16
	Fence   uint16
}

type Layout struct {
	Projection uint16
	Before     PhaseLayout
	After      PhaseLayout
}

type ScopeConfig struct {
	Key      workloadfence.Key
	Layout   Layout
	OwnerURI string
	Vault    vaultkv.Endpoint
	Proofs   *workloadgrant.Verifier
	Openings *workloadobservation.ObservationOpeningVerifier
}

type request struct {
	Version      int                                      `json:"version"`
	Proof        string                                   `json:"proof"`
	Selector     string                                   `json:"selector"`
	Openings     Openings                                 `json:"openings"`
	Predecessors []workloadobservation.ObservationOutcome `json:"predecessors,omitempty"`
}

type response struct {
	Version int                           `json:"version"`
	Claim   walauthority.ObservationClaim `json:"claim"`
	Result  result                        `json:"result"`
	Receipt string                        `json:"receipt"`
}

type result struct {
	Decision   string                                   `json:"decision"`
	MeasuredAt time.Time                                `json:"measured_at"`
	Projection *workloadfederation.WorkloadProjection   `json:"projection,omitempty"`
	Witnesses  []workloadobservation.ObservationOutcome `json:"witnesses,omitempty"`
}

func (r result) digest() (string, error) {
	if r.MeasuredAt.IsZero() {
		return "", errEvidence
	}
	switch r.Decision {
	case decisionDenied:
		if r.Projection != nil || len(r.Witnesses) != 0 {
			return "", errEvidence
		}
	case decisionConfirmed:
		if r.Projection == nil || !r.Projection.Applied.Valid() || r.Projection.Applied != r.Projection.Expected ||
			len(r.Witnesses) != 2*witnessesPerPhase {
			return "", errEvidence
		}
	default:
		return "", errEvidence
	}
	raw, err := canonical(r)
	if err != nil {
		return "", errEvidence
	}
	digest := sha256.Sum256(append([]byte("iori-scoped-projection-result/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func canonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

func (r request) valid() bool {
	if r.Version != packetVersion || r.Proof == "" || len(r.Proof) > workloadgrant.MaxProofBytes ||
		!workloaddelivery.ValidMaterialDigest(r.Selector) || len(r.Predecessors) > maxDirectPredecessor ||
		r.Openings.Projection == "" || len(r.Openings.Projection) > maxOpeningBytes {
		return false
	}
	for _, phase := range []PhaseOpenings{r.Openings.Before, r.Openings.After} {
		for _, opening := range phase.compacts() {
			if opening == "" || len(opening) > maxOpeningBytes {
				return false
			}
		}
	}
	return true
}

func (p PhaseOpenings) compacts() [witnessesPerPhase]string {
	return [witnessesPerPhase]string{p.Plan.Before, p.Plan.Material, p.Plan.After, p.Profile, p.Fence}
}

func (p PhaseLayout) steps() [witnessesPerPhase]uint16 {
	return [witnessesPerPhase]uint16{p.Plan.Before, p.Plan.Material, p.Plan.After, p.Profile, p.Fence}
}

type scope struct {
	ScopeConfig
	owner       workloadobservation.ReceiptOwner
	phaseOwners [2][witnessesPerPhase]workloadobservation.ReceiptOwner
}

func installScope(config ScopeConfig) (scope, error) {
	address := config.Key.Address
	if config.Proofs == nil || config.Openings == nil || !ownerhttp.ValidPeerURI(config.OwnerURI) ||
		config.Vault.AuthMode != vaultkv.AuthProtectedOAuth || config.Vault.Validate() != nil ||
		!jwsv1.ValidID(config.Key.InstallationID) || !jwsv1.ValidID(config.Key.OwnerID) || !jwsv1.ValidID(config.Key.TargetID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return scope{}, ErrConfig
	}
	guardEndpoint := config.Vault
	guardEndpoint.KVMount = config.Proofs.Endpoint().KVMount
	if guardEndpoint != config.Proofs.Endpoint() {
		return scope{}, ErrConfig
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptProjectionRole, Identity: config.OwnerURI}
	if configured, ok := config.Openings.StepOwner(config.Layout.Projection); !ok || configured != owner {
		return scope{}, ErrConfig
	}
	s := scope{ScopeConfig: config, owner: owner}
	seen := map[uint16]bool{config.Layout.Projection: true}
	for index, phase := range []PhaseLayout{config.Layout.Before, config.Layout.After} {
		plan, planOK := config.Openings.PlanOpeningOwners(phase.Plan)
		profile, profileOK := config.Openings.ProfileOpeningOwners(workloadobservation.ProfileOpeningLayout{
			After: phase.Plan.After, Profile: phase.Profile,
		})
		fence, fenceOK := config.Openings.StepOwner(phase.Fence)
		if !planOK || !profileOK || !fenceOK || fence != plan[0] || profile[0] != plan[2] || phase.Fence <= phase.Profile {
			return scope{}, ErrConfig
		}
		s.phaseOwners[index] = [witnessesPerPhase]workloadobservation.ReceiptOwner{plan[0], plan[1], plan[2], profile[1], fence}
		for i, step := range phase.steps() {
			if seen[step] || s.phaseOwners[index][i].Identity == owner.Identity {
				return scope{}, ErrConfig
			}
			seen[step] = true
		}
	}
	if s.phaseOwners[0] != s.phaseOwners[1] {
		return scope{}, ErrConfig
	}
	return s, nil
}

type verifiedRead struct {
	opening    workloadobservation.VerifiedObservationOpening
	metadata   workloadgrant.VerifiedSignedMetadata
	phase      [2][witnessesPerPhase]workloadobservation.VerifiedObservationOpening
	projection workloadfederation.WorkloadProjection
}

func (s scope) verify(now time.Time, packet request) (verifiedRead, error) {
	if !packet.valid() {
		return verifiedRead{}, errEvidence
	}
	metadata, err := s.Proofs.VerifySignedMetadata(now, packet.Proof)
	if err != nil || metadata.Approval().Scope.InstallationID != s.Key.InstallationID ||
		metadata.Approval().Job != (workloadgrant.JobProvenance{}) {
		return verifiedRead{}, errEvidence
	}
	opening, err := s.Openings.Verify(now, packet.Openings.Projection, s.owner, s.Layout.Projection, packet.Selector)
	if err != nil || !opening.BindsGuardOperation(metadata) || opening.VerifyPredecessors(now, packet.Predecessors) != nil {
		return verifiedRead{}, errEvidence
	}
	read := guardRead(metadata)
	want, err := workloadobservation.GuardSelectorDigest(s.Layout.Projection, s.owner, opening.Target(), read)
	if err != nil || packet.Selector != want {
		return verifiedRead{}, errEvidence
	}
	selection, err := scopedeffect.SelectionFor(s.Key, opening.Target())
	if err != nil {
		return verifiedRead{}, errEvidence
	}
	effect, err := selection.Digest()
	if err != nil {
		return verifiedRead{}, errEvidence
	}
	verified := verifiedRead{opening: opening, metadata: metadata, projection: expectedProjection(s.Vault, metadata.Approval())}
	layouts := [2]PhaseLayout{s.Layout.Before, s.Layout.After}
	for index, presents := range []PhaseOpenings{packet.Openings.Before, packet.Openings.After} {
		steps, compacts := layouts[index].steps(), presents.compacts()
		for i, owner := range s.phaseOwners[index] {
			selector := effect
			if owner.Role != workloadobservation.ReceiptEffectRole {
				selector, err = workloadobservation.GuardSelectorDigest(steps[i], owner, opening.Target(), read)
				if err != nil {
					return verifiedRead{}, errEvidence
				}
			}
			step, err := s.Openings.Verify(now, compacts[i], owner, steps[i], selector)
			if err != nil || !step.SameWindow(opening) || !step.BindsGuardOperation(metadata) {
				return verifiedRead{}, errEvidence
			}
			verified.phase[index][i] = step
		}
	}
	return verified, nil
}

func guardRead(metadata workloadgrant.VerifiedSignedMetadata) workloadobservation.GuardReadScope {
	return workloadobservation.GuardReadScope{Approval: metadata.Approval(), Endpoint: metadata.Endpoint(),
		Reference: metadata.Reference(), Keys: metadata.Keys()}
}

func expectedProjection(vault vaultkv.Endpoint, approval workloadgrant.Approval) workloadfederation.WorkloadProjection {
	return workloadfederation.WorkloadProjection{
		Query: workloadfederation.WorkloadProjectionQuery{Scope: approval.Scope, Vault: vault,
			FenceTargetID: approval.FenceTargetID, ProtectedTargetsDigest: approval.ProtectedTargetsDigest,
			FenceInventoryDigest: approval.FenceInventoryDigest, MaterialDigest: approval.Query.MaterialDigest,
			ACLDigest: approval.ACLDigest, VaultAudience: approval.VaultAudience, ServiceAccountID: approval.ServiceAccountID, ClientID: approval.ClientID},
		Expected: approval.Projection, Applied: approval.Projection,
	}
}

func verifyPhase(now time.Time, phase [witnessesPerPhase]workloadobservation.VerifiedObservationOpening,
	outcomes []workloadobservation.ObservationOutcome,
) error {
	if len(outcomes) == 0 || len(outcomes) > len(phase) {
		return errEvidence
	}
	for index, outcome := range outcomes {
		var previous []workloadobservation.ObservationOutcome
		if index > 0 {
			previous = outcomes[index-1 : index]
		}
		step := phase[index]
		if step.VerifyOutcome(now, outcome) != nil || step.VerifyClaim(now, previous, outcome.Claim) != nil {
			return errEvidence
		}
	}
	return nil
}

func (v verifiedRead) verifyWitnesses(measured time.Time, claim walauthority.ObservationClaim,
	outcomes []workloadobservation.ObservationOutcome,
) error {
	if len(outcomes) != 2*witnessesPerPhase || outcomes[0].Claim.ClaimedAt.Before(claim.ClaimedAt) ||
		outcomes[witnessesPerPhase].Claim.ClaimedAt.Before(outcomes[witnessesPerPhase-1].MeasuredAt) {
		return errEvidence
	}
	for i, phase := range v.phase {
		first := i * witnessesPerPhase
		if err := verifyPhase(measured, phase, outcomes[first:first+witnessesPerPhase]); err != nil {
			return err
		}
	}
	return nil
}

func (v verifiedRead) checkResponse(now time.Time, reply response, predecessors []workloadobservation.ObservationOutcome) (
	workloadobservation.ObservationOutcome, error,
) {
	if reply.Version != packetVersion || v.opening.VerifyClaim(now, predecessors, reply.Claim) != nil {
		return workloadobservation.ObservationOutcome{}, errEvidence
	}
	digest, err := reply.Result.digest()
	if err != nil {
		return workloadobservation.ObservationOutcome{}, errEvidence
	}
	if reply.Result.Decision == decisionConfirmed && (*reply.Result.Projection != v.projection ||
		v.verifyWitnesses(reply.Result.MeasuredAt, reply.Claim, reply.Result.Witnesses) != nil) {
		return workloadobservation.ObservationOutcome{}, errEvidence
	}
	outcome := workloadobservation.ObservationOutcome{Claim: reply.Claim, ResultDigest: digest,
		MeasuredAt: reply.Result.MeasuredAt, Receipt: reply.Receipt}
	if v.opening.VerifyOutcome(now, outcome) != nil {
		return workloadobservation.ObservationOutcome{}, errEvidence
	}
	return outcome, nil
}
