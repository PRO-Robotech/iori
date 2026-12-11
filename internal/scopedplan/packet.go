// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const Path = "/v1/scoped-workload-plan-observation"

const (
	packetVersion     = 1
	maxRequestBytes   = workloadgrant.MaxProofBytes + 3*(32<<10) + 1024
	maxResponseBytes  = (4 << 20) + (128 << 10) // Native Plan value plus signed observations.
	confirmed         = "confirmed"
	missingOrMismatch = "missing_or_mismatch"
)

var (
	ErrConfig   = errors.New("invalid scoped workload Plan configuration")
	errEvidence = errors.New("invalid scoped workload Plan evidence")
)

type request struct {
	Version  int                                `json:"version"`
	Proof    string                             `json:"proof"`
	Openings workloadobservation.PlanOpeningSet `json:"openings"`
}

func (r request) valid() bool {
	return r.Version == packetVersion && r.Proof != "" && len(r.Proof) <= workloadgrant.MaxProofBytes &&
		r.Openings.Before != "" && r.Openings.Material != "" && r.Openings.After != ""
}

type response struct {
	Version  int                                  `json:"version"`
	Status   string                               `json:"status"`
	Snapshot *effectreadback.ApprovedWorkloadPlan `json:"snapshot,omitempty"`
	Evidence *planEvidence                        `json:"evidence,omitempty"`
}

type planEvidence struct {
	Before   fenceEvidence                          `json:"before"`
	Material workloadobservation.ObservationOutcome `json:"material"`
	After    fenceEvidence                          `json:"after"`
}

type fenceEvidence struct {
	Result  scopedeffect.Result                    `json:"result"`
	Outcome workloadobservation.ObservationOutcome `json:"outcome"`
}

// Native Plan data includes exact int64 versions. Re-encode the closed Go
// structs without transforming plan JSON through floating-point numbers.
func decodePacket[T any](raw []byte, output *T) bool {
	if json.Unmarshal(raw, output) != nil {
		return false
	}
	encoded, err := json.Marshal(output)
	return err == nil && bytes.Equal(encoded, raw)
}

type planScope struct {
	key      workloadfence.Key
	layout   workloadobservation.PlanOpeningLayout
	owner    workloadobservation.ReceiptOwner
	proofs   *workloadgrant.Verifier
	openings *workloadobservation.ObservationOpeningVerifier
}

func newPlanScope(key workloadfence.Key, layout workloadobservation.PlanOpeningLayout, ownerURI string,
	proofs *workloadgrant.Verifier, openings *workloadobservation.ObservationOpeningVerifier,
) (planScope, error) {
	if proofs == nil || openings == nil || !ownerhttp.ValidPeerURI(ownerURI) || !validPlanKey(key) {
		return planScope{}, ErrConfig
	}
	owners, ok := openings.PlanOpeningOwners(layout)
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: ownerURI}
	if !ok || owners[1] != owner || owners[0] != owners[2] {
		return planScope{}, ErrConfig
	}
	return planScope{key: key, layout: layout, owner: owner, proofs: proofs, openings: openings}, nil
}

func validPlanKey(key workloadfence.Key) bool {
	address := key.Address
	return jwsv1.ValidID(key.InstallationID) && jwsv1.ValidID(key.OwnerID) && jwsv1.ValidID(key.TargetID) &&
		jwsv1.ValidID(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID)
}

type planRead struct {
	version      int
	layout       workloadobservation.PlanOpeningLayout
	openings     workloadobservation.VerifiedPlanOpenings
	selection    effectreadback.WorkloadProfileQuery
	fence        scopedeffect.Selection
	inventory    string
	matchPlan    func(*effectreadback.WorkloadPlan) bool
	predecessors []workloadobservation.ObservationOutcome
}

func planSelection(key workloadfence.Key, target workloadobservation.ObservationTarget) effectreadback.WorkloadProfileQuery {
	return effectreadback.WorkloadProfileQuery{InstallationID: key.InstallationID, Scope: target.Scope,
		Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}, ComponentID: target.ComponentID, ProfileID: target.ProfileID}
}

func (r planRead) checkClaim(now time.Time, opening workloadobservation.VerifiedObservationOpening,
	predecessors []workloadobservation.ObservationOutcome, claim walauthority.ObservationClaim,
) error {
	if r.version == projectionMetadataPacketVersion {
		return opening.VerifyClaim(now, predecessors, claim)
	}
	return nil
}

func (s planScope) verify(now time.Time, packet request) (planRead, error) {
	return s.verifyLayouts(now, packet, []workloadobservation.PlanOpeningLayout{s.layout})
}

func (s planScope) verifyLayouts(now time.Time, packet request, layouts []workloadobservation.PlanOpeningLayout) (planRead, error) {
	if !packet.valid() {
		return planRead{}, errEvidence
	}
	metadata, err := s.proofs.VerifySignedMetadata(now, packet.Proof)
	if err != nil || metadata.Approval().Scope.InstallationID != s.key.InstallationID {
		return planRead{}, errEvidence
	}
	layout, openings, err := s.openings.VerifyPlanOpeningLayouts(now, packet.Openings, metadata, layouts,
		func(layout workloadobservation.PlanOpeningLayout, target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope) ([3]string, error) {
			scope := s
			scope.layout = layout
			return scope.selectors(target, read)
		})
	if err != nil {
		return planRead{}, errEvidence
	}
	target := openings.Material.Target()
	fence, err := scopedeffect.SelectionFor(s.key, target)
	if err != nil {
		return planRead{}, errEvidence
	}
	approval := metadata.Approval()
	selection := planSelection(s.key, target)
	return planRead{
		version: packetVersion, layout: layout, openings: openings, fence: fence, selection: selection, inventory: approval.FenceInventoryDigest,
		matchPlan: func(plan *effectreadback.WorkloadPlan) bool { return matchesGuardPlan(selection, approval, plan) },
	}, nil
}

func (s planScope) selectors(target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope) ([3]string, error) {
	fence, err := scopedeffect.SelectionFor(s.key, target)
	if err != nil {
		return [3]string{}, err
	}
	effect, err := fence.Digest()
	if err != nil {
		return [3]string{}, err
	}
	material, err := workloadobservation.GuardSelectorDigest(s.layout.Material, s.owner, target, read)
	if err != nil {
		return [3]string{}, err
	}
	return [3]string{effect, material, effect}, nil
}

func matchesGuardPlan(selection effectreadback.WorkloadProfileQuery, approval workloadgrant.Approval, plan *effectreadback.WorkloadPlan) bool {
	return plan != nil && plan.Scope == selection.Scope && plan.Target == selection.Target &&
		plan.ComponentID == selection.ComponentID && plan.ClusterID == approval.Scope.ClusterID &&
		plan.NamespaceUID == approval.Scope.NamespaceUID && plan.ServiceAccountUID == approval.Scope.ServiceAccountUID &&
		plan.ProfileID == approval.Scope.ProfileID && plan.ProfileDigest == approval.Scope.ProfileDigest &&
		plan.LaunchPlanDigest == approval.Scope.LaunchPlanDigest && plan.ACLDigest == approval.ACLDigest &&
		plan.VaultAudience == approval.VaultAudience && plan.DirectDelivery != nil &&
		plan.DirectDelivery.FederationTokenAudience != "" && plan.DirectDelivery.SubjectTokenAudience == approval.ProfileTokenAudience &&
		plan.DirectDelivery.MaterialDigest == approval.Query.MaterialDigest
}

func materialDigest(material effectreadback.WorkloadPlanMaterialObservation) (string, error) {
	// The native SnapshotID binds the complete canonical approval. ReadAt and
	// the live material decision bind the remainder of this observation.
	raw, err := json.Marshal(material)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte("iori-scoped-plan-material-result/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func checkFence(now time.Time, opening workloadobservation.VerifiedObservationOpening, selection scopedeffect.Selection,
	evidence fenceEvidence,
) (effectreadback.WorkloadFenceObservation, error) {
	result, outcome := evidence.Result, evidence.Outcome
	digest, err := result.Digest()
	if err != nil || result.Selection != selection || outcome.ResultDigest != digest ||
		!outcome.MeasuredAt.Equal(result.MeasuredAt) || result.ReadAt.After(now) ||
		opening.VerifyOutcome(now, outcome) != nil {
		return effectreadback.WorkloadFenceObservation{}, errEvidence
	}
	return effectreadback.WorkloadFenceObservation{InventoryDigest: result.InventoryDigest, SnapshotID: result.SnapshotID,
		MeasuredAt: result.MeasuredAt, ReadAt: result.ReadAt}, nil
}
