// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedObservationMetadataConfig struct {
	PeerURI       string `json:"peerUri"`
	OwnerURI      string `json:"ownerUri"`
	PeerKeySHA256 string `json:"peerKeySha256"`
}

func (s scopedObservationSlot) loadPlanClaim() (*apigrpc.ScopedMetadataSlot, error) {
	return s.loadMetadataClaim(s.Plan, workloadobservation.ReceiptPlanRole)
}

func (s scopedObservationSlot) loadProfileClaim() (*apigrpc.ScopedMetadataSlot, error) {
	return s.loadMetadataClaim(s.ProfileClaim, workloadobservation.ReceiptProfileRole)
}

func (s scopedObservationSlot) loadMetadataClaim(claim *scopedObservationMetadataConfig, role workloadobservation.ReceiptRole,
) (*apigrpc.ScopedMetadataSlot, error) {
	if claim == nil {
		return nil, nil
	}
	if s.Guard == nil || !ownerhttp.ValidPeerURI(claim.PeerURI) || !ownerhttp.ValidPeerURI(claim.OwnerURI) ||
		claim.PeerURI == s.Guard.Profile.PeerURI || claim.PeerURI == s.Profile.PeerURI ||
		claim.PeerURI == s.Opening.IssuerURI || claim.PeerURI == claim.OwnerURI {
		return nil, errors.New("scoped metadata claim requires its own private peer and receipt owner")
	}
	pin, err := ownerFingerprint(claim.PeerKeySHA256)
	if err != nil || pin == ([sha256.Size]byte{}) {
		return nil, errors.New("scoped metadata claim requires an exact TLS public key pin")
	}
	if role == workloadobservation.ReceiptProfileRole &&
		(s.Plan == nil || s.Plan.PeerURI == claim.PeerURI || s.Plan.PeerKeySHA256 == claim.PeerKeySHA256 ||
			s.Plan.OwnerURI == claim.OwnerURI) {
		return nil, errors.New("scoped Profile claim requires a separate Plan peer and TLS key")
	}
	steps := 0
	for index, step := range s.Opening.Steps {
		if workloadobservation.ReceiptRole(step.Role) != role {
			continue
		}
		if step.OwnerURI != claim.OwnerURI || len(step.Predecessors) != 1 {
			return nil, errors.New("scoped metadata claim must follow one installed Effect step")
		}
		before := step.Predecessors[0]
		if before <= 0 || before > index ||
			workloadobservation.ReceiptRole(s.Opening.Steps[before-1].Role) != workloadobservation.ReceiptEffectRole {
			return nil, errors.New("scoped metadata claim requires an earlier Effect predecessor")
		}
		if role == workloadobservation.ReceiptProfileRole &&
			(s.Opening.Steps[before-1].OwnerURI == claim.OwnerURI || !s.hasClosingPlanEffect(before)) {
			return nil, errors.New("scoped Profile claim requires the Effect step that closed its Plan read")
		}
		steps++
	}
	if steps == 0 {
		return nil, errors.New("scoped metadata owner has no step in the signed graph")
	}
	return &apigrpc.ScopedMetadataSlot{PeerURI: claim.PeerURI, OwnerURI: claim.OwnerURI, PeerKeySHA256: pin}, nil
}

func (s scopedObservationSlot) hasClosingPlanEffect(after int) bool {
	steps := s.Opening.Steps
	closing := steps[after-1]
	if len(closing.Predecessors) != 1 {
		return false
	}
	material := closing.Predecessors[0]
	if material <= 0 || material >= after {
		return false
	}
	plan := steps[material-1]
	if workloadobservation.ReceiptRole(plan.Role) != workloadobservation.ReceiptPlanRole ||
		plan.OwnerURI != s.Plan.OwnerURI || len(plan.Predecessors) != 1 {
		return false
	}
	before := plan.Predecessors[0]
	if before <= 0 || before >= material {
		return false
	}
	opening := steps[before-1]
	return opening.Role == closing.Role && opening.OwnerURI == closing.OwnerURI &&
		opening.KeyID == closing.KeyID && opening.PublicKey == closing.PublicKey && len(opening.Predecessors) == 0
}

func scopedObservationSigningSPKI(encoded string) ([sha256.Size]byte, bool) {
	key, err := decodeProofKey(encoded)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(spki), true
}
