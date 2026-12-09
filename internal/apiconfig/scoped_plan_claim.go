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

type scopedObservationPlanConfig struct {
	PeerURI       string `json:"peerUri"`
	OwnerURI      string `json:"ownerUri"`
	PeerKeySHA256 string `json:"peerKeySha256"`
}

func (s scopedObservationSlot) loadPlanClaim() (*apigrpc.ScopedPlanSlot, error) {
	plan := s.Plan
	if plan == nil {
		return nil, nil
	}
	if s.Guard == nil || !ownerhttp.ValidPeerURI(plan.PeerURI) || !ownerhttp.ValidPeerURI(plan.OwnerURI) ||
		plan.PeerURI == s.Guard.Profile.PeerURI || plan.PeerURI == s.Profile.PeerURI ||
		plan.PeerURI == s.Opening.IssuerURI || plan.PeerURI == plan.OwnerURI {
		return nil, errors.New("scoped Plan claim requires its own private peer and receipt owner")
	}
	pin, err := ownerFingerprint(plan.PeerKeySHA256)
	if err != nil || pin == ([sha256.Size]byte{}) {
		return nil, errors.New("scoped Plan claim requires an exact TLS public key pin")
	}
	steps := 0
	for index, step := range s.Opening.Steps {
		if workloadobservation.ReceiptRole(step.Role) != workloadobservation.ReceiptPlanRole {
			continue
		}
		if step.OwnerURI != plan.OwnerURI || len(step.Predecessors) != 1 {
			return nil, errors.New("scoped Plan claim must follow one installed Effect step")
		}
		before := step.Predecessors[0]
		if before <= 0 || before > index ||
			workloadobservation.ReceiptRole(s.Opening.Steps[before-1].Role) != workloadobservation.ReceiptEffectRole {
			return nil, errors.New("scoped Plan claim requires an earlier Effect predecessor")
		}
		steps++
	}
	if steps == 0 {
		return nil, errors.New("scoped Plan owner has no step in the signed graph")
	}
	return &apigrpc.ScopedPlanSlot{PeerURI: plan.PeerURI, OwnerURI: plan.OwnerURI, PeerKeySHA256: pin}, nil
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
