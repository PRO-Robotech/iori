// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func loadWorkloadTransitionProofs(installation string, ordinary AssignmentProof,
	transition *AssignmentProof) (*fenceproof.TransitionVerifier, error) {
	if transition == nil {
		return nil, nil
	}
	if ordinary.Audience != transition.Audience {
		return nil, errors.New("workload transition proof audience must match the ordinary barrier audience")
	}
	for _, key := range transition.Keys {
		if slices.ContainsFunc(ordinary.Keys, func(current ProofKey[FenceScope]) bool {
			return (current.Issuer == key.Issuer && current.KeyID == key.KeyID) || current.PublicKey == key.PublicKey
		}) {
			return nil, errors.New("workload transition proofs require dedicated verification keys")
		}
	}
	keys, err := transition.loadKeys()
	if err != nil {
		return nil, err
	}
	return fenceproof.NewTransitionVerifier(installation, transition.Audience, keys)
}
