// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func loadTransitionEffectSigner(installation string, proofs AssignmentProof, ordinary effectSigner,
	signing *effectSigner, scope FenceScope, credentials ...string) (*fenceproof.TransitionSigner, error) {
	if signing == nil {
		return nil, nil
	}
	if !validMaterialPath(signing.SeedFile) || signing.SeedFile == ordinary.SeedFile ||
		slices.Contains(credentials, signing.SeedFile) {
		return nil, errors.New("trusted-build transition signer requires a separate Ed25519 seed file")
	}
	seed, err := readMaterial(signing.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("could not load the dedicated trusted-build transition Ed25519 seed")
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	for _, key := range proofs.Keys {
		pinned, err := decodeProofKey(key.PublicKey)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(pinned, public) || (key.Issuer == signing.Issuer && key.KeyID == signing.KeyID) {
			return nil, errors.New("trusted-build transition signer must use a key distinct from ordinary fence keys")
		}
	}
	return fenceproof.NewTransitionSigner(installation, proofs.Audience, signing.Issuer, signing.KeyID, private,
		[]fenceproof.Scope{fenceproof.Scope(scope)})
}
