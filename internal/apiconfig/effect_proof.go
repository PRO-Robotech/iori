// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"slices"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func loadEffectProofTrust(proofs AssignmentProof, signing effectSigner, scope FenceScope, name string) (*fenceproof.Verifier, *fenceproof.Signer, error) {
	verifier, err := proofs.load()
	if err != nil {
		return nil, nil, err
	}
	private, err := loadEffectProofKey(proofs, signing, scope, name)
	if err != nil {
		return nil, nil, err
	}
	defer clear(private)
	signer, err := fenceproof.NewSigner(proofs.Audience, signing.Issuer, signing.KeyID, private, []fenceproof.Scope{fenceproof.Scope(scope)})
	return verifier, signer, err
}

func loadEffectProofKey(proofs AssignmentProof, signing effectSigner, scope FenceScope, name string) (ed25519.PrivateKey, error) {
	private, err := loadEd25519SigningKey(signing.SeedFile, scope.Kind == "workloads")
	if err != nil {
		return nil, fmt.Errorf("could not load the dedicated %s fence Ed25519 signing key", name)
	}
	matched := slices.ContainsFunc(proofs.Keys, func(key ProofKey[FenceScope]) bool {
		public, err := decodeProofKey(key.PublicKey)
		return err == nil && key.Issuer == signing.Issuer && key.KeyID == signing.KeyID &&
			bytes.Equal(public, private.Public().(ed25519.PublicKey)) && slices.Contains(key.Scopes, scope)
	})
	if !matched {
		clear(private)
		return nil, fmt.Errorf("%s fence signer does not match its installed verification key", name)
	}
	return private, nil
}
