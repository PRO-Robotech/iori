// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

// GuardSelectorDigest binds a metadata read to its installed owner, graph
// position, target and exact request. Effect uses its own physical selector.
func GuardSelectorDigest(step uint16, owner ReceiptOwner, target ObservationTarget, read GuardReadScope) (string, error) {
	if step == 0 || step > walauthority.MaxObservationSteps || !owner.valid() || owner.Role == ReceiptEffectRole {
		return "", walauthority.ErrObservationInvalid
	}
	encoded, err := json.Marshal(struct {
		Step   uint16
		Owner  ReceiptOwner
		Target ObservationTarget
		Read   GuardReadScope
	}{step, owner, target, read})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte("iori-guard-metadata-selector/v1\x00"), encoded...))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// UsesSigningKey reports whether a transport key would also act as an
// opening issuer or an owner receipt signer in this observation.
func (v *ObservationOpeningVerifier) UsesSigningKey(key ed25519.PublicKey) bool {
	if v == nil || v.trust.Graph == nil {
		return false
	}
	if v.key.Equal(key) {
		return true
	}
	for _, step := range v.trust.Graph.steps {
		if step.Verifier.key.Equal(key) {
			return true
		}
	}
	return false
}
