// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultinput

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
)

const (
	closeRuleVersionV1      int64 = 1
	currentCloseRuleVersion       = closeRuleVersionV1
	closeMACDomain                = "iori/vault-intent-close\x00"
)

// CloseInput binds the exact authorized address and operator's request to a
// receipt. Reason and ticket are the exact validated input strings.
type CloseInput struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
	IntentID      string `json:"intentId"`
	Reason        string `json:"reason"`
	TicketID      string `json:"ticketId"`
}

// CloseDigest fingerprints a new maintenance attempt with the active key.
func (k *KeyRing) CloseDigest(input CloseInput) (Digest, error) {
	if k == nil {
		return Digest{}, ErrUnavailable
	}
	mac, err := k.CloseMAC(input, currentCloseRuleVersion, k.active)
	if err != nil {
		return Digest{}, err
	}
	return Digest{KeyID: k.active, RuleVersion: currentCloseRuleVersion, MAC: mac}, nil
}

// CloseMAC uses the saved rule and key on replay. The close domain is
// independent from the Vault mutation domain even when the key ring is shared.
func (k *KeyRing) CloseMAC(input CloseInput, ruleVersion int64, keyID string) ([sha256.Size]byte, error) {
	if k == nil || ruleVersion != closeRuleVersionV1 {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	key, ok := k.keys[keyID]
	if !ok {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	encoded, err := json.Marshal(struct {
		Input       CloseInput `json:"input"`
		KeyID       string     `json:"keyId"`
		RuleVersion int64      `json:"ruleVersion"`
	}{Input: input, KeyID: keyID, RuleVersion: ruleVersion})
	if err != nil {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	hash := hmac.New(sha256.New, key)
	_, _ = hash.Write([]byte(closeMACDomain))
	_, _ = hash.Write(encoded)
	return [sha256.Size]byte(hash.Sum(nil)), nil
}
