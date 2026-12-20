// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// OpenBaoAuthorizationProfileLimit bounds reads of the public profile.
const OpenBaoAuthorizationProfileLimit = maxJSON

// OpenBaoAuthorizationServerSPKI extracts the server key pin from the
// installation's canonical authorization profile published by OpenBao.
// Publication validation also rejects duplicate and unknown JSON fields.
func OpenBaoAuthorizationServerSPKI(raw []byte, installation string) ([sha256.Size]byte, error) {
	var pin [sha256.Size]byte
	var profile projectionReadback
	if len(raw) > OpenBaoAuthorizationProfileLimit || !validAuthorizationProfile(string(raw)) ||
		json.Unmarshal(raw, &profile) != nil || profile.InstallationID != installation {
		return pin, errors.New("invalid OpenBao authorization profile for installation")
	}
	if _, err := hex.Decode(pin[:], []byte(profile.ServerSPKISHA256)); err != nil {
		return [sha256.Size]byte{}, errors.New("invalid OpenBao authorization server pin")
	}
	return pin, nil
}
