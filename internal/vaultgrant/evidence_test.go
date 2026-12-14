// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestRoleKeyRequiresCanonicalNondegeneratePublicKey(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := RoleKey{Issuer: "vault-owner", KeyID: "role-signing", Key: public}
	if !validRoleKey(key) {
		t.Fatal("generated role verification key was rejected")
	}
	identity := make(ed25519.PublicKey, ed25519.PublicKeySize)
	identity[0] = 1
	for _, invalid := range []ed25519.PublicKey{nil, make(ed25519.PublicKey, ed25519.PublicKeySize), identity} {
		key.Key = invalid
		if validRoleKey(key) {
			t.Fatal("degenerate role verification key was admitted")
		}
	}
}
