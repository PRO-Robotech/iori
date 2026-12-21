//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func TestD5LeaseSigningAndReaderPins(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	seed := private.Seed()
	defer clear(seed)
	pin := base64.RawURLEncoding.EncodeToString(public)
	dir := protectedFixtureDir(t)
	seedFile := writeFile(t, dir, "seed", seed, 0o400)
	receiptFile := writeFile(t, dir, "receipt", []byte(pin), 0o400)
	loaded, signingPublic, err := loadD5LeaseSigningKey(seedFile, receiptFile)
	defer clear(loaded)
	if err != nil || !bytes.Equal(loaded, seed) || !signingPublic.Equal(public) {
		t.Fatalf("failed to load the confirmed signing key: %v", err)
	}
	key, err := loadD5LeasePublicKey(receiptFile)
	if err != nil || !key.Equal(public) {
		t.Fatalf("failed to accept the matching reader pin: %v", err)
	}
	foreign, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	foreignFile := writeFile(t, dir, "foreign", []byte(base64.RawURLEncoding.EncodeToString(foreign)), 0o400)
	if loaded, _, err := loadD5LeaseSigningKey(seedFile, foreignFile); err == nil || loaded != nil {
		clear(loaded)
		t.Fatal("signer accepted a foreign public receipt")
	}
	rawFile := writeFile(t, dir, "raw", public, 0o400)
	if key, err := loadD5LeasePublicKey(rawFile); err == nil || key != nil {
		t.Fatal("reader accepted a public key outside the installed encoding")
	}
}
