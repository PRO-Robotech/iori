//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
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
	readbackFile := writeFile(t, dir, "readback", public, 0o400)
	loaded, signingPublic, err := loadD5LeaseSigningKey(seedFile, receiptFile)
	defer clear(loaded)
	if err != nil || !bytes.Equal(loaded, seed) || !signingPublic.Equal(public) {
		t.Fatalf("failed to load the confirmed signing key: %v", err)
	}
	cfg := databaseReferenceOpenBao{LeasePublicKey: pin, LeasePublicKeyFile: readbackFile, LeaseReceiptKeyFile: receiptFile}
	key, err := cfg.loadLeasePublicKey()
	if err != nil || !key.Equal(public) {
		t.Fatalf("failed to accept the matching reader pin: %v", err)
	}
	foreign, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, raw := range map[string][]byte{
		receiptFile:  []byte(base64.RawURLEncoding.EncodeToString(foreign)),
		readbackFile: foreign,
	} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	if loaded, _, err := loadD5LeaseSigningKey(seedFile, receiptFile); err == nil || loaded != nil {
		clear(loaded)
		t.Fatal("signer accepted a foreign public receipt")
	}
	if key, err := cfg.loadLeasePublicKey(); err == nil || key != nil {
		t.Fatal("reader accepted replacement of the configured binding pin")
	}
}
