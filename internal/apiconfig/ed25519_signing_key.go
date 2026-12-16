// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

var errEd25519SigningKey = errors.New("invalid protected Ed25519 signing key")

func loadEd25519SigningKey(path string, allowPKCS8 bool) (ed25519.PrivateKey, error) {
	limit := ed25519.SeedSize
	if allowPKCS8 {
		limit = maxPrivateKeySize
	}
	raw, err := readMaterial(path, limit, true)
	defer clear(raw)
	if err != nil {
		return nil, errEd25519SigningKey
	}
	if len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(raw), nil
	}
	if !allowPKCS8 {
		return nil, errEd25519SigningKey
	}

	// pem.Decode can skip malformed blocks before a valid one.
	start := []byte("-----BEGIN PRIVATE KEY-----")
	data := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(data, start) || bytes.Count(data, start) != 1 {
		return nil, errEd25519SigningKey
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errEd25519SigningKey
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errEd25519SigningKey
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	private, ok := key.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errEd25519SigningKey
	}
	// The x509 parser can ignore trailing ASN.1 data. Check the canonical
	// encoding used for the projected Ed25519 private key.
	canonical, err := x509.MarshalPKCS8PrivateKey(private)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, block.Bytes) {
		clear(private)
		return nil, errEd25519SigningKey
	}
	return private, nil
}
