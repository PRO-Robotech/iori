// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioricred

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

// NewKanameJWKSVerifier builds a verifier for Kaname's native ES256 key set.
// The caller must obtain the document from the configured issuer over an
// authenticated transport. Token headers never choose this source.
func NewKanameJWKSVerifier(config Config, raw []byte) (*Verifier, error) {
	const maxIssuerKeys = 16
	invalid := errors.New("invalid native Kaname signing key set")
	if len(config.Keys) != 0 || len(raw) > maxIssuerKeys*1024 {
		return nil, invalid
	}
	document, ok := decodeObject(raw)
	if !ok || len(document) != 1 {
		return nil, invalid
	}
	var keys []json.RawMessage
	if json.Unmarshal(document["keys"], &keys) != nil || len(keys) == 0 || len(keys) > maxIssuerKeys {
		return nil, invalid
	}
	encoded := make(map[string][]byte, len(keys))
	config.Keys = make([]KeyConfig, 0, len(keys))
	for _, entry := range keys {
		key, ok := decodeObject(entry)
		if !ok || len(key) != 7 || key.text("kty") != "EC" || key.text("use") != "sig" ||
			key.text("alg") != tokenpolicy.AlgES256 || key.text("crv") != "P-256" {
			return nil, invalid
		}
		id := key.text("kid")
		if !keyIDPattern.MatchString(id) || encoded[id] != nil {
			return nil, invalid
		}
		x, y := jwksCoordinate(key.text("x")), jwksCoordinate(key.text("y"))
		curve := elliptic.P256()
		if x == nil || y == nil || !curve.IsOnCurve(x, y) {
			return nil, invalid
		}
		der, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: curve, X: x, Y: y})
		if err != nil {
			return nil, invalid
		}
		encoded[id] = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		config.Keys = append(config.Keys, KeyConfig{ID: id, Algorithm: tokenpolicy.AlgES256, PEMFile: id})
	}
	config.ReadKeyPEM = func(id string, _ int) ([]byte, error) { return encoded[id], nil }
	return New(config)
}

func jwksCoordinate(value string) *big.Int {
	if len(value) != 43 {
		return nil
	}
	coordinate, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(coordinate) != 32 {
		return nil
	}
	return new(big.Int).SetBytes(coordinate)
}
