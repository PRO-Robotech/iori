// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

var errFileTrust = errors.New("invalid protected value delivery trust material")

// DecodeTrust validates the pinned public material of an existing staged plan.
func DecodeTrust(kanameCA, vaultCA, signingKey []byte) (Trust, error) {
	kaname, err := decodeDeliveryRoots(kanameCA)
	if err != nil {
		return Trust{}, err
	}
	vault, err := decodeDeliveryRoots(vaultCA)
	if err != nil {
		return Trust{}, err
	}
	key, err := parseDeliveryKey(signingKey)
	if err != nil {
		return Trust{}, err
	}
	return Trust{KanameRootCAs: kaname, VaultRootCAs: vault, SigningKey: key}, nil
}

func decodeDeliveryRoots(raw []byte) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, errFileTrust
	}
	return roots, nil
}

func DecodeProtectedOwnerRoots(raw []byte) (*x509.CertPool, error) {
	return decodeDeliveryRoots(raw)
}

// ValidPublicCertificateBundle checks that raw contains only headerless X.509
// certificate PEM blocks and optional whitespace. Callers enforce size limits.
func ValidPublicCertificateBundle(raw []byte) bool {
	remaining := bytes.TrimSpace(raw)
	if len(remaining) == 0 {
		return false
	}
	for len(remaining) != 0 {
		block, next := pem.Decode(remaining)
		// Decode may skip text and malformed blocks before a valid certificate.
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(remaining[:len(remaining)-len(next)], []byte("-----BEGIN ")) != 1 {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		remaining = bytes.TrimSpace(next)
	}
	return true
}

func parseDeliveryKey(raw []byte) (*rsa.PublicKey, error) {
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if block == nil || !bytes.HasPrefix(raw, []byte("-----BEGIN PUBLIC KEY-----")) ||
		bytes.Count(raw, []byte("-----BEGIN")) != 1 || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errFileTrust
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := public.(*rsa.PublicKey)
	if err != nil || !ok || !validWorkloadGrantKey(key) {
		return nil, errFileTrust
	}
	return key, nil
}

func validWorkloadGrantKey(key *rsa.PublicKey) bool {
	return key != nil && key.N != nil && key.N.Sign() > 0 && key.N.Bit(0) == 1 &&
		key.N.BitLen() >= 2048 && key.N.BitLen() <= 8192 && key.E >= 3 && key.E <= 1<<31-1 && key.E%2 == 1
}
