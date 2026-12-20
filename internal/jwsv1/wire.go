// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package jwsv1 implements the wire format shared by Iori v1 attestations.
package jwsv1

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/gowebpki/jcs"
)

const (
	signatureAlgorithm = "Ed25519"
	// MaxProofBytes bounds compact input before decoding. All v1 proofs fit.
	MaxProofBytes = 4 << 10
	// MaxSafeEpoch is the largest integer timestamp safely representable by JCS.
	MaxSafeEpoch = 1<<53 - 1
)

var (
	canonicalID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	applicationID = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	environmentID = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	uuidV4        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

func ValidID(s string) bool            { return canonicalID.MatchString(s) }
func ValidApplicationID(s string) bool { return applicationID.MatchString(s) }
func ValidEnvironmentID(s string) bool { return environmentID.MatchString(s) }
func ValidJTI(s string) bool           { return uuidV4.MatchString(s) }

type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

// Compact carries the decoded proof for verification against a pinned key.
type Compact struct {
	KeyID        string
	SigningInput []byte
	Signature    []byte
	Payload      []byte
}

// Sign produces a compact Ed25519 proof with JCS-encoded claims.
func Sign(key ed25519.PrivateKey, typ, keyID string, claims any) (string, error) {
	if len(key) != ed25519.PrivateKeySize || typ == "" || !ValidID(keyID) {
		return "", errors.New("invalid attestation signing key or type")
	}
	envelope, err := encodeCanonical(header{Algorithm: signatureAlgorithm, KeyID: keyID, Type: typ})
	if err != nil {
		return "", err
	}
	payload, err := encodeCanonical(claims)
	if err != nil {
		return "", err
	}
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString(envelope) + "." + encoding.EncodeToString(payload)
	proof := input + "." + encoding.EncodeToString(ed25519.Sign(key, []byte(input)))
	if len(proof) > MaxProofBytes {
		return "", errors.New("attestation exceeds maximum size")
	}
	return proof, nil
}

// Decode parses a compact proof with an exact type and a closed claims struct.
func Decode(raw, expectedType string, claims any) (Compact, bool) {
	return DecodeBounded(raw, expectedType, MaxProofBytes, claims)
}

// DecodeBounded enforces the same Ed25519/JCS wire with a profile-specific cap.
func DecodeBounded(raw, expectedType string, limit int, claims any) (Compact, bool) {
	if len(raw) > limit || strings.ContainsAny(raw, "\r\n") {
		return Compact{}, false
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return Compact{}, false
	}
	encoding := base64.RawURLEncoding.Strict()
	sig, err := encoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Compact{}, false
	}
	var h header
	headerBytes, err := encoding.DecodeString(parts[0])
	if err != nil || !DecodeCanonical(headerBytes, &h) || h.Algorithm != signatureAlgorithm ||
		h.Type != expectedType || !ValidID(h.KeyID) {
		return Compact{}, false
	}
	payload, err := encoding.DecodeString(parts[1])
	if err != nil || !DecodeCanonical(payload, claims) {
		return Compact{}, false
	}
	return Compact{
		KeyID:        h.KeyID,
		SigningInput: []byte(raw[:len(parts[0])+1+len(parts[1])]),
		Signature:    sig,
		Payload:      payload,
	}, true
}

// DecodeCanonical requires the exact JCS encoding of the typed object.
// Round-tripping through the closed schema rejects unknown, missing, duplicate,
// and case-folded member names, even if encoding/json would accept them.
func DecodeCanonical(data []byte, target any) bool {
	if json.Unmarshal(data, target) != nil {
		return false
	}
	canonical, err := encodeCanonical(target)
	return err == nil && bytes.Equal(canonical, data)
}

func encodeCanonical(target any) ([]byte, error) {
	encoded, err := json.Marshal(target)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(encoded)
}
