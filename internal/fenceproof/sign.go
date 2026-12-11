// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
)

// Signer issues v1 attestations for an owner's configured target scopes.
type Signer struct {
	audience string
	issuer   string
	kid      string
	private  ed25519.PrivateKey
	scopes   map[Scope]struct{}
}

// NewSigner snapshots the installation's private key and exact permitted scopes.
func NewSigner(audience, issuer, kid string, private ed25519.PrivateKey, scopes []Scope) (*Signer, error) {
	if len(private) != ed25519.PrivateKeySize || !private.Equal(ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])) {
		return nil, errors.New("fence signer requires a valid Ed25519 private key")
	}
	config, err := NewVerifier(audience, []TrustedKey{{
		Issuer: issuer, KeyID: kid, PublicKey: private.Public().(ed25519.PublicKey), Scopes: scopes,
	}})
	if err != nil {
		return nil, err
	}
	return &Signer{
		audience: audience, issuer: issuer, kid: kid, private: slices.Clone(private),
		scopes: config.keys[keyID{issuer: issuer, id: kid}].scopes,
	}, nil
}

// Sign issues an attestation for an observation made by the trusted effect
// owner. The caller verifies the authenticated controller, exact assignment
// and target, and the installed fence at the stated instant before calling Sign.
func (s *Signer) Sign(now time.Time, measured Attempt) (string, error) {
	if s == nil || !validObservationBoundary(measured.RequestedAt, measured.ObservedAt, now) {
		return "", ErrEvidenceInvalid
	}
	scope := measured.scope()
	if _, ok := s.scopes[scope]; !ok {
		return "", ErrEvidenceInvalid
	}
	claims := s.claims(1, now, measured)
	if !claims.matches(measured) || !claims.validTime(now, measured) {
		return "", ErrEvidenceInvalid
	}
	return s.signCompact(Type, &claims, &claims)
}

func (s *Signer) claims(version int, now time.Time, measured Attempt) payload {
	return payload{
		Version: version, Issuer: s.issuer, Audience: s.audience,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(),
		Address: measured.Address, Generation: strconv.FormatInt(measured.Generation, 10),
		Revision: strconv.FormatInt(measured.Revision, 10), TargetsDigest: measured.TargetsDigest,
		Target:    target{Kind: measured.Kind, TargetID: measured.TargetID},
		Mechanism: measured.Mechanism, EvidenceRef: measured.EvidenceRef,
		ObservedAt: measured.ObservedAt.UTC().Format(time.RFC3339Nano),
	}
}

func (s *Signer) signCompact(proofType string, common *payload, claims any) (string, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("generate fence evidence identifier: %w", err)
	}
	common.JTI = id.String()
	header, err := fenceSegment(struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      string `json:"typ"`
	}{"Ed25519", s.kid, proofType})
	if err != nil {
		return "", err
	}
	body, err := fenceSegment(claims)
	if err != nil {
		return "", err
	}
	input := header + "." + body
	proof := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.private, []byte(input)))
	if len(proof) > MaxAttestationBytes {
		return "", ErrEvidenceInvalid
	}
	return proof, nil
}

func fenceSegment(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canonical), nil
}

func validObservationBoundary(requestedAt, observedAt, latest time.Time) bool {
	return requestedAt.Unix() > 0 && !observedAt.Before(requestedAt) &&
		observedAt.Equal(observedAt.Truncate(time.Millisecond)) && !observedAt.After(latest)
}
