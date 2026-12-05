// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof_test

import (
	"crypto/ed25519"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func TestSignerIssuesV1FenceProof(t *testing.T) {
	f := publishedFence(t)
	private := testKey(1)
	f.key.PublicKey = private.Public().(ed25519.PublicKey)
	verifier := newVerifier(t, f.key)
	signer, err := fenceproof.NewSigner(audience, f.key.Issuer, f.key.KeyID, private, f.key.Scopes)
	if err != nil {
		t.Fatal(err)
	}
	clear(private)
	clear(f.key.Scopes)

	f.attempt.Generation, f.attempt.Revision = math.MaxInt64, 0
	f.attempt.ObservedAt = f.now.Add(-120 * time.Millisecond).In(time.FixedZone("UTC+3", 10800))
	f.attempt.RequestedAt = f.attempt.ObservedAt
	var previous string
	for range 2 {
		raw, err := signer.Sign(f.now, f.attempt)
		if err != nil {
			t.Fatal(err)
		}
		got := check(t, verifier, raw, f.now, f.attempt, true)
		if got.Issuer != f.key.Issuer || got.KeyID != f.key.KeyID || got.JTI == previous ||
			!got.IssuedAt.Equal(f.now) || !got.ExpiresAt.Equal(f.now.Add(5*time.Minute)) {
			t.Fatalf("unexpected signed evidence identity: %+v", got)
		}
		previous = got.JTI
	}
}

func TestSignerRejectsInvalidEvidence(t *testing.T) {
	f := publishedFence(t)
	signer, err := fenceproof.NewSigner(audience, f.key.Issuer, f.key.KeyID, testKey(1), f.key.Scopes)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change func(*fenceproof.Attempt)
	}{
		{"missing request boundary", func(a *fenceproof.Attempt) { a.RequestedAt = time.Time{} }},
		{"nonpositive request boundary", func(a *fenceproof.Attempt) { a.RequestedAt = time.Unix(0, 0) }},
		{"missing observation", func(a *fenceproof.Attempt) { a.ObservedAt = time.Time{} }},
		{"submillisecond observation", func(a *fenceproof.Attempt) { a.ObservedAt = a.ObservedAt.Add(time.Microsecond) }},
		{"future observation", func(a *fenceproof.Attempt) { a.ObservedAt = f.now.Add(time.Millisecond) }},
		{"observation before request", func(a *fenceproof.Attempt) { a.RequestedAt = a.ObservedAt.Add(time.Millisecond) }},
		{"missing subject", func(a *fenceproof.Attempt) { a.Address.ProjectID = "" }},
		{"invalid canonical subject", func(a *fenceproof.Attempt) { a.Address.EnvironmentID = "untyped-id" }},
		{"zero generation", func(a *fenceproof.Attempt) { a.Generation = 0 }},
		{"negative revision", func(a *fenceproof.Attempt) { a.Revision = -1 }},
		{"invalid inventory digest", func(a *fenceproof.Attempt) { a.TargetsDigest = "sha256:0" }},
		{"wrong target kind", func(a *fenceproof.Attempt) { a.Kind = "workloads" }},
		{"wrong target ID", func(a *fenceproof.Attempt) { a.TargetID = "different-edge" }},
		{"wrong mechanism", func(a *fenceproof.Attempt) { a.Mechanism = "previous_writer_stopped" }},
		{"malformed reference", func(a *fenceproof.Attempt) { a.EvidenceRef = "https://edge.test/" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attempt := f.attempt
			test.change(&attempt)
			raw, err := signer.Sign(f.now, attempt)
			if raw != "" || !errors.Is(err, fenceproof.ErrEvidenceInvalid) {
				t.Fatalf("Sign returned proof length %d and error %v", len(raw), err)
			}
		})
	}
}

func TestSignerRejectsInvalidConfiguration(t *testing.T) {
	f := publishedFence(t)
	corrupt := testKey(1)
	corrupt[ed25519.SeedSize] ^= 1
	tests := []struct {
		name    string
		private ed25519.PrivateKey
		scopes  []fenceproof.Scope
	}{
		{"missing private key", nil, f.key.Scopes},
		{"inconsistent private key", corrupt, f.key.Scopes},
		{"missing scopes", testKey(1), nil},
		{"invalid mechanism", testKey(1), []fenceproof.Scope{{Kind: f.attempt.Kind, TargetID: f.attempt.TargetID, Mechanism: "unrecognized"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			signer, err := fenceproof.NewSigner(audience, f.key.Issuer, f.key.KeyID, test.private, test.scopes)
			if signer != nil || err == nil {
				t.Fatalf("NewSigner returned a signer = %t and error %v", signer != nil, err)
			}
		})
	}
}
