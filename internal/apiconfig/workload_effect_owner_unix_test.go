//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestWorkloadEffectSignerRequiresPinnedOwnerScope(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	location := writeFile(t, protectedFixtureDir(t), "fence-seed", private.Seed(), 0400)
	trusted := ProofKey[FenceScope]{Issuer: "owner", KeyID: "k1", PublicKey: base64.RawURLEncoding.EncodeToString(public),
		Scopes: []FenceScope{{Kind: "workloads", TargetID: "slot", Mechanism: "fenced_at_owner"}}}
	cfg := workloadEffectConfiguration{TargetID: "slot", Proofs: AssignmentProof{Audience: "assembly", Keys: []ProofKey[FenceScope]{trusted}},
		Signer: effectSigner{Issuer: "owner", KeyID: "k1", SeedFile: location}}
	if trust, err := cfg.signerTrust(); err != nil || trust.Signer == nil || trust.Verifier == nil {
		t.Fatalf("configured owner key: %+v %v", trust, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*workloadEffectConfiguration)
	}{
		{"other target", func(c *workloadEffectConfiguration) { c.TargetID = "foreign" }},
		{"other issuer", func(c *workloadEffectConfiguration) { c.Signer.Issuer = "foreign" }},
		{"other key ID", func(c *workloadEffectConfiguration) { c.Signer.KeyID = "k2" }},
		{"other seed", func(c *workloadEffectConfiguration) {
			c.Signer.SeedFile = writeFile(t, protectedFixtureDir(t), "wrong-seed", make([]byte, ed25519.SeedSize), 0400)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := cfg
			tc.edit(&changed)
			if _, err := changed.signerTrust(); err == nil {
				t.Fatal("unpinned workload signing profile was accepted")
			}
		})
	}
}
