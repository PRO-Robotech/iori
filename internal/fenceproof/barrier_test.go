// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

type signedBarrier struct {
	now      time.Time
	barrier  fenceproof.Barrier
	proofs   []fenceproof.Proof
	keys     []fenceproof.TrustedKey
	private  []ed25519.PrivateKey
	verifier *fenceproof.Verifier
}

func testBarrier(t *testing.T) signedBarrier {
	t.Helper()
	f := publishedFence(t)
	targets := []store.FenceTarget{
		{Kind: "workloads", TargetID: "kube-test"},
		{Kind: "routes", TargetID: "edge-test"},
	}
	_, digest, ok := store.CanonicalFenceTargets(targets)
	if !ok {
		t.Fatal("invalid barrier fixture inventory")
	}
	b := signedBarrier{
		now: f.now,
		barrier: fenceproof.Barrier{
			Address: f.attempt.Address, Generation: f.attempt.Generation, Revision: f.attempt.Revision,
			TargetsDigest: digest, RequestedAt: f.now.Add(-time.Second), ObservedAt: f.now, Targets: targets,
		},
		private: []ed25519.PrivateKey{testKey(1), testKey(2)},
	}
	for i, keyID := range []string{"workload-key", "route-key"} {
		target := targets[i]
		mechanism := []string{"fenced_at_owner", "previous_writer_stopped"}[i]
		scopes := []fenceproof.Scope{{Kind: target.Kind, TargetID: target.TargetID, Mechanism: mechanism}}
		private := b.private[i]
		signer, err := fenceproof.NewSigner(audience, issuer, keyID, private, scopes)
		if err != nil {
			t.Fatal(err)
		}
		b.keys = append(b.keys, fenceproof.TrustedKey{
			Issuer: issuer, KeyID: keyID, PublicKey: private.Public().(ed25519.PublicKey), Scopes: scopes,
		})
		attempt := fenceproof.Attempt{
			Address: b.barrier.Address, Generation: b.barrier.Generation, Revision: b.barrier.Revision, TargetsDigest: digest,
			RequestedAt: b.barrier.RequestedAt, ObservedAt: b.barrier.ObservedAt,
			Kind: target.Kind, TargetID: target.TargetID, Mechanism: mechanism, EvidenceRef: "measured-fence",
		}
		raw, err := signer.Sign(b.now, attempt)
		if err != nil {
			t.Fatal(err)
		}
		b.proofs = append(b.proofs, fenceproof.Proof{
			Target: target, Mechanism: mechanism, EvidenceRef: attempt.EvidenceRef, Attestation: raw,
		})
	}
	b.verifier = newVerifier(t, b.keys...)
	return b
}

func TestVerifyBarrierRequiresCompleteMatchingEvidence(t *testing.T) {
	f := testBarrier(t)
	got, err := f.verifier.VerifyBarrier(f.now.Add(-5*time.Second), f.barrier, f.proofs)
	if err != nil || len(got) != len(f.proofs) {
		t.Fatalf("VerifyBarrier by different scoped keys at the skew boundary returned %d proofs, %v", len(got), err)
	}
	for i, proof := range got {
		if proof.Issuer != f.keys[i].Issuer || proof.KeyID != f.keys[i].KeyID || !proof.ExpiresAt.Equal(f.now.Add(5*time.Minute)) {
			t.Fatalf("verified proof %d = %+v", i, proof)
		}
	}
	tests := []struct {
		name   string
		change func(*signedBarrier)
	}{
		{"missing proof", func(b *signedBarrier) { b.proofs = b.proofs[:1] }},
		{"extra proof", func(b *signedBarrier) { b.proofs = append(b.proofs, b.proofs[0]) }},
		{"duplicate target", func(b *signedBarrier) { b.proofs[1] = b.proofs[0] }},
		{"substituted target", func(b *signedBarrier) { b.proofs[1].Target.TargetID = "unknown" }},
		{"empty inventory", func(b *signedBarrier) { b.barrier.Targets, b.proofs = nil, nil }},
		{"shortened inventory with full digest", func(b *signedBarrier) {
			b.barrier.Targets, b.proofs = b.barrier.Targets[:1], b.proofs[:1]
		}},
		{"different address", func(b *signedBarrier) { b.barrier.Address.AccountID = "acc_different" }},
		{"different generation", func(b *signedBarrier) { b.barrier.Generation++ }},
		{"different revision", func(b *signedBarrier) { b.barrier.Revision++ }},
		{"different digest", func(b *signedBarrier) { b.barrier.TargetsDigest = "sha256:" + strings.Repeat("0", 64) }},
		{"different mechanism", func(b *signedBarrier) { b.proofs[1].Mechanism = "fenced_at_owner" }},
		{"different reference", func(b *signedBarrier) { b.proofs[1].EvidenceRef = "unknown" }},
		{"different observation", func(b *signedBarrier) {
			b.proofs[1].Attestation = changeBarrierClaims(t, b.private[1], b.proofs[1].Attestation, func(c map[string]any) {
				c["observedAt"] = f.now.Add(time.Millisecond).UTC().Format(time.RFC3339Nano)
			})
		}},
		{"missing request boundary", func(b *signedBarrier) { b.barrier.RequestedAt = time.Time{} }},
		{"observation before request", func(b *signedBarrier) { b.barrier.RequestedAt = b.barrier.ObservedAt.Add(time.Millisecond) }},
		{"issued after future tolerance", func(b *signedBarrier) { b.now = b.now.Add(-5*time.Second - time.Nanosecond) }},
		{"proof expiration", func(b *signedBarrier) { b.now = b.now.Add(5 * time.Minute) }},
		{"bad signature", func(b *signedBarrier) { b.proofs[1].Attestation += "A" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attempt := f
			attempt.barrier.Targets = slices.Clone(f.barrier.Targets)
			attempt.proofs = slices.Clone(f.proofs)
			test.change(&attempt)
			checkInvalidBarrier(t, attempt)
		})
	}
}

func TestVerifyBarrierRejectsObservationPastClockTolerance(t *testing.T) {
	f := testBarrier(t)
	f.barrier.ObservedAt = f.barrier.ObservedAt.Add(time.Millisecond)
	f.now = f.now.Add(-5 * time.Second)
	for i, proof := range f.proofs {
		f.proofs[i].Attestation = changeBarrierClaims(t, f.private[i], proof.Attestation, func(c map[string]any) {
			c["observedAt"] = f.barrier.ObservedAt.UTC().Format(time.RFC3339Nano)
		})
		attempt := fenceproof.Attempt{
			Address: f.barrier.Address, Generation: f.barrier.Generation, Revision: f.barrier.Revision,
			TargetsDigest: f.barrier.TargetsDigest, RequestedAt: f.barrier.RequestedAt, ObservedAt: f.barrier.ObservedAt,
			Kind: proof.Target.Kind, TargetID: proof.Target.TargetID, Mechanism: proof.Mechanism, EvidenceRef: proof.EvidenceRef,
		}
		check(t, f.verifier, f.proofs[i].Attestation, f.now, attempt, true)
	}
	checkInvalidBarrier(t, f)
}

func TestVerifyBarrierRejectsDuplicateIssuerAndJTI(t *testing.T) {
	f := testBarrier(t)
	for i := range f.proofs {
		f.proofs[i].Attestation = changeBarrierClaims(t, f.private[i], f.proofs[i].Attestation, func(c map[string]any) {
			c["jti"] = jti
		})
	}
	checkInvalidBarrier(t, f)

	f.keys[1].Issuer = "distinct-route-owner"
	f.proofs[1].Attestation = changeBarrierClaims(t, f.private[1], f.proofs[1].Attestation, func(c map[string]any) {
		c["iss"] = f.keys[1].Issuer
	})
	f.verifier = newVerifier(t, f.keys...)
	got, err := f.verifier.VerifyBarrier(f.now, f.barrier, f.proofs)
	if err != nil || len(got) != len(f.proofs) || got[0].JTI != jti || got[1].JTI != jti {
		t.Fatalf("VerifyBarrier with equal JTIs from different issuers returned %d proofs, %v", len(got), err)
	}
}

func checkInvalidBarrier(t *testing.T, f signedBarrier) {
	t.Helper()
	got, err := f.verifier.VerifyBarrier(f.now, f.barrier, f.proofs)
	if got != nil || !errors.Is(err, fenceproof.ErrEvidenceInvalid) {
		t.Fatalf("VerifyBarrier returned %d proofs and error %v for invalid evidence", len(got), err)
	}
}

func changeBarrierClaims(t *testing.T, private ed25519.PrivateKey, raw string, change func(map[string]any)) string {
	t.Helper()
	parts := strings.Split(raw, ".")
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	claims := decodeObject(t, body)
	change(claims)
	return sign(private, string(header), canonical(t, claims))
}
