// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

const receiptKeyID = "observation-key-1"

func TestOwnerReceiptBindsExactStepAndResult(t *testing.T) {
	now, receipt := ownerReceiptFixture()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	signer, verifier := ownerReceiptPair(t, receipt.Slot.Owner, receiptKeyID, key)
	compact, err := signer.Sign(now, receipt)
	if err != nil {
		t.Fatal(err)
	}
	claimedAt := receipt.Slot.OpenedAt.Add(100 * time.Millisecond)
	digest, err := verifier.Verify(now, claimedAt, compact, receipt)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("receipt did not verify: %x, %v", digest, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*OwnerReceipt)
	}{
		{"opening scope", func(r *OwnerReceipt) { r.Slot.OpeningScopeDigest = receiptTestDigest("8") }},
		{"opening nonce", func(r *OwnerReceipt) { r.Slot.OpeningNonce = "00000000-0000-4000-8000-000000000009" }},
		{"step", func(r *OwnerReceipt) { r.Slot.Step++ }},
		{"owner role", func(r *OwnerReceipt) { r.Slot.Owner.Role = ReceiptProfileRole }},
		{"owner identity", func(r *OwnerReceipt) { r.Slot.Owner.Identity = "spiffe://site.test/projection-b" }},
		{"recipient", func(r *OwnerReceipt) { r.Slot.Recipient = "spiffe://site.test/guard-b" }},
		{"claim nonce", func(r *OwnerReceipt) { r.Slot.ClaimNonce = "00000000-0000-4000-8000-000000000008" }},
		{"selector digest", func(r *OwnerReceipt) { r.Slot.SelectorDigest = receiptTestDigest("8") }},
		{"input digest", func(r *OwnerReceipt) { r.Slot.InputDigest = receiptTestDigest("8") }},
		{"result digest", func(r *OwnerReceipt) { r.ResultDigest = receiptTestDigest("8") }},
		{"opened at", func(r *OwnerReceipt) { r.Slot.OpenedAt = r.Slot.OpenedAt.Add(time.Millisecond) }},
		{"measured at", func(r *OwnerReceipt) { r.MeasuredAt = r.MeasuredAt.Add(time.Millisecond) }},
		{"original deadline", func(r *OwnerReceipt) { r.Slot.Deadline = r.Slot.Deadline.Add(-time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := receipt
			tc.change(&changed)
			changedSigner, changedVerifier := ownerReceiptPair(t, changed.Slot.Owner, receiptKeyID, key)
			newCompact, err := changedSigner.Sign(now, changed)
			if err != nil {
				t.Fatal(err)
			}
			newDigest, err := changedVerifier.Verify(now, claimedAt, newCompact, changed)
			if err != nil || newDigest == digest {
				t.Fatalf("verified digest failed to bind %s: %x, %v", tc.name, newDigest, err)
			}
			if got, err := verifier.Verify(now, claimedAt, newCompact, receipt); err != ErrOwnerReceipt || got != ([sha256.Size]byte{}) {
				t.Fatalf("changed %s was accepted against the original slot: %x, %v", tc.name, got, err)
			}
		})
	}
}

func TestOwnerReceiptRejectsMalformedOrUntrustedProof(t *testing.T) {
	now, receipt := ownerReceiptFixture()
	claimedAt := receipt.Slot.OpenedAt.Add(100 * time.Millisecond)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	signer, verifier := ownerReceiptPair(t, receipt.Slot.Owner, receiptKeyID, key)
	compact, err := signer.Sign(now, receipt)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(compact, ".")
	encoding := base64.RawURLEncoding
	header, err := encoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	body, err := encoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"different type", ownerReceiptType, "iori-fence+jwt"},
		{"different key ID", receiptKeyID, "other-key"},
		{"duplicate header key", `"alg":"Ed25519"`, `"alg":"Ed25519","alg":"Ed25519"`},
		{"missing field", `"step":1,`, ""},
		{"unknown field", `"step":1`, `"step":1,"unknown":true`},
		{"case variant", `"step":1`, `"Step":1`},
		{"duplicate field", `"step":1`, `"step":1,"step":1`},
		{"escaped duplicate field", `"step":1`, `"st\u0065p":1,"step":1`},
		{"different phase", `"phase":"guard"`, `"phase":"broker"`},
		{"noncanonical UTC timestamp", receipt.MeasuredAt.Format(time.RFC3339Nano),
			receipt.MeasuredAt.Format("2006-01-02T15:04:05.999999999-07:00")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newHeader := strings.Replace(string(header), tc.old, tc.replacement, 1)
			newBody := strings.Replace(string(body), tc.old, tc.replacement, 1)
			if newHeader == string(header) && newBody == string(body) {
				t.Fatal("test did not alter the wire")
			}
			input := encoding.EncodeToString([]byte(newHeader)) + "." + encoding.EncodeToString([]byte(newBody))
			// A valid signature must still be rejected when the wire differs.
			changed := input + "." + encoding.EncodeToString(ed25519.Sign(key, []byte(input)))
			if _, err := verifier.Verify(now, claimedAt, changed, receipt); err != ErrOwnerReceipt {
				t.Fatalf("modified wire was accepted: %v", err)
			}
		})
	}
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	_, untrustedVerifier := ownerReceiptPair(t, receipt.Slot.Owner, receiptKeyID, otherKey)
	if _, err := untrustedVerifier.Verify(now, claimedAt, compact, receipt); err != ErrOwnerReceipt {
		t.Fatalf("wrong public key accepted a receipt: %v", err)
	}
	changed := receipt
	changed.ResultDigest = receiptTestDigest("8")
	tamperedBody := strings.Replace(string(body), receipt.ResultDigest, changed.ResultDigest, 1)
	if tamperedBody == string(body) {
		t.Fatal("test did not alter the result digest")
	}
	tampered := parts[0] + "." + encoding.EncodeToString([]byte(tamperedBody)) + "." + parts[2]
	if _, err := verifier.Verify(now, claimedAt, tampered, changed); err != ErrOwnerReceipt {
		t.Fatalf("changed result accepted the original signature: %v", err)
	}
	if _, err := verifier.Verify(receipt.Slot.Deadline, claimedAt, compact, receipt); err != ErrOwnerReceipt {
		t.Fatalf("expired receipt was accepted at its deadline: %v", err)
	}
}

func TestOwnerReceiptRequiresMeasurementAfterExactClaim(t *testing.T) {
	now, receipt := ownerReceiptFixture()
	claimedAt := receipt.MeasuredAt.Add(120 * time.Microsecond)
	receipt.MeasuredAt = claimedAt.Add(73 * time.Nanosecond)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	signer, verifier := ownerReceiptPair(t, receipt.Slot.Owner, receiptKeyID, key)
	compact, err := signer.Sign(now, receipt)
	if err != nil {
		t.Fatalf("native measurement was rejected: %v", err)
	}
	digest, err := verifier.Verify(now, claimedAt, compact, receipt)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("claimed native measurement did not verify: %x, %v", digest, err)
	}
	inLocalZone := receipt
	inLocalZone.MeasuredAt = receipt.MeasuredAt.In(time.FixedZone("measurement-clock", 3*60*60))
	if got, err := verifier.Verify(now, claimedAt, compact, inLocalZone); err != nil || got != digest {
		t.Fatalf("the same measurement in another time zone did not verify: %x, %v", got, err)
	}

	for _, invalid := range []time.Time{{}, receipt.Slot.OpenedAt.Add(-time.Nanosecond), receipt.MeasuredAt.Add(time.Nanosecond)} {
		if got, err := verifier.Verify(now, invalid, compact, receipt); err != ErrOwnerReceipt || got != ([sha256.Size]byte{}) {
			t.Fatalf("an absent, out-of-window or later claim time %v was accepted: %x, %v", invalid, got, err)
		}
	}
	other := receipt
	other.MeasuredAt = receipt.MeasuredAt.Add(time.Nanosecond)
	if got, err := verifier.Verify(now, claimedAt, compact, other); err != ErrOwnerReceipt || got != ([sha256.Size]byte{}) {
		t.Fatalf("a different measurement in the same millisecond was accepted: %x, %v", got, err)
	}
}

func TestOwnerReceiptRejectsInvalidKeys(t *testing.T) {
	_, receipt := ownerReceiptFixture()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	key[len(key)-1] ^= 1
	if _, err := NewOwnerReceiptSigner(receipt.Slot.Owner, receiptKeyID, key); err != ErrOwnerReceiptKey {
		t.Fatalf("inconsistent private key was accepted: %v", err)
	}
	identity := make(ed25519.PublicKey, ed25519.PublicKeySize)
	identity[0] = 1
	if _, err := NewOwnerReceiptVerifier(receipt.Slot.Owner, receiptKeyID, identity); err != ErrOwnerReceiptKey {
		t.Fatalf("small-order public key was accepted: %v", err)
	}
}

func TestOwnerReceiptSignerRejectsInvalidClaim(t *testing.T) {
	now, receipt := ownerReceiptFixture()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	signer, _ := ownerReceiptPair(t, receipt.Slot.Owner, receiptKeyID, key)
	for _, tc := range []struct {
		name   string
		change func(*OwnerReceipt)
	}{
		{"missing step", func(r *OwnerReceipt) { r.Slot.Step = 0 }},
		{"invalid claim nonce", func(r *OwnerReceipt) { r.Slot.ClaimNonce = "unclaimed" }},
		{"wrong owner role", func(r *OwnerReceipt) { r.Slot.Owner.Role = ReceiptEffectRole }},
		{"malformed result digest", func(r *OwnerReceipt) { r.ResultDigest = "result" }},
		{"measurement predates opening", func(r *OwnerReceipt) { r.MeasuredAt = r.Slot.OpenedAt.Add(-time.Millisecond) }},
		{"future measurement", func(r *OwnerReceipt) { r.MeasuredAt = now.Add(time.Millisecond) }},
		{"expired deadline", func(r *OwnerReceipt) { r.Slot.Deadline = now }},
		{"overlong opening", func(r *OwnerReceipt) { r.Slot.Deadline = r.Slot.Deadline.Add(time.Millisecond) }},
		{"non-canonical deadline", func(r *OwnerReceipt) { r.Slot.Deadline = r.Slot.Deadline.Add(-time.Nanosecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := receipt
			tc.change(&changed)
			if _, err := signer.Sign(now, changed); err != ErrOwnerReceipt {
				t.Fatalf("invalid receipt was signed: %v", err)
			}
		})
	}
}

func ownerReceiptPair(t *testing.T, owner ReceiptOwner, kid string, key ed25519.PrivateKey) (*OwnerReceiptSigner, *OwnerReceiptVerifier) {
	t.Helper()
	signer, err := NewOwnerReceiptSigner(owner, kid, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewOwnerReceiptVerifier(owner, kid, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier
}

func ownerReceiptFixture() (time.Time, OwnerReceipt) {
	opened := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	return opened.Add(time.Second), OwnerReceipt{
		Slot: ReceiptSlot{
			OpeningScopeDigest: receiptTestDigest("1"), OpeningNonce: "00000000-0000-4000-8000-000000000001",
			Phase: ReceiptGuardPhase, Step: 1, Owner: ReceiptOwner{Role: ReceiptProjectionRole, Identity: "spiffe://site.test/projection-a"},
			Recipient: "spiffe://site.test/guard-a", ClaimNonce: "00000000-0000-4000-8000-000000000002",
			SelectorDigest: receiptTestDigest("2"), InputDigest: receiptTestDigest("3"),
			OpenedAt: opened, Deadline: opened.Add(3 * time.Second),
		},
		ResultDigest: receiptTestDigest("4"), MeasuredAt: opened.Add(500 * time.Millisecond),
	}
}

func receiptTestDigest(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }
