// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/gowebpki/jcs"
)

const (
	audience = "iori-fixture"
	issuer   = "route-owner-fixture"
	jti      = "eb5c480b-8987-4a5b-99f5-e07c79c41233"
)

type fenceVector struct {
	Kind       string          `json:"kind"`
	CompactJWS string          `json:"compactJws"`
	Header     json.RawMessage `json:"header"`
	Payload    json.RawMessage `json:"payload"`
	PublicJWK  struct {
		Kty, Crv, Alg, Kid, X string
	} `json:"publicJwk"`
}

type fixture struct {
	vector  fenceVector
	key     fenceproof.TrustedKey
	attempt fenceproof.Attempt
	now     time.Time
}

func publishedFence(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("../../docs/product/production/attestation-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		VerificationTime       int64         `json:"verificationTime"`
		ProtectedTargetsDigest string        `json:"protectedTargetsDigest"`
		Vectors                []fenceVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Vectors {
		if vector.Kind != "fence" {
			continue
		}
		jwk := vector.PublicJWK
		if jwk.Kty != "OKP" || jwk.Crv != "Ed25519" || jwk.Alg != "Ed25519" {
			t.Fatal("published key does not use the fence profile")
		}
		public, err := base64.RawURLEncoding.Strict().DecodeString(jwk.X)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(vectors.VerificationTime, 0)
		return fixture{
			vector: vector, now: now,
			key: fenceproof.TrustedKey{
				Issuer: issuer, KeyID: jwk.Kid, PublicKey: public,
				Scopes: []fenceproof.Scope{{Kind: "routes", TargetID: "edge-test", Mechanism: "fenced_at_owner"}},
			},
			attempt: fenceproof.Attempt{
				Address: fenceproof.Address{
					AccountID: "acc_example", ProjectID: "prj_example",
					ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh",
				},
				Generation: 3, Revision: 7, TargetsDigest: vectors.ProtectedTargetsDigest,
				Kind: "routes", TargetID: "edge-test", Mechanism: "fenced_at_owner", EvidenceRef: "scope-drained-18",
				ObservedAt: now.Add(-6 * time.Second), RequestedAt: now.Add(-7 * time.Second),
			},
		}
	}
	t.Fatal("published fence vector is missing")
	return fixture{}
}

func newVerifier(t *testing.T, keys ...fenceproof.TrustedKey) *fenceproof.Verifier {
	t.Helper()
	verifier, err := fenceproof.NewVerifier(audience, keys)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func TestPublishedFenceVector(t *testing.T) {
	f := publishedFence(t)
	got, err := newVerifier(t, f.key).Verify(f.vector.CompactJWS, f.now, f.attempt)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(f.vector.Payload)
	if err != nil {
		t.Fatal(err)
	}
	want := fenceproof.Verified{
		Issuer: issuer, KeyID: f.key.KeyID, JTI: jti,
		ClaimsDigest: sha256.Sum256(canonical), IssuedAt: f.now.Add(-5 * time.Second).UTC(),
		ExpiresAt: f.now.Add(180 * time.Second).UTC(),
	}
	if got != want {
		t.Fatalf("verified identity = %+v, want %+v", got, want)
	}
}

func TestRejectsFenceRequestMismatches(t *testing.T) {
	f := publishedFence(t)
	verifier := newVerifier(t, f.key)
	check(t, verifier, f.vector.CompactJWS, f.now, f.attempt, true)
	changes := []struct {
		name   string
		change func(*fenceproof.Attempt)
	}{
		{"account", func(a *fenceproof.Attempt) { a.Address.AccountID = "acc_other" }},
		{"project", func(a *fenceproof.Attempt) { a.Address.ProjectID = "prj_other" }},
		{"application", func(a *fenceproof.Attempt) { a.Address.ApplicationID = "iap-1123456789abcdefg" }},
		{"environment", func(a *fenceproof.Attempt) { a.Address.EnvironmentID = "ien-223456789abcdefgh" }},
		{"generation", func(a *fenceproof.Attempt) { a.Generation++ }},
		{"revision", func(a *fenceproof.Attempt) { a.Revision++ }},
		{"digest", func(a *fenceproof.Attempt) { a.TargetsDigest = "sha256:" + strings.Repeat("a", 64) }},
		{"kind", func(a *fenceproof.Attempt) { a.Kind = "jobs" }},
		{"target", func(a *fenceproof.Attempt) { a.TargetID = "edge-other" }},
		{"mechanism", func(a *fenceproof.Attempt) { a.Mechanism = "previous_writer_stopped" }},
		{"reference", func(a *fenceproof.Attempt) { a.EvidenceRef = "scope-drained-19" }},
		{"observation", func(a *fenceproof.Attempt) { a.ObservedAt = a.ObservedAt.Add(time.Millisecond) }},
	}
	for _, test := range changes {
		t.Run(test.name, func(t *testing.T) {
			attempt := f.attempt
			test.change(&attempt)
			check(t, verifier, f.vector.CompactJWS, f.now, attempt, false)
		})
	}
}

func TestFenceKeyScopeAndRotation(t *testing.T) {
	f := publishedFence(t)
	changes := []struct {
		name   string
		change func(*fenceproof.TrustedKey)
	}{
		{"issuer", func(k *fenceproof.TrustedKey) { k.Issuer = "other-owner" }},
		{"kid", func(k *fenceproof.TrustedKey) { k.KeyID = "other-key" }},
		{"wrong public key", func(k *fenceproof.TrustedKey) { k.PublicKey = testKey(1).Public().(ed25519.PublicKey) }},
		{"wrong target kind", func(k *fenceproof.TrustedKey) { k.Scopes[0].Kind = "jobs" }},
		{"wrong target ID", func(k *fenceproof.TrustedKey) { k.Scopes[0].TargetID = "edge-other" }},
		{"wrong mechanism", func(k *fenceproof.TrustedKey) { k.Scopes[0].Mechanism = "previous_writer_stopped" }},
	}
	verifier := newVerifier(t, f.key)
	check(t, verifier, f.vector.CompactJWS, f.now, f.attempt, true)
	for _, test := range changes {
		t.Run(test.name, func(t *testing.T) {
			key := f.key
			key.Scopes = append([]fenceproof.Scope(nil), key.Scopes...)
			test.change(&key)
			check(t, newVerifier(t, key), f.vector.CompactJWS, f.now, f.attempt, false)
		})
	}

	rotated := f.key
	private := testKey(2)
	rotated.KeyID, rotated.PublicKey = "rotated-key", private.Public().(ed25519.PublicKey)
	verifier = newVerifier(t, f.key, rotated)
	header := decodeObject(t, f.vector.Header)
	header["kid"] = rotated.KeyID
	claims := canonical(t, decodeObject(t, f.vector.Payload))
	old := check(t, verifier, f.vector.CompactJWS, f.now, f.attempt, true)
	new := check(t, verifier, sign(private, canonical(t, header), claims), f.now, f.attempt, true)
	if old.KeyID == new.KeyID || old.Issuer != new.Issuer || old.JTI != new.JTI || old.ClaimsDigest != new.ClaimsDigest {
		t.Fatalf("rotation changed replay binding: old=%+v new=%+v", old, new)
	}
}

func TestRejectsFenceWireAliases(t *testing.T) {
	f := publishedFence(t)
	key := testKey(1)
	f.key.PublicKey = key.Public().(ed25519.PublicKey)
	verifier := newVerifier(t, f.key)
	header, claims := canonical(t, decodeObject(t, f.vector.Header)), canonical(t, decodeObject(t, f.vector.Payload))
	valid := sign(key, header, claims)
	check(t, verifier, valid, f.now, f.attempt, true)
	for _, test := range []struct{ name, proof string }{
		{"signature", valid[:strings.LastIndexByte(valid, '.')+1] + base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))},
		{"base64 padding", valid + "="},
		{"line break", valid + "\n"},
		{"extra segment", valid + ".extra"},
		{"noncanonical JSON", sign(key, header+" ", claims)},
		{"header duplicate", sign(key, `{"kid":"edge-fixture-1",`+header[1:], claims)},
		{"header case", sign(key, strings.Replace(header, `"kid"`, `"Kid"`, 1), claims)},
		{"key URL", sign(key, `{"jku":"https://attacker.example/",`+header[1:], claims)},
		{"registration type", sign(key, strings.Replace(header, fenceproof.Type, "iori-registration+jwt", 1), claims)},
		{"wrong algorithm", sign(key, strings.Replace(header, "Ed25519", "EdDSA", 1), claims)},
		{"unknown claim", sign(key, header, `{"unknown":"field",`+claims[1:])},
		{"address duplicate", sign(key, header, strings.Replace(claims, `"address":{`, `"address":{"accountId":"acc_example",`, 1))},
		{"address extra field", sign(key, header, strings.Replace(claims, `"address":{`, `"address":{"a":true,`, 1))},
		{"target extra field", sign(key, header, strings.Replace(claims, `"target":{`, `"target":{"a":true,`, 1))},
	} {
		t.Run(test.name, func(t *testing.T) { check(t, verifier, test.proof, f.now, f.attempt, false) })
	}
}

func TestFenceClaimBoundaries(t *testing.T) {
	f := publishedFence(t)
	key := testKey(1)
	f.key.PublicKey = key.Public().(ed25519.PublicKey)
	verifier := newVerifier(t, f.key)
	header := canonical(t, decodeObject(t, f.vector.Header))
	tests := []struct {
		name   string
		valid  bool
		change func(map[string]any, *fenceproof.Attempt, *time.Time)
	}{
		{"control", true, func(map[string]any, *fenceproof.Attempt, *time.Time) {}},
		{"audience", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { c["aud"] = "other-audience" }},
		{"audience array", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { c["aud"] = []string{audience} }},
		{"schema version", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { c["sv"] = 2 }},
		{"UUID version", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) {
			c["jti"] = "eb5c480b-8987-5a5b-99f5-e07c79c41233"
		}},
		{"missing numeric claim", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { delete(c, "iat") }},
		{"numeric generation", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { c["assignmentGeneration"] = 3 }},
		{"leading zero generation", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { c["assignmentGeneration"] = "03" }},
		{"maximum generation", true, func(c map[string]any, a *fenceproof.Attempt, _ *time.Time) {
			c["assignmentGeneration"], a.Generation = "9223372036854775807", math.MaxInt64
		}},
		{"overlarge generation", false, func(c map[string]any, a *fenceproof.Attempt, _ *time.Time) {
			c["assignmentGeneration"], a.Generation = "9223372036854775808", math.MaxInt64
		}},
		{"zero revision", true, func(c map[string]any, a *fenceproof.Attempt, _ *time.Time) { c["desiredRevision"], a.Revision = "0", 0 }},
		{"uppercase digest", false, func(c map[string]any, a *fenceproof.Attempt, _ *time.Time) {
			a.TargetsDigest = "sha256:" + strings.Repeat("A", 64)
			c["protectedTargetsDigest"] = a.TargetsDigest
		}},
		{"reference URL", false, func(c map[string]any, a *fenceproof.Attempt, _ *time.Time) {
			c["evidenceRef"], a.EvidenceRef = "https://attacker.example/", "https://attacker.example/"
		}},
		{"zero lifetime", false, func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { c["exp"] = c["iat"] }},
		{"300 second lifetime", true, expirationFromIssue(300)},
		{"301 second lifetime", false, expirationFromIssue(301)},
		{"just before expiration", true, clockFromExpiration(-time.Nanosecond)},
		{"exact expiration", false, clockFromExpiration(0)},
		{"issue exactly 5 seconds ahead", true, clockFromIssue(-5 * time.Second)},
		{"issue past 5 seconds ahead", false, clockFromIssue(-5*time.Second - time.Nanosecond)},
		{"observed exactly at request", true, func(_ map[string]any, a *fenceproof.Attempt, _ *time.Time) { a.RequestedAt = a.ObservedAt }},
		{"observed before request", false, func(_ map[string]any, a *fenceproof.Attempt, _ *time.Time) {
			a.RequestedAt = a.ObservedAt.Add(time.Nanosecond)
		}},
		{"observation exactly 5 seconds after issue", true, observationFromIssue(5 * time.Second)},
		{"observation over 5 seconds after issue", false, observationFromIssue(5*time.Second + time.Millisecond)},
		{"valid observation millisecond", true, observationFromIssue(time.Millisecond)},
		{"invalid observation microsecond", false, observationFromIssue(time.Microsecond)},
		{"non-UTC observation", false, func(c map[string]any, a *fenceproof.Attempt, _ *time.Time) {
			c["observedAt"] = strings.TrimSuffix(a.ObservedAt.UTC().Format(time.RFC3339), "Z") + "+00:00"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := decodeObject(t, f.vector.Payload)
			attempt, now := f.attempt, f.now
			test.change(claims, &attempt, &now)
			check(t, verifier, sign(key, header, canonical(t, claims)), now, attempt, test.valid)
		})
	}
}

func expirationFromIssue(seconds int64) func(map[string]any, *fenceproof.Attempt, *time.Time) {
	return func(c map[string]any, _ *fenceproof.Attempt, _ *time.Time) { c["exp"] = epoch(c, "iat") + seconds }
}

func clockFromExpiration(offset time.Duration) func(map[string]any, *fenceproof.Attempt, *time.Time) {
	return func(c map[string]any, _ *fenceproof.Attempt, now *time.Time) {
		*now = time.Unix(epoch(c, "exp"), 0).Add(offset)
	}
}

func clockFromIssue(offset time.Duration) func(map[string]any, *fenceproof.Attempt, *time.Time) {
	return func(c map[string]any, _ *fenceproof.Attempt, now *time.Time) {
		*now = time.Unix(epoch(c, "iat"), 0).Add(offset)
	}
}

func observationFromIssue(offset time.Duration) func(map[string]any, *fenceproof.Attempt, *time.Time) {
	return func(c map[string]any, a *fenceproof.Attempt, _ *time.Time) {
		a.ObservedAt = time.Unix(epoch(c, "iat"), 0).UTC().Add(offset)
		c["observedAt"] = a.ObservedAt.Format(time.RFC3339Nano)
	}
}

func epoch(c map[string]any, name string) int64 { return int64(c[name].(float64)) }

func check(t *testing.T, verifier *fenceproof.Verifier, proof string, now time.Time, attempt fenceproof.Attempt, valid bool) fenceproof.Verified {
	t.Helper()
	got, err := verifier.Verify(proof, now, attempt)
	if valid && err != nil {
		t.Fatalf("Verify returned %v for valid proof", err)
	}
	if !valid && (err != fenceproof.ErrEvidenceInvalid || got != (fenceproof.Verified{})) {
		t.Fatalf("Verify returned (%+v, %v) for invalid proof", got, err)
	}
	return got
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func canonical(t *testing.T, object map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return string(canonical)
}

func testKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func sign(key ed25519.PrivateKey, header, claims string) string {
	enc := base64.RawURLEncoding
	message := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(claims))
	return message + "." + enc.EncodeToString(ed25519.Sign(key, []byte(message)))
}
