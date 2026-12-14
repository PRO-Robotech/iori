// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	buildSubject = "registry.example.test:5443/engineering/worker"
	buildDigest  = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	buildCommit  = "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d"
	buildKeyID   = "example-builder-v1"
	buildSource  = "git+https://git.example.test/engineering/worker@refs/heads/main"
	buildBuilder = "https://builder.example.test/workers/production"
	buildType    = "https://builder.example.test/buildTypes/oci/v1"
	testDSSEType = "application/vnd.in-toto+json"
)

func TestTrustedBuildPolicyDigestBindsExactParameters(t *testing.T) {
	policy, _ := testAttestationPolicy()
	policy.UsableFor = 5 * time.Second
	id := TrustedBuildPolicy{ID: "trusted", Revision: "p1"}
	fingerprint := func(raw string) string {
		t.Helper()
		policy.ExternalParameters = json.RawMessage(raw)
		digest, err := TrustedBuildPolicyDigest(id, policy)
		if err != nil || !digestPattern.MatchString(digest) {
			t.Fatalf("invalid policy fingerprint for %s: %q, %v", raw, digest, err)
		}
		return digest
	}
	original := fingerprint(`{"large":9007199254740992,"small":1}`)
	if got := fingerprint(`{ "small":1, "large":9007199254740992 }`); got != original {
		t.Fatal("policy fingerprint changed for identical parameters")
	}
	for _, different := range []string{
		`{"large":9007199254740993,"small":1}`,
		`{"large":9007199254740992,"small":1.0}`,
	} {
		if got := fingerprint(different); got == original {
			t.Fatalf("policy fingerprint aliases a different parameter rule: %s", different)
		}
	}
}

func TestAttestationVerifierVerifiesDetachedDSSE(t *testing.T) {
	policy, private := testAttestationPolicy()
	verifier, err := NewAttestationVerifier(policy)
	if err != nil {
		t.Fatal(err)
	}
	clear(policy.Key)
	clear(policy.ExternalParameters)
	statement := testAttestationStatement()
	for _, commit := range []string{buildCommit, strings.Repeat("2b", 32)} {
		statement := strings.Replace(statement, buildCommit, commit, 1)
		envelope := testDSSEEnvelope(private, testDSSEType, statement)
		want := fmt.Sprintf("sha256:%x", sha256.Sum256(envelope))
		if got, valid := verifier.Verify(envelope, buildSubject, buildDigest); !valid || got != want {
			t.Fatalf("Verify(%d-character commit) = %q, %t, want %q, true", len(commit), got, valid, want)
		}
	}
}

func TestAttestationVerifierRejectsStatements(t *testing.T) {
	policy, private := testAttestationPolicy()
	verifier, err := NewAttestationVerifier(policy)
	if err != nil {
		t.Fatal(err)
	}
	statement := testAttestationStatement()
	dependency := fmt.Sprintf(`{"uri":%q,"digest":{"gitCommit":%q}}`, buildSource, buildCommit)
	subject := fmt.Sprintf(`{"name":%q,"digest":{"sha256":%q}}`, buildSubject, strings.TrimPrefix(buildDigest, "sha256:"))
	tests := []struct {
		name string
		old  string
		new  string
	}{
		{"wrong digest", strings.TrimPrefix(buildDigest, "sha256:"), strings.Repeat("a", 64)},
		{"wrong repository", buildSubject, "registry.example.test:5443/engineering/other"},
		{"wrong builder", buildBuilder, buildBuilder + "-other"},
		{"wrong build type", buildType, buildType + "-other"},
		{"wrong source", buildSource, buildSource + "-other"},
		{"wrong statement type", "https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1"},
		{"wrong predicate type", "https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2"},
		{"changed parameter", `"flag":"ready"`, `"flag":"changed"`},
		{"extra parameter", `"flag":"ready"`, `"flag":"ready","extra":true`},
		{"number precision collision", "9007199254740992", "9007199254740993"},
		{"number spelling", "9007199254740992", "9007199254740992.0"},
		{"null parameters", `{"options":[true,{"flag":"ready"}],"level":9007199254740992}`, `null`},
		{"missing parameters", `"externalParameters":{"options":[true,{"flag":"ready"}],"level":9007199254740992},`, ``},
		{"duplicate nested parameter", `"flag":"ready"`, `"flag":"ready","\u0066lag":"ready"`},
		{"truncated commit", buildCommit, buildCommit[:9]},
		{"noncanonical commit", buildCommit, strings.ToUpper(buildCommit)},
		{"zero commit", buildCommit, strings.Repeat("0", len(buildCommit))},
		{"different digest algorithm", `"gitCommit"`, `"sha1"`},
		{"extra source digest", `"gitCommit":"` + buildCommit + `"`, `"gitCommit":"` + buildCommit + `","sha1":"` + buildCommit + `"`},
		{"ambiguous dependencies", dependency, dependency + "," + dependency},
		{"dependency without resource identity", dependency, dependency + `,{"name":"incomplete"}`},
		{"dependency with wrong digest type", dependency, dependency + `,{"digest":{"sha256":false}}`},
		{"dependency with malformed SHA-256", dependency, dependency + `,{"digest":{"sha256":"garbage"}}`},
		{"dependency with malformed URI", dependency, dependency + `,{"uri":"some/base-image"}`},
		{"ambiguous subjects", subject, subject + "," + subject},
		{"unknown subject digest", `"sha256":`, `"sha512":`},
		{"unknown builder field", `"version":{"runner":"1"}`, `"custom":{"runner":"1"}`},
		{"unknown builder version type", `"version":{"runner":"1"}`, `"version":{"runner":1}`},
		{"unknown metadata type", `"invocationId":"job-42"`, `"invocationId":false`},
		{"unpaired UTF-16 surrogate", `"invocationId":"job-42"`, `"invocationId":"\ud800"`},
		{"alternate case", `"runDetails"`, `"RunDetails"`},
		{"duplicate statement field", `"subject":[`, `"subject":[],"subject":[`},
		{"trailing statement", `{"_type":`, `{} {"_type":`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mutated := strings.Replace(statement, tt.old, tt.new, 1)
			if mutated == statement {
				t.Fatal("mutation did not change the fixture")
			}
			envelope := testDSSEEnvelope(private, testDSSEType, mutated)
			if got, valid := verifier.Verify(envelope, buildSubject, buildDigest); valid || got != "" {
				t.Fatalf("Verify = %q, %t, want empty digest and failure", got, valid)
			}
		})
	}
}

func TestAttestationVerifierRejectsEnvelopes(t *testing.T) {
	policy, private := testAttestationPolicy()
	verifier, err := NewAttestationVerifier(policy)
	if err != nil {
		t.Fatal(err)
	}
	statement := testAttestationStatement()
	envelope := testDSSEEnvelope(private, testDSSEType, statement)
	encoded := string(envelope)
	otherPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	bodyOnlySignature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(statement)))
	var object struct {
		Payload    string `json:"payload"`
		Signatures []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(envelope, &object); err != nil || len(object.Signatures) != 1 {
		t.Fatalf("cannot parse DSSE fixture: %v", err)
	}
	signature := object.Signatures[0].Sig
	secondSignature := fmt.Sprintf(`{"keyid":%q,"sig":%q}`, buildKeyID, signature)
	for _, tt := range []struct {
		name     string
		envelope []byte
	}{
		{"wrong key", testDSSEEnvelope(otherPrivate, testDSSEType, statement)},
		{"wrong algorithm input", []byte(strings.Replace(encoded, signature, bodyOnlySignature, 1))},
		{"wrong payload type", testDSSEEnvelope(private, "application/json", statement)},
		{"wrong key ID", []byte(strings.Replace(encoded, buildKeyID, "other-key", 1))},
		{"trailing data", []byte(encoded + " {}")},
		{"duplicate key", []byte(`{"payload":"fake",` + encoded[1:])},
		{"unknown key", []byte(`{"publicKey":"untrusted",` + encoded[1:])},
		{"two signatures", []byte(strings.Replace(encoded, `"signatures":[`, `"signatures":[`+secondSignature+`,`, 1))},
		{"signature wrong JSON type", []byte(strings.Replace(encoded, fmt.Sprintf(`%q`, signature), `42`, 1))},
		{"truncated signature", []byte(strings.Replace(encoded, signature, base64.StdEncoding.EncodeToString([]byte("short")), 1))},
		{"noncanonical signature base64", []byte(strings.Replace(encoded, signature, signature[:6]+`\n`+signature[6:], 1))},
		{"noncanonical payload base64", []byte(strings.Replace(encoded, object.Payload, object.Payload[:6]+`\r`+object.Payload[6:], 1))},
		{"noncanonical padding", []byte(strings.Replace(encoded, signature, strings.TrimRight(signature, "="), 1))},
		{"oversized envelope", bytes.Repeat([]byte{' '}, MaxAttestationBytes+1)},
		{"invalid UTF-8", append([]byte{0xff}, envelope...)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, valid := verifier.Verify(tt.envelope, buildSubject, buildDigest); valid || got != "" {
				t.Fatalf("Verify = %q, %t, want empty digest and failure", got, valid)
			}
		})
	}
}

func TestAttestationVerifierRejectsInvalidPolicy(t *testing.T) {
	identity := append(ed25519.PublicKey{1}, make([]byte, ed25519.PublicKeySize-1)...)
	tests := []struct {
		name   string
		mutate func(*AttestationPolicy)
	}{
		{"missing key", func(policy *AttestationPolicy) { policy.Key = nil }},
		{"small-order key", func(policy *AttestationPolicy) { policy.Key = identity }},
		{"missing key ID", func(policy *AttestationPolicy) { policy.KeyID = "" }},
		{"relative source URI", func(policy *AttestationPolicy) { policy.SourceURI = "engineering/worker" }},
		{"source credentials", func(policy *AttestationPolicy) { policy.SourceURI = "https://user:password@git.example.test/worker" }},
		{"missing builder", func(policy *AttestationPolicy) { policy.BuilderID = "" }},
		{"malformed build type", func(policy *AttestationPolicy) { policy.BuildType = "https://builder.example.test/contains space" }},
		{"missing allowlist", func(policy *AttestationPolicy) { policy.ExternalParameters = nil }},
		{"array allowlist", func(policy *AttestationPolicy) { policy.ExternalParameters = json.RawMessage(`[]`) }},
		{"duplicate allowlist", func(policy *AttestationPolicy) { policy.ExternalParameters = json.RawMessage(`{"a":0,"a":1}`) }},
		{"trailing allowlist", func(policy *AttestationPolicy) { policy.ExternalParameters = json.RawMessage(`{} {}`) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy, _ := testAttestationPolicy()
			tt.mutate(&policy)
			if verifier, err := NewAttestationVerifier(policy); err == nil || verifier != nil {
				t.Fatalf("NewAttestationVerifier = %v, %v, want a configuration error", verifier, err)
			}
		})
	}
}

func testAttestationPolicy() (AttestationPolicy, ed25519.PrivateKey) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	return AttestationPolicy{
		SourceURI: buildSource, BuilderID: buildBuilder, BuildType: buildType, KeyID: buildKeyID,
		Key:                private.Public().(ed25519.PublicKey),
		ExternalParameters: json.RawMessage(`{"level":9007199254740992,"options":[true,{"flag":"ready"}]}`),
	}, private
}

func testAttestationStatement() string {
	return fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1",
		"subject":[{"name":%q,"digest":{"sha256":%q}}],"predicateType":"https://slsa.dev/provenance/v1",
		"predicate":{"buildDefinition":{
			"externalParameters":{"options":[true,{"flag":"ready"}],"level":9007199254740992},
			"buildType":%q,"resolvedDependencies":[{"uri":"pkg:docker/base@1.0","digest":{"sha256":%q}},{"uri":%q,"digest":{"gitCommit":%q}}]},
			"runDetails":{"builder":{"id":%q,"version":{"runner":"1"}},
				"metadata":{"invocationId":"job-42","finishedOn":"2026-12-04T00:00:00.012Z"},
				"byproducts":[{"name":"build-log","digest":{"sha256":%q}}]}}}`,
		buildSubject, strings.TrimPrefix(buildDigest, "sha256:"), buildType, strings.Repeat("c", 64), buildSource, buildCommit, buildBuilder, strings.Repeat("a", 64))
}

func testDSSEEnvelope(private ed25519.PrivateKey, payloadType, payload string) []byte {
	pae := strings.Join([]string{"DSSEv1", strconv.Itoa(len(payloadType)), payloadType, strconv.Itoa(len(payload)), payload}, " ")
	sig := ed25519.Sign(private, []byte(pae))
	return []byte(fmt.Sprintf(`{"payloadType":%q,"payload":%q,"signatures":[{"keyid":%q,"sig":%q}]}`,
		payloadType, base64.StdEncoding.EncodeToString([]byte(payload)), buildKeyID, base64.StdEncoding.EncodeToString(sig)))
}
