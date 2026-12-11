// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	testGrantIssuer      = "https://kaname.example/vault-grants"
	testGrantAudience    = "vault:iori-installation"
	testGrantKID         = "vault-key.1"
	testGrantJTI         = "01234567-89ab-4def-8123-0123456789ab"
	testGrantAttemptID   = "11234567-89ab-4def-8123-0123456789ab"
	testGrantMetadataJTI = "21234567-89ab-4def-8123-0123456789ab"
	testGrantRoleJTI     = "31234567-89ab-4def-8123-0123456789ab"
)

type grantFixture struct {
	key      *rsa.PrivateKey
	verifier *GrantVerifier
	header   map[string]any
	claims   map[string]any
	expected GrantExpectation
	now      time.Time
	expiry   time.Time
}

func newGrantFixture(t *testing.T) grantFixture {
	t.Helper()
	key := testGrantKey(t)
	verifier, err := NewGrantVerifier(GrantVerifierConfig{
		Issuer: testGrantIssuer, Audience: testGrantAudience, KeyID: testGrantKID, PublicKey: &key.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_800_000_000, int64(100*time.Millisecond)).UTC()
	now := start.Add(1200 * time.Millisecond)
	issued := now.Truncate(time.Second)
	expiry := time.Unix(start.Unix()+2, 0).UTC()
	scope := Scope{
		InstallationID: "iori-a", SubjectID: "user:usr-a", ClientID: "client-a", AttemptID: testGrantAttemptID,
		RPC: "/iori.kacho.cloud.v1.SecretService/ReadValue", AuthzObject: "iori_secret:ise-0123456789abcdefg", Relation: "v_readsecretvalue",
		AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-0123456789abcdefg",
		EnvironmentID: "ien-0123456789abcdefg", Kind: "secret", ResourceID: "ise-0123456789abcdefg",
		ExpectedVersion: "0", Version: "2", Purpose: vaultkv.PurposeRead, Operation: vaultkv.OperationDataRead,
		VaultPath: "account-a/project-a/ien-0123456789abcdefg/secret/ise-0123456789abcdefg/2",
		Role:      "iori-r1-" + strings.Repeat("a", 64), ACLDigest: "sha256:" + strings.Repeat("b", 64),
		VaultAudience: testGrantAudience, ActorExpiresAt: expiry.Add(time.Hour),
	}
	return grantFixture{
		key: key, verifier: verifier, now: now, expiry: expiry,
		header: map[string]any{"alg": "RS256", "kid": testGrantKID, "typ": "iori-vault-grant+jwt"},
		claims: map[string]any{
			"sv": 1, "iss": testGrantIssuer, "aud": testGrantAudience, "jti": testGrantJTI,
			"iat": now.Unix(), "nbf": now.Unix(), "exp": expiry.Unix(),
			"sub": scope.SubjectID, "client_id": scope.ClientID, "installation_id": scope.InstallationID,
			"attempt_id": scope.AttemptID, "rpc": scope.RPC, "authz_object": scope.AuthzObject, "relation": scope.Relation,
			"account_id": scope.AccountID, "project_id": scope.ProjectID, "application_id": scope.ApplicationID,
			"environment_id": scope.EnvironmentID, "kind": scope.Kind, "resource_id": scope.ResourceID,
			"expected_version": scope.ExpectedVersion, "version": scope.Version, "vault_purpose": string(scope.Purpose),
			"vault_op": string(scope.Operation), "vault_path": scope.VaultPath, "role": scope.Role, "acl_digest": scope.ACLDigest,
		},
		expected: GrantExpectation{
			Scope: scope,
			GrantWindow: GrantWindow{
				StartedAt: start, Deadline: start.Add(3 * time.Second),
				MetadataIssuedAt: issued, MetadataExpiresAt: expiry,
				RoleIssuedAt: issued, RoleExpiresAt: expiry, RoleObservedAt: now.Add(-50 * time.Millisecond),
				MetadataJTI: testGrantMetadataJTI, RoleJTI: testGrantRoleJTI,
			},
		},
	}
}

func TestGrantVerifierChecksSignatureAndClosedCanonicalFormat(t *testing.T) {
	fixture := newGrantFixture(t)
	header := canonicalGrantTestJSON(t, fixture.header)
	payload := canonicalGrantTestJSON(t, fixture.claims)
	signed := signGrantTest(t, fixture.key, header, payload)
	if err := fixture.verifier.Verify(signed, fixture.expiry, fixture.expected, fixture.now); err != nil {
		t.Fatalf("valid read grant: %v", err)
	}

	without := maps.Clone(fixture.claims)
	delete(without, "client_id")
	for _, test := range []struct {
		name    string
		header  string
		payload string
	}{
		{"wrong algorithm", strings.Replace(header, "RS256", "PS256", 1), payload},
		{"wrong key ID", strings.Replace(header, testGrantKID, "wrong-key", 1), payload},
		{"wrong type", strings.Replace(header, "iori-vault-grant+jwt", "JWT", 1), payload},
		{"unapproved key URL", canonicalGrantTestJSON(t, map[string]any{"alg": "RS256", "kid": testGrantKID, "typ": "iori-vault-grant+jwt", "jku": "https://elsewhere.example/keys"}), payload},
		{"duplicate header member", strings.Replace(header, `"alg":"RS256"`, `"alg":"RS256","alg":"RS256"`, 1), payload},
		{"noncanonical header", " " + header, payload},
		{"unknown claim", header, strings.TrimSuffix(payload, "}") + `,"zzz":0}`},
		{"duplicate claim", header, strings.Replace(payload, `"sv":1`, `"sv":1,"sv":1`, 1)},
		{"missing claim", header, canonicalGrantTestJSON(t, without)},
		{"null claim", header, strings.Replace(payload, `"client_id":"client-a"`, `"client_id":null`, 1)},
		{"incorrect claim case", header, strings.Replace(payload, `"client_id"`, `"Client_id"`, 1)},
		{"noncanonical claim encoding", header, " " + payload},
		{"array audience", header, strings.Replace(payload, `"aud":"`+testGrantAudience+`"`, `"aud":["`+testGrantAudience+`"]`, 1)},
		{"wrong issuer", header, strings.Replace(payload, testGrantIssuer, "https://elsewhere.example/issuer", 1)},
		{"wrong audience", header, strings.Replace(payload, testGrantAudience, "vault:other-installation", 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := signGrantTest(t, fixture.key, test.header, test.payload)
			if err := fixture.verifier.Verify(raw, fixture.expiry, fixture.expected, fixture.now); err != ErrInvalidGrant {
				t.Fatalf("verification error = %v, want %v", err, ErrInvalidGrant)
			}
		})
	}
	parts := strings.Split(signed, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sig[len(sig)-1] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	if err := fixture.verifier.Verify(strings.Join(parts, "."), fixture.expiry, fixture.expected, fixture.now); err != ErrInvalidGrant {
		t.Fatalf("altered RSA signature: %v", err)
	}
	wrongKey := &rsa.PublicKey{N: new(big.Int).Add(fixture.key.N, big.NewInt(2)), E: fixture.key.E}
	verifier, err := NewGrantVerifier(GrantVerifierConfig{
		Issuer: testGrantIssuer, Audience: testGrantAudience, KeyID: testGrantKID, PublicKey: wrongKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongKey.N.Set(fixture.key.N)
	if err := verifier.Verify(signed, fixture.expiry, fixture.expected, fixture.now); err != ErrInvalidGrant {
		t.Fatalf("grant verified with a different pinned key: %v", err)
	}
}

func TestGrantVerifierBindsAllScopeClaimsAndMutationFields(t *testing.T) {
	fixture := newGrantFixture(t)
	header := canonicalGrantTestJSON(t, fixture.header)
	for _, field := range []string{
		"sub", "client_id", "installation_id", "attempt_id", "rpc", "authz_object", "relation", "account_id",
		"project_id", "application_id", "environment_id", "kind", "resource_id", "expected_version", "version",
		"vault_purpose", "vault_op", "vault_path", "role", "acl_digest",
	} {
		t.Run(field, func(t *testing.T) {
			claims := maps.Clone(fixture.claims)
			claims[field] = "other"
			raw := signGrantTest(t, fixture.key, header, canonicalGrantTestJSON(t, claims))
			if err := fixture.verifier.Verify(raw, fixture.expiry, fixture.expected, fixture.now); err != ErrInvalidGrant {
				t.Fatalf("accepted a changed scope claim: %v", err)
			}
		})
	}
	unexpectedIntent := maps.Clone(fixture.claims)
	unexpectedIntent["intent_id"] = "ior-unexpected"
	raw := signGrantTest(t, fixture.key, header, canonicalGrantTestJSON(t, unexpectedIntent))
	if err := fixture.verifier.Verify(raw, fixture.expiry, fixture.expected, fixture.now); err != ErrInvalidGrant {
		t.Fatalf("read grant with mutation-only member: %v", err)
	}

	expected := fixture.expected
	expected.Purpose, expected.Operation = vaultkv.PurposeWrite, vaultkv.OperationCASCreate
	expected.RPC = "/iori.kacho.cloud.v1.SecretService/Update"
	expected.Relation = "v_updatesecret"
	expected.ExpectedVersion = "1"
	expected.IntentID = "ior-0123456789abcdefg"
	expected.OperationID = "ior-0123456789abcdefg"
	expected.MarkerDigest = "sha256:" + strings.Repeat("c", 64)
	claims := maps.Clone(fixture.claims)
	claims["vault_purpose"] = string(expected.Purpose)
	claims["vault_op"] = string(expected.Operation)
	claims["rpc"] = expected.RPC
	claims["relation"] = expected.Relation
	claims["expected_version"] = expected.ExpectedVersion
	claims["intent_id"] = expected.IntentID
	claims["operation_id"] = expected.OperationID
	claims["marker_digest"] = expected.MarkerDigest
	raw = signGrantTest(t, fixture.key, header, canonicalGrantTestJSON(t, claims))
	if err := fixture.verifier.Verify(raw, fixture.expiry, expected, fixture.now); err != nil {
		t.Fatalf("valid mutation grant: %v", err)
	}
	for _, field := range []string{"intent_id", "operation_id", "marker_digest"} {
		t.Run("missing "+field, func(t *testing.T) {
			incomplete := maps.Clone(claims)
			delete(incomplete, field)
			if err := fixture.verifier.Verify(signGrantTest(t, fixture.key, header, canonicalGrantTestJSON(t, incomplete)),
				fixture.expiry, expected, fixture.now); err != ErrInvalidGrant {
				t.Fatalf("incomplete mutation grant: %v", err)
			}
		})
	}
}

func TestGrantVerifierRejectsWrongLifetimeAndReusedIdentifiers(t *testing.T) {
	fixture := newGrantFixture(t)
	header := canonicalGrantTestJSON(t, fixture.header)
	for _, test := range []struct {
		name   string
		mutate func(map[string]any, *GrantExpectation, *time.Time, *time.Time)
	}{
		{"role proof expires sooner", func(_ map[string]any, e *GrantExpectation, expiry, _ *time.Time) {
			e.RoleExpiresAt = expiry.Add(-time.Millisecond)
		}},
		{"metadata proof expires sooner", func(_ map[string]any, e *GrantExpectation, expiry, _ *time.Time) {
			e.MetadataExpiresAt = expiry.Add(-time.Millisecond)
		}},
		{"actor expires sooner", func(_ map[string]any, e *GrantExpectation, expiry, _ *time.Time) {
			e.ActorExpiresAt = expiry.Add(-time.Millisecond)
		}},
		{"deadline rounds down", func(_ map[string]any, e *GrantExpectation, expiry, _ *time.Time) {
			e.Deadline = expiry.Add(-time.Millisecond)
		}},
		{"response expiry differs", func(_ map[string]any, _ *GrantExpectation, expiry, _ *time.Time) {
			*expiry = expiry.Add(time.Nanosecond)
		}},
		{"expired at exact boundary", func(_ map[string]any, _ *GrantExpectation, expiry, now *time.Time) {
			*now = *expiry
		}},
		{"issued before attempt", func(c map[string]any, e *GrantExpectation, _, _ *time.Time) {
			c["iat"], c["nbf"] = e.StartedAt.Unix()-1, e.StartedAt.Unix()-1
		}},
		{"issued before role observation", func(c map[string]any, e *GrantExpectation, _, _ *time.Time) {
			c["iat"], c["nbf"] = e.StartedAt.Unix(), e.StartedAt.Unix()
			e.MetadataIssuedAt = e.StartedAt.Truncate(time.Second)
		}},
		{"issued before role proof issuance", func(c map[string]any, e *GrantExpectation, _, _ *time.Time) {
			c["iat"], c["nbf"] = e.StartedAt.Unix(), e.StartedAt.Unix()
			e.MetadataIssuedAt = e.StartedAt.Truncate(time.Second)
			e.RoleObservedAt = e.StartedAt
		}},
		{"issued before metadata proof issuance", func(c map[string]any, e *GrantExpectation, _, _ *time.Time) {
			c["iat"], c["nbf"] = e.StartedAt.Unix(), e.StartedAt.Unix()
			e.RoleIssuedAt = e.StartedAt.Truncate(time.Second)
			e.RoleObservedAt = e.StartedAt
		}},
		{"missing role observation", func(_ map[string]any, e *GrantExpectation, _, _ *time.Time) {
			e.RoleObservedAt = time.Time{}
		}},
		{"nbf differs", func(c map[string]any, _ *GrantExpectation, _, now *time.Time) {
			c["nbf"] = now.Unix() - 1
		}},
		{"issued in the future", func(_ map[string]any, e *GrantExpectation, _, now *time.Time) {
			*now = now.Add(-500 * time.Millisecond)
			e.RoleObservedAt = now.Add(-time.Millisecond)
		}},
		{"reused attempt ID", func(c map[string]any, _ *GrantExpectation, _, _ *time.Time) {
			c["jti"] = testGrantAttemptID
		}},
		{"reused role JTI", func(c map[string]any, _ *GrantExpectation, _, _ *time.Time) {
			c["jti"] = testGrantRoleJTI
		}},
		{"reused metadata JTI", func(c map[string]any, _ *GrantExpectation, _, _ *time.Time) {
			c["jti"] = testGrantMetadataJTI
		}},
		{"malformed JTI", func(c map[string]any, _ *GrantExpectation, _, _ *time.Time) {
			c["jti"] = strings.ToUpper(testGrantJTI)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims, expected, expiry, now := maps.Clone(fixture.claims), fixture.expected, fixture.expiry, fixture.now
			test.mutate(claims, &expected, &expiry, &now)
			raw := signGrantTest(t, fixture.key, header, canonicalGrantTestJSON(t, claims))
			if err := fixture.verifier.Verify(raw, expiry, expected, now); err != ErrInvalidGrant {
				t.Fatalf("verification error = %v, want %v", err, ErrInvalidGrant)
			}
		})
	}
}

func canonicalGrantTestJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	result, err := jcs.Transform(data)
	if err != nil {
		t.Fatal(err)
	}
	return string(result)
}

func signGrantTest(t *testing.T, key *rsa.PrivateKey, header, claims string) string {
	t.Helper()
	encoded := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	digest := sha256.Sum256([]byte(encoded))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func testGrantKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	// These primes are public test fixtures. They make JWT bytes reproducible.
	p, _ := new(big.Int).SetString("E767A12C9AD8DFAB96128AEEB34F95AB7119BCC2B3BF907A77838DF5C238B924F34AB42E29CC6F84448EF868519B6837F175638A82FB5A5C894EC3D075A58B75246A222E8AB973DEDE32EB8C033F02717805FED7E9E23EE167DFA65CF67A56A118C14AFFD3DA8536553520F21C025DA34219BAF2182B2E54BA83B67CFB64EDED", 16)
	q, _ := new(big.Int).SetString("DEAE5C9654540ECACACF821211C08DBC14510DEF377DC6C0A2D194C1BC789E31E89C3EC04E3EFD994F81623279B9005BE00BEC6010C0355CDDD6C6EF7209CE8AFFF7378F0D1169522E816E910F026C94A407C3CF4325D4AA10A2A28D7FB5930A6E09A841DB3C4C44BB69A03906BA8FE4A8D8F84EEBCA762326FAFAD8B81E26AD", 16)
	one, exponent := big.NewInt(1), big.NewInt(65537)
	totient := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: int(exponent.Int64())},
		D:         new(big.Int).ModInverse(exponent, totient),
		Primes:    []*big.Int{p, q},
	}
	if err := key.Validate(); err != nil {
		t.Fatal(err)
	}
	key.Precompute()
	return key
}
