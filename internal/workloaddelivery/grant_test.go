// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/gowebpki/jcs"
)

func TestVerifyWorkloadGrant(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, int64(500*time.Millisecond)).UTC()
	issued := now.Truncate(time.Second)
	expires := issued.Add(20 * time.Second)
	expected := grantExpectation{
		Scope: Scope{
			InstallationID: "installation-a", ClusterID: "cluster-a", AccountID: "account-a",
			ProjectID: "project-a", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg",
			ComponentID: "api", NamespaceUID: "31234567-89ab-4def-8123-0123456789ab",
			ServiceAccountUID: "41234567-89ab-4def-8123-0123456789ab", ProfileID: "profile-a",
			ProfileDigest: "sha256:" + strings.Repeat("a", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("b", 64),
			VaultNamespace: "tenant-a", AssignmentGeneration: "5", Revision: "9",
		},
		Reference: Reference{Path: "services/data/account-a/db", Version: "17"},
		PodUID:    "11234567-89ab-4def-8123-0123456789ab", AttemptID: "21234567-89ab-4def-8123-0123456789ab",
		Audience: "vault:workloads", Issuer: "https://kaname.example/workload-grants", SubjectID: "service_account:workload-a",
		KeyID: "workload-grant-key.1",
	}
	header, claims := workloadGrantTestWire(expected, issued, expires)
	encodedHeader := canonicalWorkloadGrantTestJSON(t, header)
	encodedClaims := canonicalWorkloadGrantTestJSON(t, claims)
	raw := signWorkloadGrantTestJSON(t, key, encodedHeader, encodedClaims)
	if actual, jti, err := verifyGrant(raw, &key.PublicKey, expected, now); err != nil || !actual.Equal(expires) || jti != claims["jti"] {
		t.Fatalf("verification of a version 17 grant = (%v, %v), want expiry %v and signed token ID", actual, err, expires)
	}

	t.Run("Vault root namespace and large physical version", func(t *testing.T) {
		root := expected
		root.Scope.VaultNamespace = ""
		root.Reference.Version = "9007199254740993"
		grant := signWorkloadGrant(t, key, root, issued, expires)
		if _, _, err := verifyGrant(grant, &key.PublicKey, root, now); err != nil {
			t.Fatalf("valid grant for Vault root: %v", err)
		}
	})

	for _, test := range []struct {
		name   string
		change func(*grantExpectation)
	}{
		{"issuer", func(w *grantExpectation) { w.Issuer += "/other" }},
		{"audience", func(w *grantExpectation) { w.Audience += ":other" }},
		{"subject", func(w *grantExpectation) { w.SubjectID += "-other" }},
		{"pod UID", func(w *grantExpectation) { w.PodUID = w.AttemptID }},
		{"attempt ID", func(w *grantExpectation) { w.AttemptID = w.PodUID }},
		{"namespace UID", func(w *grantExpectation) { w.Scope.NamespaceUID = w.Scope.ServiceAccountUID }},
		{"service account UID", func(w *grantExpectation) { w.Scope.ServiceAccountUID = w.Scope.NamespaceUID }},
		{"project", func(w *grantExpectation) { w.Scope.ProjectID += "-other" }},
		{"Vault namespace", func(w *grantExpectation) { w.Scope.VaultNamespace = "tenant-b" }},
		{"generation", func(w *grantExpectation) { w.Scope.AssignmentGeneration = "6" }},
		{"revision", func(w *grantExpectation) { w.Scope.Revision = "10" }},
		{"path", func(w *grantExpectation) { w.Reference.Path += "/other" }},
		{"version", func(w *grantExpectation) { w.Reference.Version = "18" }},
	} {
		t.Run("wrong "+test.name, func(t *testing.T) {
			changed := expected
			test.change(&changed)
			assertInvalidWorkloadGrant(t, raw, &key.PublicKey, changed, now)
		})
	}

	for _, test := range []struct {
		name string
		from string
		to   string
	}{
		{"extra audience", `"aud":["vault:workloads"]`, `"aud":["vault:workloads","vault:other"]`},
		{"scalar audience", `"aud":["vault:workloads"]`, `"aud":"vault:workloads"`},
		{"wrong token schema", `"sv":1`, `"sv":2`},
		{"wrong token ID type", `"jti":"` + claims["jti"].(string) + `"`, `"jti":"` + ids.NewID("usr") + `"`},
		{"wrong RAR type", `"type":"vault:path_access"`, `"type":"vault:other"`},
		{"extra RAR capability", `"capabilities":["read"]`, `"capabilities":["read","update"]`},
		{"extra required parameter", `"required_parameters":["version"]`, `"required_parameters":["version","other"]`},
		{"extra allowed parameter", `"allowed_parameters":{"version":["17"]}`, `"allowed_parameters":{"other":[],"version":["17"]}`},
		{"extra allowed version", `"version":["17"]`, `"version":["17","18"]`},
		{"empty allowed versions", `"version":["17"]`, `"version":[]`},
		{"empty required parameters", `"required_parameters":["version"]`, `"required_parameters":[]`},
		{"empty capability", `"capabilities":["read"]`, `"capabilities":[]`},
		{"duplicate scope member", `"clusterId":"cluster-a"`, `"clusterId":"cluster-a","clusterId":"cluster-a"`},
		{"unknown scope member", `"clusterId":"cluster-a"`, `"clusterId":"cluster-a","cluster_id":"cluster-a"`},
		{"duplicate allowed parameter member", `"version":["17"]`, `"version":["17"],"version":["17"]`},
		{"duplicate claim", `"sv":1`, `"sv":1,"sv":1`},
		{"noncanonical claim", `"sv":1`, `"sv": 1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			altered := strings.Replace(encodedClaims, test.from, test.to, 1)
			if altered == encodedClaims {
				t.Fatal("fixture did not change")
			}
			grant := signWorkloadGrantTestJSON(t, key, encodedHeader, altered)
			assertInvalidWorkloadGrant(t, grant, &key.PublicKey, expected, now)
		})
	}

	for _, test := range []struct {
		name string
		from string
		to   string
	}{
		{"wrong typ", `"typ":"at+jwt"`, `"typ":"JWT"`},
		{"wrong algorithm", `"alg":"RS256"`, `"alg":"PS256"`},
		{"wrong key ID", expected.KeyID, "other-key"},
		{"hint for unpinned key", `"kid":`, `"jku":"https://keys.example/","kid":`},
	} {
		t.Run(test.name, func(t *testing.T) {
			altered := strings.Replace(encodedHeader, test.from, test.to, 1)
			if altered == encodedHeader {
				t.Fatal("fixture did not change")
			}
			grant := signWorkloadGrantTestJSON(t, key, altered, encodedClaims)
			assertInvalidWorkloadGrant(t, grant, &key.PublicKey, expected, now)
		})
	}

	t.Run("only one authorization detail", func(t *testing.T) {
		details := claims["authorization_details"].([]map[string]any)
		for _, replacement := range [][]map[string]any{{}, {details[0], details[0]}} {
			_, altered := workloadGrantTestWire(expected, issued, expires)
			altered["authorization_details"] = replacement
			grant := signWorkloadGrantTestJSON(t, key, encodedHeader, canonicalWorkloadGrantTestJSON(t, altered))
			assertInvalidWorkloadGrant(t, grant, &key.PublicKey, expected, now)
		}
	})

	t.Run("noncanonical physical version", func(t *testing.T) {
		for _, version := range []string{"0", "+17", "017", "9223372036854775808"} {
			changed := expected
			changed.Reference.Version = version
			grant := signWorkloadGrant(t, key, changed, issued, expires)
			assertInvalidWorkloadGrant(t, grant, &key.PublicKey, changed, now)
		}
	})

	t.Run("signature, key, and compact form", func(t *testing.T) {
		parts := strings.Split(raw, ".")
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		signature[len(signature)-1] ^= 1
		parts[2] = base64.RawURLEncoding.EncodeToString(signature)
		assertInvalidWorkloadGrant(t, strings.Join(parts, "."), &key.PublicKey, expected, now)
		wrongKey := &rsa.PublicKey{N: new(big.Int).Add(key.N, big.NewInt(2)), E: key.E}
		assertInvalidWorkloadGrant(t, raw, wrongKey, expected, now)
		assertInvalidWorkloadGrant(t, raw, &rsa.PublicKey{}, expected, now)
		assertInvalidWorkloadGrant(t, raw+"\n", &key.PublicKey, expected, now)
		assertInvalidWorkloadGrant(t, raw+"=", &key.PublicKey, expected, now)
	})

	t.Run("oversized signed grant", func(t *testing.T) {
		large := expected
		large.Issuer += strings.Repeat("a", maxWorkloadGrantBytes)
		grant := signWorkloadGrant(t, key, large, issued, expires)
		assertInvalidWorkloadGrant(t, grant, &key.PublicKey, large, now)
	})

	t.Run("time window", func(t *testing.T) {
		assertInvalidWorkloadGrant(t, raw, &key.PublicKey, expected, expires)
		future := signWorkloadGrant(t, key, expected, issued.Add(time.Second), expires)
		assertInvalidWorkloadGrant(t, future, &key.PublicKey, expected, now)
		tooLong := signWorkloadGrant(t, key, expected, issued, expires.Add(time.Second))
		assertInvalidWorkloadGrant(t, tooLong, &key.PublicKey, expected, now)
		_, altered := workloadGrantTestWire(expected, issued, expires)
		altered["nbf"] = issued.Unix() - 1
		grant := signWorkloadGrantTestJSON(t, key, encodedHeader, canonicalWorkloadGrantTestJSON(t, altered))
		assertInvalidWorkloadGrant(t, grant, &key.PublicKey, expected, now)
	})
}

func assertInvalidWorkloadGrant(t *testing.T, raw string, key *rsa.PublicKey, expected grantExpectation, now time.Time) {
	t.Helper()
	if expires, jti, err := verifyGrant(raw, key, expected, now); err != errInvalidWorkloadGrant || !expires.IsZero() || jti != "" {
		t.Fatalf("invalid grant verification = (%v, %v), want zero expiry, empty token ID and fixed error", expires, err)
	}
}

func signWorkloadGrant(t *testing.T, key *rsa.PrivateKey, expected grantExpectation, issuedAt, expiresAt time.Time) string {
	t.Helper()
	header, claims := workloadGrantTestWire(expected, issuedAt, expiresAt)
	return signWorkloadGrantTestJSON(t, key, canonicalWorkloadGrantTestJSON(t, header), canonicalWorkloadGrantTestJSON(t, claims))
}

func workloadGrantTestWire(expected grantExpectation, issuedAt, expiresAt time.Time) (map[string]any, map[string]any) {
	header := map[string]any{"alg": "RS256", "kid": expected.KeyID, "typ": "at+jwt"}
	claims := map[string]any{
		"sv": 1, "iss": expected.Issuer, "sub": expected.SubjectID, "aud": []string{expected.Audience}, "jti": ids.NewID("tok"),
		"iat": issuedAt.Unix(), "nbf": issuedAt.Unix(), "exp": expiresAt.Unix(),
		"scope": expected.Scope, "pod_uid": expected.PodUID, "attempt_id": expected.AttemptID,
		"authorization_details": []map[string]any{{
			"type": "vault:path_access", "path": expected.Reference.Path, "capabilities": []string{"read"},
			"required_parameters": []string{"version"}, "allowed_parameters": map[string][]string{"version": {expected.Reference.Version}},
		}},
	}
	return header, claims
}

func canonicalWorkloadGrantTestJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return string(canonical)
}

func signWorkloadGrantTestJSON(t *testing.T, key *rsa.PrivateKey, header, payload string) string {
	t.Helper()
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString([]byte(header)) + "." + encoding.EncodeToString([]byte(payload))
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + encoding.EncodeToString(signature)
}
