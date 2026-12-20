// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioricred

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

const (
	fixtureIssuer   = "https://kaname.example.org"
	fixtureAudience = "https://iori.example.org"
	fixtureClient   = "portal-client"
	fixtureSAClient = "soc_test"
	fixtureKeyID    = "signing:test-1"
)

func verifierFixture(t *testing.T, publicKey crypto.PublicKey, algorithm string) *Verifier {
	t.Helper()
	raw, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(protectedFixtureDir(t), "kaname-signing.pub")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}
	verifier, err := New(Config{
		Issuer: fixtureIssuer, Audience: fixtureAudience, PortalClientID: fixtureClient,
		ServiceAccountClients: map[string]string{fixtureSAClient: "sva_test"},
		Keys:                  []KeyConfig{{ID: fixtureKeyID, Algorithm: algorithm, PEMFile: path}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func humanClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": fixtureIssuer, "aud": []string{fixtureAudience}, "sub": "usr_test", "jti": "tok_test",
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(),
		"kaname_principal_type": "user", "kaname_principal_id": "usr_test",
		"client_id": fixtureClient, "acr": "2", "auth_time": now.Add(-2 * time.Minute).Unix(),
	}
}

func serviceClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": fixtureIssuer, "aud": []string{fixtureAudience}, "sub": "sva_test", "jti": "tok_test",
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(),
		"kaname_principal_type": "service_account", "kaname_principal_id": "sva_test",
		"kaname_sa_key_id": fixtureSAClient, "kaname_external_id": fixtureSAClient,
		"kaname_account_id": "acc_test", "kaname_active_account": "acc_test",
	}
}

func jwtFixture(t *testing.T, signer crypto.Signer, header map[string]any, claims any) string {
	t.Helper()
	marshaledHeader, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	marshaledClaims, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString(marshaledHeader) + "." + encoding.EncodeToString(marshaledClaims)
	digest := sha256.Sum256([]byte(input))
	var signature []byte
	switch key := signer.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
	case *rsa.PrivateKey:
		signature, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
	case ed25519.PrivateKey:
		signature = ed25519.Sign(key, []byte(input))
	default:
		t.Fatal("unsupported fixture signing key")
	}
	return input + "." + encoding.EncodeToString(signature)
}

func accessHeader(algorithm string) map[string]any {
	return map[string]any{"typ": tokenpolicy.TokenTypeAccess, "alg": algorithm, "kid": fixtureKeyID}
}

func TestRSAModulusSizeBoundary(t *testing.T) {
	for _, tc := range []struct {
		bits int
		want bool
	}{
		{2047, false},
		{2048, true},
		{2049, true},
	} {
		modulus := big.NewInt(1)
		modulus.SetBit(modulus, tc.bits-1, 1)
		key := &rsa.PublicKey{N: modulus, E: 65537}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = New(Config{
			Issuer: fixtureIssuer, Audience: fixtureAudience, PortalClientID: fixtureClient,
			Keys: []KeyConfig{{ID: fixtureKeyID, Algorithm: tokenpolicy.AlgRS256, PEMFile: "fixture-key"}},
			ReadKeyPEM: func(string, int) ([]byte, error) {
				return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
			},
		})
		if (err == nil) != tc.want {
			t.Errorf("%d-bit RSA modulus: %v, want accepted=%v", tc.bits, err, tc.want)
		}
	}
}

func TestKanameClaimsAndPinnedAlgorithms(t *testing.T) {
	for _, algorithm := range tokenpolicy.Algorithms() {
		t.Run(algorithm, func(t *testing.T) {
			var key crypto.Signer
			var err error
			switch algorithm {
			case tokenpolicy.AlgES256:
				key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			case tokenpolicy.AlgRS256:
				key, err = rsa.GenerateKey(rand.Reader, 2048)
			case tokenpolicy.AlgEdDSA:
				_, key, err = ed25519.GenerateKey(rand.Reader)
			}
			if err != nil {
				t.Fatal(err)
			}
			verifier := verifierFixture(t, key.Public(), algorithm)
			now := time.Now().Truncate(time.Second)
			for _, identity := range []struct {
				subject string
				client  string
				acr     string
				claims  map[string]any
			}{
				{"user:usr_test", fixtureClient, "2", humanClaims(now)},
				{"service_account:sva_test", fixtureSAClient, "", serviceClaims(now)},
			} {
				raw := jwtFixture(t, key, accessHeader(algorithm), identity.claims)
				verified, err := verifier.Verify(raw)
				if err != nil || verified.Credential.SubjectID != identity.subject ||
					verified.Credential.ClientID != identity.client || verified.Credential.Bearer != raw ||
					verified.ACR != identity.acr || !verified.ExpiresAt.Equal(now.Add(time.Minute)) {
					t.Errorf("unexpected verified %s identity or expiry, error %v", identity.subject, err)
				}
			}
		})
	}
}

func TestVerifierRejectsUnusableSignedTokens(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := verifierFixture(t, public, tokenpolicy.AlgEdDSA)
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name   string
		field  string
		value  any
		header bool
	}{
		{name: "expired", field: "exp", value: now.Add(-time.Second).Unix()},
		{name: "excessive lifetime", field: "exp", value: now.Add(tokenpolicy.MaxTokenTTL).Unix()},
		{name: "future issuance", field: "iat", value: now.Add(2 * time.Minute).Unix()},
		{name: "future activation", field: "nbf", value: now.Add(2 * time.Minute).Unix()},
		{name: "missing activation", field: "nbf", value: nil},
		{name: "wrong audience", field: "aud", value: []string{"https://other.example.org"}},
		{name: "wrong issuer", field: "iss", value: fixtureIssuer + "/"},
		{name: "unbound user client", field: "client_id", value: "other-client"},
		{name: "wrong subject", field: "sub", value: "usr_other"},
		{name: "invalid ACR", field: "acr", value: "bad-level"},
		{name: "wrong key id", field: "kid", value: "unknown-key", header: true},
		{name: "wrong algorithm", field: "alg", value: tokenpolicy.AlgES256, header: true},
		{name: "unsecured method", field: "alg", value: "none", header: true},
		{name: "client assertion", field: "typ", value: tokenpolicy.TokenTypeClientAssertion, header: true},
		{name: "presenter key", field: "jku", value: "https://other.example.org/keys", header: true},
		{name: "unknown critical header", field: "crit", value: []string{"custom"}, header: true},
		{name: "sender constraint", field: "cnf", value: map[string]string{"jkt": "other-key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header, claims := accessHeader(tokenpolicy.AlgEdDSA), humanClaims(now)
			if tc.header {
				header[tc.field] = tc.value
			} else {
				claims[tc.field] = tc.value
			}
			raw := jwtFixture(t, key, header, claims)
			if verified, err := verifier.Verify(raw); !errors.Is(err, ErrCredential) || verified.Credential.Bearer != "" ||
				strings.Contains(err.Error(), raw) {
				t.Fatal("unusable token accepted or disclosed")
			}
		})
	}

	_, foreignSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := jwtFixture(t, foreignSigner, accessHeader(tokenpolicy.AlgEdDSA), humanClaims(now))
	if _, err := verifier.Verify(raw); !errors.Is(err, ErrCredential) {
		t.Fatal("token signed by an unpinned key accepted")
	}
	claims := serviceClaims(now)
	claims["sub"], claims["kaname_principal_id"] = "sva_other", "sva_other"
	raw = jwtFixture(t, key, accessHeader(tokenpolicy.AlgEdDSA), claims)
	if _, err := verifier.Verify(raw); !errors.Is(err, ErrCredential) {
		t.Fatal("service account accepted with another owner's client")
	}
	b, err := json.Marshal(humanClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	duplicate := json.RawMessage(`{"aud":"https://other.example.org",` + string(b[1:]))
	raw = jwtFixture(t, key, accessHeader(tokenpolicy.AlgEdDSA), duplicate)
	if _, err := verifier.Verify(raw); !errors.Is(err, ErrCredential) {
		t.Fatal("signed duplicate JWT claim accepted")
	}
}

func protectedFixtureDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	physical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return physical
}
