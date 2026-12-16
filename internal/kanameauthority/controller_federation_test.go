// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

func TestFederatedControllerRenewalUsesFreshAssertionsAndExactResult(t *testing.T) {
	world := newControllerEnrollmentWorld(t, "")
	const redirectedRequest = 4
	assertions := []string{"first.assertion.signature", "next.assertion.signature", "later.assertion.signature",
		"ambiguous.claim.signature", "redirected.keys.signature", "wrong.pin.signature"}
	var nativeCalls, jwksCalls, redirects atomic.Int32
	untrusted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirects.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer untrusted.Close()
	keys := make([]*ecdsa.PrivateKey, 2)
	for index := range keys {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[index] = key
	}
	kids := []string{controllerTestIssuerID, "rotated-test-key"}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		index := int(nativeCalls.Add(1)) - 1
		if index >= len(assertions) || req.Method != http.MethodPost || req.URL.Path != controllerTokenPath ||
			req.Header.Get("Authorization") != "" || req.ParseForm() != nil || len(req.PostForm) != 3 ||
			!slices.Equal(req.PostForm["audience"], []string{controllerTestAudience}) ||
			!slices.Equal(req.PostForm["assertion"], []string{assertions[index]}) ||
			!slices.Equal(req.PostForm["grant_type"], []string{tokenpolicy.GrantTypeJWTBearer}) {
			t.Error("Kaname received a wrong, duplicated or leaked assertion")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if index == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if index == 3 {
			world.mode = "extra signed audiences"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": federatedControllerTestToken(t, world.token(index), keys[min(index-1, 1)], kids[min(index-1, 1)], index == 3),
			"token_type":   "Bearer", "expires_in": 900, "scope": "",
		})
	}))
	defer server.Close()
	world.issuance = server
	config := world.configuration()
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		jwksCalls.Add(1)
		index := int(nativeCalls.Load()) - 1
		if req.Method != http.MethodGet || req.URL.Path != controllerJWKSPath || req.URL.RawQuery != "" ||
			req.Header.Get("Authorization") != "" || req.ContentLength > 0 || index <= 0 {
			t.Error("unexpected JWKS request")
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if index == redirectedRequest {
			http.Redirect(w, req, untrusted.URL+controllerJWKSPath, http.StatusTemporaryRedirect)
			return
		}
		key := keys[min(index-1, 1)]
		encode := base64.RawURLEncoding.EncodeToString
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kid": kids[min(index-1, 1)], "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
			"x": encode(key.X.FillBytes(make([]byte, 32))), "y": encode(key.Y.FillBytes(make([]byte, 32))),
		}}})
	}))
	defer jwks.Close()
	jwksTrust := x509.NewCertPool()
	jwksTrust.AddCert(jwks.Certificate())
	var fresh int
	federation := FederatedControllerMinterConfig{
		Profile: ControllerCredentialProfile{
			Issuer: server.URL, Audience: controllerTestAudience, ServiceAccountID: controllerTestSA,
			AccountID: controllerTestAccount, PeerURI: config.ControllerPeerURI, ClientID: controllerTestClient,
		},
		Issuance: config.Issuance, JWKS: ControllerEnrollmentHTTPSPeer{
			Origin: jwks.URL, RootCAs: jwksTrust, LeafSPKI: sha256.Sum256(jwks.Certificate().RawSubjectPublicKeyInfo),
		},
		MaxTokenTTL: 15 * time.Minute, TrustExpiresAt: time.Now().Add(time.Hour),
		FreshAssertion: func(context.Context) ([]byte, error) {
			assertion := []byte(assertions[fresh])
			fresh++
			return assertion, nil
		},
	}
	for _, wrong := range []ControllerEnrollmentHTTPSPeer{{}, config.Issuance} {
		invalid := federation
		invalid.JWKS = wrong
		if _, err := OpenFederatedControllerCredentialMinter(invalid); err == nil {
			t.Fatal("invalid key set endpoint accepted")
		}
	}
	minter, err := OpenFederatedControllerCredentialMinter(federation)
	if err != nil {
		t.Fatal(err)
	}
	defer minter.Close()
	for index := range assertions[:len(assertions)-1] {
		token, err := minter.Mint(t.Context())
		if index == 1 || index == 2 {
			if err != nil || token.Bearer == "" {
				t.Fatal("exact replacement credential failed:", err)
			}
		} else if err == nil || token.Bearer != "" {
			t.Fatal("failed or mismatched credential escaped verification")
		}
	}
	federation.JWKS.LeafSPKI[0] ^= 1
	keyMismatch, err := OpenFederatedControllerCredentialMinter(federation)
	if err != nil {
		t.Fatal(err)
	}
	defer keyMismatch.Close()
	if token, err := keyMismatch.Mint(t.Context()); err == nil || token.Bearer != "" {
		t.Fatal("an unexpected JWKS server key was accepted")
	}
	if fresh != len(assertions) || nativeCalls.Load() != int32(len(assertions)) {
		t.Fatal("each exchange must use exactly one newly acquired assertion")
	}
	if jwksCalls.Load() != int32(len(assertions)-2) || redirects.Load() != 0 {
		t.Fatal("each successful issuance must use one key set read, and redirects must stay closed")
	}
}

func federatedControllerTestToken(t *testing.T, fixture string, key *ecdsa.PrivateKey, kid string, ambiguous bool) string {
	t.Helper()
	encoding := base64.RawURLEncoding
	header, err := json.Marshal(map[string]string{"typ": tokenpolicy.TokenTypeAccess, "alg": tokenpolicy.AlgES256, "kid": kid})
	if err != nil {
		t.Error(err)
		return ""
	}
	body := strings.Split(fixture, ".")[1]
	if ambiguous {
		payload, err := encoding.DecodeString(body)
		if err != nil {
			t.Error(err)
			return ""
		}
		// The exact lowercase aud in the fixture contains an extra audience.
		// A case-folded struct decode used to let Aud overwrite it.
		body = encoding.EncodeToString(append(payload[:len(payload)-1], `,"Aud":["`+controllerTestAudience+`"]}`...))
	}
	input := encoding.EncodeToString(header) + "." + body
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Error(err)
		return ""
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + encoding.EncodeToString(signature[:])
}
