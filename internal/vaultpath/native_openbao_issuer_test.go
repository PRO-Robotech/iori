// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/testopenbao"
)

// This controlled issuer tests the newly installed JWKS profile and native
// OpenBao response behavior without depending on Kaname or the K3s scheduler.
func TestNativeOpenBaoExternalWorkloadInline(t *testing.T) {
	if os.Getenv("IORI_OPENBAO_NATIVE_BINARY") == "" {
		t.Skip("requires the pinned isolated OpenBao binary")
	}
	const kid, subject, audience = "native-rsa-key", "sva0123456789abcdefg", "urn:iori:vault:workload"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("cannot create the isolated OAuth issuer key")
	}
	encoding := base64.RawURLEncoding
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/jwks" {
			http.NotFound(w, request)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
			"n": encoding.EncodeToString(key.N.Bytes()), "e": encoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	defer jwks.Close()
	token := func(value string) []byte {
		t.Helper()
		header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "at+jwt", "kid": kid})
		if err != nil {
			t.Fatal("cannot encode native fixture bearer header")
		}
		now := time.Now()
		claims, err := json.Marshal(map[string]any{"iss": jwks.URL, "aud": []string{value}, "sub": subject,
			"iat": now.Unix(), "nbf": now.Add(-time.Second).Unix(), "exp": now.Add(time.Minute).Unix()})
		if err != nil {
			t.Fatal("cannot encode native fixture bearer claims")
		}
		input := encoding.EncodeToString(header) + "." + encoding.EncodeToString(claims)
		digest := sha256.Sum256([]byte(input))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal("cannot sign native fixture bearer")
		}
		return []byte(input + "." + encoding.EncodeToString(signature))
	}
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: jwks.Certificate().Raw})
	verifyNativeOpenBaoInline(t, testopenbao.Config{
		Issuer: jwks.URL, Audience: audience, ServiceAccountID: subject,
		JWT: &testopenbao.JWTIssuerProfile{JWKSURL: jwks.URL + "/jwks", JWKSCAPEM: string(roots),
			SigningAlgorithm: "RS256", RevisionDigest: "sha256:" + strings.Repeat("a", 64)},
		Target: nativeInlineTarget("acc0123456789abcdefg", "prj0123456789abcdefg", "iap-0123456789abcdefg"),
	}, token(audience), token("urn:iori:wrong-audience"))
}
