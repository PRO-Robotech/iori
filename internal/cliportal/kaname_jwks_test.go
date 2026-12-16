// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
)

func TestKanameJWKSUsesPinnedTLSAndExpiresTheCache(t *testing.T) {
	params := elliptic.P256().Params()
	coordinate := base64.RawURLEncoding
	valid := map[string]string{
		"kid": "test-ec-key", "kty": "EC", "alg": "ES256", "use": "sig", "crv": "P-256",
		"x": coordinate.EncodeToString(params.Gx.FillBytes(make([]byte, 32))),
		"y": coordinate.EncodeToString(params.Gy.FillBytes(make([]byte, 32))),
	}
	wrongAlgorithm := maps.Clone(valid)
	wrongAlgorithm["alg"] = "RS256"
	var requests atomic.Int32
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.Method != "GET" || request.URL.RequestURI() != kanameJWKSPath || request.Header.Get("Authorization") != "" ||
			request.Header.Get("Cookie") != "" || len(request.TLS.PeerCertificates) != 0 {
			t.Error("unexpected JWKS request or identity")
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 1:
			http.Redirect(w, request, "/surprise", http.StatusTemporaryRedirect)
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{valid, valid}})
		case 3:
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{wrongAlgorithm}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{valid}})
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	profile := KanameConfig{Timeout: time.Second, TokenProfile: ioricred.Config{
		Issuer: "https://kaname.test", Audience: "https://iori.test", PortalClientID: "oic-fixture",
	}}
	profile.LiveAdmission.IntrospectionURL = server.URL + kanameIntrospectionPath
	profile.LiveAdmission.TLSConfig = &tls.Config{RootCAs: roots}
	source, err := newKanameJWKS(profile)
	if err != nil {
		t.Fatal(err)
	}
	a, err := source.verifier(t.Context())
	if a == nil || err != nil {
		t.Fatalf("native ES256 key set did not load: %v", err)
	}
	b, err := source.verifier(t.Context())
	if a != b || err != nil || requests.Load() != 1 {
		t.Fatal("JWKS cache did not reuse the authenticated key set")
	}
	for index, failure := range []string{"redirect", "duplicate key", "wrong algorithm"} {
		mode.Store(int32(index + 1))
		source.refresh = time.Time{}
		before := requests.Load()
		if verifier, err := source.verifier(t.Context()); verifier != nil || err != ErrKanameUnavailable {
			t.Fatalf("expired verifier or invalid JWKS accepted after %s", failure)
		}
		if requests.Load() != before+1 {
			t.Fatal("JWKS request followed a redirect")
		}
		if _, err := source.verifier(t.Context()); err != ErrKanameUnavailable || requests.Load() != before+1 {
			t.Fatal("JWKS outage bypassed request throttling")
		}
	}
}
