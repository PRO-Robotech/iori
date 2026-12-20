//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestAssignmentControllerColdStart(t *testing.T) {
	directory := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, directory)
	intent := testControllerEnrollmentIntent()
	clientIdentity := effectTestCertificate(t, directory, ca, caKey, "controller-client", intent.PeerURI, x509.ExtKeyUsageClientAuth, 2)
	issuer := httptest.NewUnstartedServer(nil)
	t.Cleanup(issuer.Close)
	intent.Issuer = "https://" + issuer.Listener.Addr().String()
	profile := testControllerEnrollmentProfile(intent)
	public, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bearer := testControllerEnrollmentAccessJWT(t, signing, profile, []string{profile.Audience}, profile.ClientID)
	var mintCalls atomic.Int32
	var denied atomic.Bool
	issuer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mintCalls.Add(1)
		if req.Method != http.MethodPost || req.URL.Path != "/iam/v1/token" || req.ParseForm() != nil ||
			req.PostForm.Get("grant_type") != tokenpolicy.GrantTypeClientCredentials || req.PostForm.Get("audience") != profile.Audience ||
			req.PostForm.Get("client_assertion") == "" || req.PostForm.Has("scope") {
			t.Error("cold startup did not use the exact native credential request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if denied.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": bearer, "token_type": "Bearer", "expires_in": 60, "scope": "",
		})
	})
	issuer.StartTLS()
	issuerCA := writeFile(t, directory, "issuer-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw}), 0644)
	issuerSPKI := sha256.Sum256(issuer.Certificate().RawSubjectPublicKeyInfo)
	issuerKey, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	issuerKeyPath := writeFile(t, directory, "issuer-token-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: issuerKey}), 0644)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	keySPKI := sha256.Sum256(publicDER)
	receipt, err := json.Marshal(kubeobserve.ControllerEnrollmentReceipt{
		Version: 1, InstallationID: intent.InstallationID, Profile: profile,
		KeyExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour), SPKISHA256: hex.EncodeToString(keySPKI[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	var apiCalls atomic.Int32
	const apiPeer = "spiffe://iori.example/api/private"
	apiIdentity, err := effectTestCertificate(t, directory, ca, caKey, "api-server", apiPeer, x509.ExtKeyUsageServerAuth, 3).Load()
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		apiCalls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	api.TLS = &tls.Config{Certificates: apiIdentity.Certificates, MinVersion: tls.VersionTLS12}
	api.StartTLS()
	t.Cleanup(api.Close)
	iori := map[string]any{
		"controllerId": profile.ServiceAccountID, "accountId": profile.AccountID, "privateAudience": profile.Audience,
		"connection": ReadOwner{Origin: api.URL, PeerURI: apiPeer, TLS: clientIdentity},
		"enrolledCredential": map[string]any{
			"receiptFile": writeFile(t, directory, "profile.json", receipt, 0440),
			"privateKeyFile": writeFile(t, directory, "private-key.pem",
				pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0400),
			"issuance":  controllerHTTPSPeer{Origin: profile.Issuer, CAFile: issuerCA, SPKISHA256: hex.EncodeToString(issuerSPKI[:])},
			"tokenKeys": []ioricred.KeyConfig{{ID: "fixture-issuer", Algorithm: "EdDSA", PEMFile: issuerKeyPath}}, "maxTokenTtl": "1m",
		},
	}
	config := map[string]any{"version": 1, "installationId": intent.InstallationID, "coldStart": true, "pollInterval": "1s", "timeout": "2s", "iori": iori}
	writeConfig := func(t *testing.T, cfg map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, protectedFixtureDir(t), "controller.json", raw, 0400)
	}
	missingCredential, legacyBearer := maps.Clone(iori), maps.Clone(iori)
	delete(missingCredential, "enrolledCredential")
	legacyBearer["bearerFile"] = "/var/run/iori/controller/token"
	for _, test := range []struct {
		name, field string
		value       any
	}{
		{"environment", "environments", []any{map[string]any{}}},
		{"project", "projectTemplates", []any{map[string]any{}}},
		{"account template", "accountTemplate", map[string]any{"owners": []any{map[string]any{}}}},
		{"proof key", "proofs", map[string]any{"keys": []any{map[string]any{}}}},
		{"proof audience", "proofs", map[string]any{"audience": "owner"}},
		{"effect journal", "stateDirectory", "/var/lib/iori-controller/journal"},
		{"effect volume", "stateVolume", "/var/lib/iori-controller"},
		{"implicit", "coldStart", false},
		{"string flag", "coldStart", "true"},
		{"null flag", "coldStart", nil},
		{"missing enrollment", "iori", missingCredential},
		{"static bearer", "iori", legacyBearer},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := maps.Clone(config)
			invalid[test.field] = test.value
			if runtime, err := OpenAssignmentController(t.Context(), writeConfig(t, invalid), true); err == nil || runtime != nil {
				t.Fatalf("mixed or implicit cold start was accepted: %v", err)
			}
		})
	}
	path := writeConfig(t, config)
	if _, err := OpenAssignmentController(t.Context(), path, false); err == nil || mintCalls.Load() != 0 {
		t.Fatalf("cold start bypassed explicit installation readiness: %v", err)
	}
	runtime, err := OpenAssignmentController(t.Context(), path, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	if runtime.Interval != time.Second || mintCalls.Load() != 1 {
		t.Fatalf("cold start did not verify native credential issuance: interval %v, requests %d", runtime.Interval, mintCalls.Load())
	}
	var observations int
	emit := func(assignmentcontroller.Event) { t.Error("cold controller emitted an assignment event") }
	observe := func(discoveryErr error) {
		observations++
		if discoveryErr == nil {
			t.Error("cold controller reported successful target discovery")
		}
	}
	if err := runtime.Poll(t.Context(), emit, observe); err != nil || observations != 1 {
		t.Fatalf("healthy cold poll did not report its discovery status: %v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runtime.Poll(cancelled, emit, observe); err == nil || observations != 1 {
		t.Fatalf("failed credential probe still reported readiness: %v", err)
	}
	denied.Store(true)
	if _, err := OpenAssignmentController(t.Context(), path, true); err == nil || !strings.Contains(err.Error(), "live controller credential issuance") ||
		mintCalls.Load() != 2 || apiCalls.Load() != 0 {
		t.Fatalf("failed native issuance did not gate startup or target API was contacted: %v, %d issuer requests, %d API requests", err, mintCalls.Load(), apiCalls.Load())
	}
	for _, tc := range []struct {
		name                 string
		installationProjects bool
	}{{"AccountRuntimeDiscovery", false}, {"InstallationRuntimeDiscovery", true}} {
		t.Run(tc.name, func(t *testing.T) {
			denied.Store(false)
			apiTLS := &tls.Config{
				Certificates: apiIdentity.Certificates, ClientCAs: apiIdentity.RootCAs,
				ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
			}
			testAssignmentControllerAccountRuntime(t, config, apiTLS, profile.PeerURI, apiPeer, bearer, tc.installationProjects)
		})
	}
}
