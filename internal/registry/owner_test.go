// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

const ownerCaller = "spiffe://iam.test/installation/iori-api"

type ownerBackendFixture struct {
	check func(context.Context, manifestItem, PlatformProfile) manifestResult
}

func (b ownerBackendFixture) Host() string { return "registry1.example" }

func (b ownerBackendFixture) Check(ctx context.Context, item manifestItem, profile PlatformProfile) manifestResult {
	return b.check(ctx, item, profile)
}

func TestManifestOwnerCorrelatesScopedResults(t *testing.T) {
	backend := ownerBackendFixture{check: func(ctx context.Context, item manifestItem, profile PlatformProfile) manifestResult {
		if _, bounded := ctx.Deadline(); !bounded || !slices.Equal(profile.Platforms, []string{"linux/amd64"}) {
			t.Fatal("OCI read lost the batch deadline or platform profile")
		}
		if item.ItemID == "two" {
			if item.Command != nil || item.Args != nil {
				t.Fatal("omitted launch fields became overrides")
			}
			return manifestResult{ItemID: item.ItemID, Result: "missing_or_mismatch"}
		}
		if item.Command == nil || !slices.Equal(item.Command.Values, []string{"/entry"}) ||
			item.Args == nil || item.Args.Values == nil || len(item.Args.Values) != 0 {
			t.Fatal("explicit command and empty argument override did not reach the OCI reader")
		}
		return manifestResult{
			ItemID: item.ItemID, Result: "confirmed", Digest: pointer(item.Digest),
			MediaType: pointer(imageManifestType), MeasuredAt: pointer(stamp(time.Now())),
			Platforms: []platformResult{{OS: "linux", Architecture: "amd64", Variant: pointer(""),
				ManifestDigest: item.Digest, ConfigDigest: configDigest, ArgvValid: true}},
		}
	}}
	configuration := ownerConfiguration()
	handler, err := newManifestOwner(configuration, backend)
	if err != nil {
		t.Fatal(err)
	}
	configuration.Environments[testAddress].Repositories[0] = "unrelated/image"
	configuration.Profiles["initial"].Platforms[0] = "linux/arm64"
	request := ownerManifestRequest()
	request.Items[0].Command = &stringValues{Values: []string{"/entry"}}
	request.Items[0].Args = &stringValues{Values: []string{}}
	request.Items = append(request.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: "team/image", Digest: requestedDigest})
	w := serveManifestOwner(t, handler, ownerRequestJSON(t, request), ownerVerifiedTLS(t, ownerCaller))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("manifest owner returned %d with headers %v", w.Code, w.Header())
	}
	response, err := decodeReply(w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	missing := make(map[string]bool)
	now := time.Now()
	if _, err := validateReply(request, response, PlatformProfile{Platforms: []string{"linux/amd64"}}, missing, now, now); err != nil ||
		len(missing) != 1 || !missing["beta"] {
		t.Fatalf("scoped response lost exact correlation or missing result: %v, %v", missing, err)
	}
}

func TestManifestOwnerRejectsUntrustedRequestsBeforeOCI(t *testing.T) {
	backend := ownerBackendFixture{check: func(context.Context, manifestItem, PlatformProfile) manifestResult {
		t.Fatal("rejected request reached the OCI reader")
		return manifestResult{}
	}}
	configuration := ownerConfiguration()
	configuration.Profiles["initial"] = PlatformProfile{Platforms: []string{"linux/amd64"}, TrustedBuild: &TrustedBuildPolicy{ID: "policy", Revision: "r1"}}
	handler, err := newManifestOwner(configuration, backend)
	if err != nil {
		t.Fatal(err)
	}
	valid := ownerRequestJSON(t, ownerManifestRequest())
	verified := ownerVerifiedTLS(t, ownerCaller)
	for _, test := range []struct {
		name, body string
		peer       *tls.ConnectionState
		want       int
	}{
		{"no TLS", valid, nil, http.StatusForbidden},
		{"unverified TLS", valid, &tls.ConnectionState{PeerCertificates: verified.PeerCertificates}, http.StatusForbidden},
		{"wrong URI", valid, ownerVerifiedTLS(t, "spiffe://iam.test/installation/other"), http.StatusForbidden},
		{"multiple URI SANs", valid, ownerVerifiedTLS(t, ownerCaller, "spiffe://iam.test/installation/other"), http.StatusForbidden},
		{"unknown installation", strings.Replace(valid, "install-1", "install-2", 1), verified, http.StatusForbidden},
		{"unknown registry", strings.Replace(valid, "registry-one", "registry-two", 1), verified, http.StatusForbidden},
		{"unknown profile", strings.Replace(valid, "initial", "other", 1), verified, http.StatusForbidden},
		{"wrong environment", strings.Replace(valid, testAddress.EnvironmentID, "other-environment", 1), verified, http.StatusForbidden},
		{"new repository", strings.Replace(valid, "team/image", "team/image-other", 1), verified, http.StatusForbidden},
		{"duplicate property", strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1), verified, http.StatusBadRequest},
		{"case alias", strings.Replace(valid, `"requestId"`, `"requestID"`, 1), verified, http.StatusBadRequest},
		{"null args", strings.Replace(valid, `"digest":`, `"args":null,"digest":`, 1), verified, http.StatusBadRequest},
		{"trailing document", valid + " {}", verified, http.StatusBadRequest},
		{"oversize", strings.Repeat(" ", maxRequestBody+1), verified, http.StatusRequestEntityTooLarge},
		{"no trusted-build verifier", valid, verified, http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := serveManifestOwner(t, handler, test.body, test.peer)
			if w.Code != test.want {
				t.Fatalf("manifest owner returned %d, want %d", w.Code, test.want)
			}
		})
	}
}

func TestManifestOwnerChecksWholeBatchBeforeOCI(t *testing.T) {
	backend := ownerBackendFixture{check: func(context.Context, manifestItem, PlatformProfile) manifestResult {
		t.Fatal("part of a forbidden batch reached the OCI reader")
		return manifestResult{}
	}}
	handler, err := newManifestOwner(ownerConfiguration(), backend)
	if err != nil {
		t.Fatal(err)
	}
	request := ownerManifestRequest()
	request.Items = append(request.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: "other/image", Digest: requestedDigest})
	body := ownerRequestJSON(t, request)
	verified := ownerVerifiedTLS(t, ownerCaller)
	for _, test := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, checkManifestPath, http.StatusMethodNotAllowed},
		{http.MethodPost, checkManifestPath + "/", http.StatusNotFound},
		{http.MethodPost, checkManifestPath + "?scope=other", http.StatusNotFound},
		{http.MethodPost, checkManifestPath, http.StatusForbidden},
	} {
		req := httptest.NewRequest(test.method, test.path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = verified
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != test.want {
			t.Fatalf("%s %s = %d, want %d", test.method, test.path, w.Code, test.want)
		}
	}
}

func TestManifestOwnerUsesRealVerifiedClientCertificate(t *testing.T) {
	var calls atomic.Int32
	backend := ownerBackendFixture{check: func(_ context.Context, item manifestItem, _ PlatformProfile) manifestResult {
		calls.Add(1)
		return manifestResult{ItemID: item.ItemID, Result: "unavailable"}
	}}
	handler, err := newManifestOwner(ownerConfiguration(), backend)
	if err != nil {
		t.Fatal(err)
	}
	caPair, ca := clientCA(t)
	certificate, _ := ownerClientCertificate(t, caPair, ca, ownerCaller)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientRoots}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.Certificates = []tls.Certificate{certificate}
	response, err := client.Post(server.URL+checkManifestPath, "application/json", strings.NewReader(ownerRequestJSON(t, ownerManifestRequest())))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || calls.Load() != 1 {
		t.Fatalf("verified request and OCI uncertainty returned %d with %d OCI calls", response.StatusCode, calls.Load())
	}
}

func ownerConfiguration() OwnerConfig {
	return OwnerConfig{
		InstallationID: "install-1", CallerURI: ownerCaller, RegistryID: "registry-one", Timeout: 2 * time.Second,
		Profiles:     map[string]PlatformProfile{"initial": {Platforms: []string{"linux/amd64"}}},
		Environments: map[store.Address]OwnerScope{testAddress: {PlatformProfileID: "initial", Repositories: []string{"team/image"}}},
	}
}

func ownerManifestRequest() manifestRequest {
	return manifestRequest{
		Version: 1, RequestID: "DEADBEEF", InstallationID: "install-1", Address: addressFromStore(testAddress),
		RegistryID: "registry-one", PlatformProfileID: "initial",
		Items: []manifestItem{{ItemID: "one", ComponentID: "alpha", Repository: "team/image", Digest: requestedDigest}},
	}
}

func ownerRequestJSON(t *testing.T, request manifestRequest) string {
	t.Helper()
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func serveManifestOwner(t *testing.T, handler http.Handler, payload string, state *tls.ConnectionState) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, checkManifestPath, strings.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = state
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func ownerVerifiedTLS(t *testing.T, names ...string) *tls.ConnectionState {
	t.Helper()
	caPair, ca := clientCA(t)
	_, leaf := ownerClientCertificate(t, caPair, ca, names...)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{VerifiedChains: chains, PeerCertificates: []*x509.Certificate{leaf}}
}

func ownerClientCertificate(t *testing.T, caPair tls.Certificate, ca *x509.Certificate, names ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	for _, name := range names {
		uri, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		certificate.URIs = append(certificate.URIs, uri)
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, ca, public, caPair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, leaf
}
