//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

const (
	proxyRegistryPath = "/v1/check-manifest"
	proxyReadbackPath = "/v1/kubernetes/deployment:observe"
	proxyImageDigest  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestProxyServesTypedListenersSeparately(t *testing.T) {
	dir := proxyFixtureDir(t)
	origin, caFile, reads := proxyRegistryUpstream(t, dir)
	amdSocket, armSocket := reserveProxySocket(t), reserveProxySocket(t)
	amdAddress, armAddress := amdSocket.Addr().String(), armSocket.Addr().String()
	amdProfile, amdTLS := proxyRegistryFixture(t, dir, amdAddress, "amd64", origin, caFile)
	armProfile, armTLS := proxyRegistryFixture(t, dir, armAddress, "arm64", origin, caFile)
	path := proxyFixtureConfig(t, dir, amdProfile, armProfile)
	amdSocket.Close()
	armSocket.Close()

	amdTLS.MaxVersion = tls.VersionTLS12
	amdClient, armClient := proxyHTTPClient(t, amdTLS), proxyHTTPClient(t, armTLS)
	startProxyFixture(t, amdClient, amdAddress+proxyRegistryPath, func(ctx context.Context) error {
		return runProxy(ctx, path)
	})

	for _, endpoint := range []struct {
		client                *http.Client
		tls, foreignTLS       *tls.Config
		address, scope, other string
	}{
		{amdClient, amdTLS, armTLS, amdAddress, "amd64", "arm64"},
		{armClient, armTLS, amdTLS, armAddress, "arm64", "amd64"},
	} {
		registryURL := "https://" + endpoint.address + proxyRegistryPath
		response, err := endpoint.client.Get(registryURL)
		proxyRequireStatus(t, response, err, http.StatusMethodNotAllowed)
		for _, path := range []string{proxyReadbackPath, "/api/v1/namespaces"} {
			response, err := endpoint.client.Get("https://" + endpoint.address + path)
			proxyRequireStatus(t, response, err, http.StatusNotFound)
		}
		wrongIdentity := endpoint.tls.Clone()
		wrongIdentity.Certificates = endpoint.foreignTLS.Certificates
		noIdentity := endpoint.tls.Clone()
		noIdentity.Certificates = nil
		proxyRejectsTLS(t, registryURL, wrongIdentity, noIdentity)

		before := reads.Load()
		for _, body := range []string{
			proxyRegistryRequest(endpoint.scope, endpoint.other, endpoint.scope),
			proxyRegistryRequest(endpoint.scope, endpoint.scope, endpoint.other),
			proxyRegistryRequest(endpoint.other, endpoint.scope, endpoint.scope),
		} {
			response, err := endpoint.client.Post(registryURL, "application/json", strings.NewReader(body))
			proxyRequireStatus(t, response, err, http.StatusForbidden)
		}
		if reads.Load() != before {
			t.Fatalf("%s listener sent a forbidden request to the registry", endpoint.scope)
		}
		body := proxyRegistryRequest(endpoint.scope, endpoint.scope, endpoint.scope)
		response, err = endpoint.client.Post(registryURL, "application/json", strings.NewReader(body))
		proxyRequireStatus(t, response, err, http.StatusOK)
		if reads.Load() != before+1 {
			t.Fatalf("%s listener did not read its scoped repository", endpoint.scope)
		}
	}
}

func TestStandaloneKubernetesReadbackServesOnlyItsScope(t *testing.T) {
	dir := proxyFixtureDir(t)
	kubeSocket := reserveProxySocket(t)
	kubeAddress := kubeSocket.Addr().String()
	listen, kubeTLS := proxyTLSFixture(t, dir, kubeAddress, "readback")
	path := proxyKubernetesFixture(t, dir, listen, listen.ClientCAFile)
	server, release, err := apiconfig.OpenKubernetesReadback(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	kubernetes := proxyHTTPClient(t, kubeTLS)
	startProxyFixture(t, kubernetes, kubeAddress+proxyReadbackPath, func(ctx context.Context) error {
		return apiserver.ServeBoundOwner(ctx, kubeSocket, server, "standalone Kubernetes readback")
	})

	for _, path := range []string{proxyRegistryPath, "/api/v1/namespaces"} {
		response, err := kubernetes.Get("https://" + kubeAddress + path)
		proxyRequireStatus(t, response, err, http.StatusNotFound)
	}
	_, foreignTLS := proxyTLSFixture(t, dir, kubeAddress, "foreign")
	wrongIdentity := kubeTLS.Clone()
	wrongIdentity.Certificates = foreignTLS.Certificates
	noIdentity := kubeTLS.Clone()
	noIdentity.Certificates = nil
	obsoleteTLS := kubeTLS.Clone()
	obsoleteTLS.MaxVersion = tls.VersionTLS12
	readbackURL := "https://" + kubeAddress + proxyReadbackPath
	proxyRejectsTLS(t, readbackURL, wrongIdentity, noIdentity, obsoleteTLS)

	// An otherwise identical request reaches query validation only in the pinned account.
	for _, check := range []struct {
		account string
		want    int
	}{{"other", http.StatusForbidden}, {"account", http.StatusBadRequest}} {
		body := fmt.Sprintf(`{"version":1,"scope":{"installationId":"iori","targetId":"target","accountId":%q,
			"projectId":"project","applicationId":"application","environmentId":"environment",
			"componentId":"component","clusterId":"cluster"}}`, check.account)
		response, err := kubernetes.Post(readbackURL, "application/json", strings.NewReader(body))
		proxyRequireStatus(t, response, err, check.want)
	}
}

func TestProxyRejectsStandaloneKubernetesSlotBeforeOpeningUpstream(t *testing.T) {
	dir := proxyFixtureDir(t)
	occupied := reserveProxySocket(t)
	listen, _ := proxyTLSFixture(t, dir, occupied.Addr().String(), "readback")
	// A valid slot schema with unavailable upstream trust must fail at the proxy role check.
	kubePath := proxyKubernetesFixture(t, dir, listen, filepath.Join(dir, "missing-kube-ca.crt"))
	path := proxyFixtureConfig(t, dir, apiconfig.ProxyListener{
		Name: "readback", Mode: "kubernetes", ConfigFile: kubePath,
	})
	err := runProxy(t.Context(), path)
	const want = `open proxy listener "readback": fixed-slot Kubernetes readback requires a standalone adapter`
	if err == nil || err.Error() != want {
		t.Fatalf("proxy opened a standalone Kubernetes provider before rejecting it: %v", err)
	}
}

func TestProxyRollsBackFailedBind(t *testing.T) {
	dir := proxyFixtureDir(t)
	origin, caFile, _ := proxyRegistryUpstream(t, dir)
	available := reserveProxySocket(t)
	occupied := reserveProxySocket(t)
	address := available.Addr().String()
	first, _ := proxyRegistryFixture(t, dir, address, "amd64", origin, caFile)
	second, _ := proxyRegistryFixture(t, dir, occupied.Addr().String(), "arm64", origin, caFile)
	path := proxyFixtureConfig(t, dir, first, second)
	available.Close()
	if err := runProxy(t.Context(), path); !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), `bind proxy listener "arm64"`) {
		t.Fatalf("unexpected startup result: %v", err)
	}
	rebound, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("first socket leaked after failed startup: %v", err)
	}
	rebound.Close()
}

func TestProxyCancelsObserversBeforeStartupRollback(t *testing.T) {
	profile := apiconfig.ProxyListener{Name: "plans", Mode: "test"}
	fail := errors.New("next listener failed")
	released := false
	err := serveProxy(t.Context(), []apiconfig.ProxyListener{profile}, func(string) proxyOpenProfile {
		return func(ctx context.Context, p apiconfig.ProxyListener) ([]proxyListener, error) {
			return []proxyListener{{name: p.Name, release: func() error {
				if ctx.Err() == nil {
					t.Error("active observations during listener cleanup")
				}
				released = true
				return nil
			}}}, fail
		}
	})
	if !errors.Is(err, fail) || !released {
		t.Fatalf("rollback: released=%v, err=%v", released, err)
	}
}

func TestProxyRejectsNonServingModesBeforeOpeningAnyProvider(t *testing.T) {
	dir := proxyFixtureDir(t)
	for _, mode := range []string{"portal-enroll", "controller-enroll", "openbao-binding-lease", "openbao-binding-enrollment", "database-reference", "route-reference", "route-reference-controller", "proxy"} {
		path := proxyFixtureConfig(t, dir, apiconfig.ProxyListener{
			Name: "registry", Mode: "registry", ConfigFile: filepath.Join(dir, "registry-unavailable"),
		}, apiconfig.ProxyListener{
			Name: "unexpected", Mode: mode, ConfigFile: filepath.Join(dir, "other-config"),
		})
		err := runProxy(t.Context(), path)
		if err == nil || !strings.Contains(err.Error(), `proxy listener "unexpected" requires a supported mode`) {
			t.Fatalf("proxy opened a provider before rejecting %q: %v", mode, err)
		}
	}
}

func TestProxyWorkloadDeliveryUsesNativeOwner(t *testing.T) {
	dir := proxyFixtureDir(t)
	owner := proxyJSONFile(t, dir, "delivery.json", map[string]int{"version": 1})
	path := proxyFixtureConfig(t, dir, apiconfig.ProxyListener{
		Name: "delivery", Mode: workloadDeliveryMode, ConfigFile: owner,
	})
	want := `open proxy listener "delivery": workload delivery owner requires version 1, exact installation and profile pins`
	if runtime.GOOS != "linux" {
		want = `open proxy listener "delivery": the protected workload delivery requires Linux`
	}
	if err := runProxy(t.Context(), path); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("proxy did not use the protected workload delivery owner: %v", err)
	}
}

func TestProxyWorkloadDeliveryTLSIsModeSpecific(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		version    uint16
		auth       tls.ClientAuthType
		clientCA   bool
		want       bool
	}{
		{"Pod TLS", workloadDeliveryMode, tls.VersionTLS13, tls.NoClientCert, false, true},
		{"obsolete Pod TLS", workloadDeliveryMode, tls.VersionTLS12, tls.NoClientCert, false, false},
		{"Pod TLS with optional client credentials", workloadDeliveryMode, tls.VersionTLS13, tls.VerifyClientCertIfGiven, true, false},
		{"Pod TLS with client trust roots", workloadDeliveryMode, tls.VersionTLS13, tls.NoClientCert, true, false},
		{"registry still requires mTLS", "registry", tls.VersionTLS13, tls.NoClientCert, false, false},
		{"registry mTLS", "registry", tls.VersionTLS12, tls.RequireAndVerifyClientCert, true, true},
		{"readback still requires mTLS", "kubernetes", tls.VersionTLS13, tls.VerifyClientCertIfGiven, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &tls.Config{MinVersion: tc.version, ClientAuth: tc.auth, Certificates: []tls.Certificate{{}}}
			if tc.clientCA {
				config.ClientCAs = x509.NewCertPool()
			}
			server := &http.Server{Handler: http.NotFoundHandler(), TLSConfig: config}
			profile := apiconfig.ProxyListener{Name: "fixture", Mode: tc.mode}
			if err := validateProxyListener(profile, server); (err == nil) != tc.want {
				t.Fatalf("TLS policy accepted = %t, want %t: %v", err == nil, tc.want, err)
			}
		})
	}
}

func TestProxyDatabaseWorkloadUsesNativePairedOwner(t *testing.T) {
	dir := proxyFixtureDir(t)
	path := proxyFixtureConfig(t, dir, apiconfig.ProxyListener{
		Name: "database", Mode: apiconfig.ProxyDatabaseWorkloadMode, ConfigFile: filepath.Join(dir, "unavailable.json"),
	})
	if err := runProxy(t.Context(), path); err == nil || !strings.Contains(err.Error(), `open proxy listeners "database":`) {
		t.Fatalf("proxy did not use the paired database workload owner: %v", err)
	}
}

func TestProxyDatabaseWorkloadReleasesPairOnStartupFailure(t *testing.T) {
	dir := proxyFixtureDir(t)
	profile := apiconfig.ProxyListener{
		Name: "database", Mode: apiconfig.ProxyDatabaseWorkloadMode, ConfigFile: filepath.Join(dir, "database.json"),
	}
	openFailure := errors.New("fixture owner failed after acquiring resources")
	for _, tc := range []struct {
		name, listener, want string
		change               func(*tls.Config)
		openErr              error
	}{
		{name: "open failure", want: openFailure.Error(), openErr: openFailure},
		{name: "Guard accepts TLS 1.2", listener: "guard", want: `"database-guard" requires TLS 1.3`,
			change: func(c *tls.Config) { c.MinVersion = tls.VersionTLS12 }},
		{name: "metadata does not require a client certificate", listener: "metadata", want: `"database-metadata" requires a typed handler and verified mTLS`,
			change: func(c *tls.Config) { c.ClientAuth = tls.NoClientCert }},
		{name: "client can select another metadata TLS policy", listener: "metadata", want: `"database-metadata" requires TLS 1.3`,
			change: func(c *tls.Config) {
				c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return &tls.Config{}, nil }
			}},
		{name: "metadata bind failure", want: `could not bind proxy listener "database-metadata"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			available, occupied := reserveProxySocket(t), reserveProxySocket(t)
			address := available.Addr().String()
			available.Close()
			guard := &http.Server{Addr: address, Handler: http.NotFoundHandler(), TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{}},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: x509.NewCertPool(),
			}}
			metadata := &http.Server{Addr: occupied.Addr().String(), Handler: http.NotFoundHandler(), TLSConfig: guard.TLSConfig.Clone()}
			if tc.change != nil {
				config := metadata.TLSConfig
				if tc.listener == "guard" {
					config = guard.TLSConfig
				}
				tc.change(config)
			}
			releases := 0
			open := pairedProxyOpener(func(_ context.Context, path string) (*http.Server, *http.Server, func(), error) {
				if path != profile.ConfigFile {
					t.Fatalf("paired owner got configuration %q, want %q", path, profile.ConfigFile)
				}
				return guard, metadata, func() { releases++ }, tc.openErr
			})
			err := serveProxy(t.Context(), []apiconfig.ProxyListener{profile}, func(string) proxyOpenProfile { return open })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("startup returned %v, want %q", err, tc.want)
			}
			if releases != 1 {
				t.Fatalf("paired provider released %d times, want 1", releases)
			}
			rebound, err := net.Listen("tcp", address)
			if err != nil {
				t.Fatalf("Guard socket leaked after failed startup: %v", err)
			}
			rebound.Close()
		})
	}
}

func TestProxyWALRejectsLocalAdmissionSource(t *testing.T) {
	dir := proxyFixtureDir(t)
	wal := proxyJSONFile(t, dir, "wal.json", map[string]any{
		"version": 1, "timeout": "1s", "profile": "kind-single-node",
	})
	config := proxyFixtureConfig(t, dir, apiconfig.ProxyListener{
		Name: "wal", Mode: "postgres-wal", ConfigFile: wal,
	})
	err := runProxy(t.Context(), config)
	if err == nil || !strings.Contains(err.Error(), "WAL source does not match the configured controller role") {
		t.Fatalf("proxy without a controller accepted a local admission profile: %v", err)
	}
}

func TestProxyRejectsAmbiguousListenerConfiguration(t *testing.T) {
	dir := proxyFixtureDir(t)
	first := apiconfig.ProxyListener{Name: "first", Mode: "registry", ConfigFile: filepath.Join(dir, "first.json")}
	second := apiconfig.ProxyListener{Name: "second", Mode: "kubernetes", ConfigFile: filepath.Join(dir, "second.json")}
	duplicateName := second
	duplicateName.Name = first.Name
	duplicateFile := second
	duplicateFile.ConfigFile = first.ConfigFile
	relativeFile := second
	relativeFile.ConfigFile = "other.json"
	for _, test := range []struct {
		listeners []apiconfig.ProxyListener
		want      string
	}{
		{[]apiconfig.ProxyListener{}, "at least one listener"},
		{[]apiconfig.ProxyListener{first, duplicateName}, "distinct names"},
		{[]apiconfig.ProxyListener{first, duplicateFile}, "distinct names"},
		{[]apiconfig.ProxyListener{first, relativeFile}, "absolute configuration file"},
	} {
		path := proxyFixtureConfig(t, dir, test.listeners...)
		_, err := apiconfig.LoadProxyListeners(path)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("got %v, want an error containing %q", err, test.want)
		}
	}
}

func TestProxyRejectsPairCollisionsBeforeOpeningProviders(t *testing.T) {
	dir := proxyFixtureDir(t)
	for _, tc := range []struct {
		firstMode, secondMode, secondName, want string
	}{
		{apiconfig.ProxyDatabaseWorkloadMode, "registry", "workload-guard", "distinct names"},
		{apiconfig.ProxyDatabaseWorkloadMode, "registry", "workload-metadata", "distinct names"},
		{apiconfig.ProxyInstallationObservationMode, "registry", "workload-sample", "distinct names"},
		{apiconfig.ProxyInstallationObservationMode, "registry", "workload-readback", "distinct names"},
		{apiconfig.ProxyDatabaseWorkloadMode, apiconfig.ProxyVaultWorkloadMode, "standalone", "cannot combine"},
	} {
		first := apiconfig.ProxyListener{Name: "workload", Mode: tc.firstMode, ConfigFile: filepath.Join(dir, "pair.json")}
		second := apiconfig.ProxyListener{Name: tc.secondName, Mode: tc.secondMode, ConfigFile: filepath.Join(dir, "other.json")}
		for _, pair := range [][]apiconfig.ProxyListener{{first, second}, {second, first}} {
			path := proxyFixtureConfig(t, dir, pair...)
			if err := runProxy(t.Context(), path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("startup for %+v returned %v, want %q", pair, err, tc.want)
			}
		}
	}
}

func proxyRegistryUpstream(t *testing.T, dir string) (string, string, *atomic.Int32) {
	t.Helper()
	reads := new(atomic.Int32)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			t.Errorf("unexpected OCI request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/v2/fixture/amd64/manifests/" + proxyImageDigest, "/v2/fixture/arm64/manifests/" + proxyImageDigest:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`)
		default:
			t.Errorf("unexpected OCI path %s", r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(upstream.Close)
	caFile := proxyFile(t, dir, "registry-upstream.crt", pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw,
	}))
	return upstream.URL, caFile, reads
}

func proxyRegistryFixture(t *testing.T, dir, address, architecture, origin, caFile string) (apiconfig.ProxyListener, *tls.Config) {
	t.Helper()
	listen, client := proxyTLSFixture(t, dir, address, architecture)
	path := proxyJSONFile(t, dir, architecture+".json", map[string]any{
		"version": 1, "installationId": "iori", "registryId": "registry", "timeout": "2s",
		"callerUri": "spiffe://iori.test/client/" + architecture, "listen": listen,
		"upstream": map[string]any{"origin": origin, "caFile": caFile},
		"profiles": map[string]apiconfig.PlatformProfile{architecture: {Platforms: []string{"linux/" + architecture}}},
		"scopes": []map[string]any{{
			"environment": apiconfig.EnvironmentProfile{
				AccountID: architecture, ProjectID: "project", ApplicationID: "application",
				EnvironmentID: "environment", ProfileID: architecture,
			},
			"repositories": []string{"fixture/" + architecture},
		}},
	})
	return apiconfig.ProxyListener{Name: architecture, Mode: "registry", ConfigFile: path}, client
}

func proxyRegistryRequest(profile, account, repository string) string {
	return fmt.Sprintf(`{"version":1,"requestId":"fixture","installationId":"iori","registryId":"registry",
		"platformProfileId":%q,"address":{"accountId":%q,"projectId":"project",
		"applicationId":"application","environmentId":"environment"},
		"items":[{"itemId":"item","componentId":"app","repository":%q,"digest":%q}]}`,
		profile, account, "fixture/"+repository, proxyImageDigest)
}

func proxyKubernetesFixture(t *testing.T, dir string, listen apiconfig.ControllerListener, caFile string) string {
	t.Helper()
	return proxyJSONFile(t, dir, "kube.json", map[string]any{
		"version": 1, "installationId": "iori", "targetId": "target", "timeout": "2s",
		"listener": map[string]any{"callerUri": "spiffe://iori.test/client/readback", "listen": listen},
		"kubernetes": map[string]any{
			"origin": "https://kube.invalid", "caFile": caFile,
			"tokenFile": proxyFile(t, dir, "token", []byte("fixture-only")),
		},
		"slot": map[string]any{
			"accountId": "account", "projectId": "project", "applicationId": "application", "environmentId": "environment",
			"componentId": "component", "clusterId": "cluster", "namespaceUid": "namespace-uid",
			"serviceAccountUid": "account-uid", "deploymentName": "application", "deploymentUid": "deployment-uid",
			"selectorLabels": map[string]string{"app": "application"},
		},
	})
}

func startProxyFixture(t *testing.T, client *http.Client, endpoint string, serve func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	var serveErr error
	go func() {
		defer close(stopped)
		serveErr = serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
			if !t.Failed() && serveErr != nil {
				t.Error(serveErr)
			}
		case <-time.After(12 * time.Second):
			t.Error("fixture listener did not shut down")
		}
	})

	deadline := time.Now().Add(3 * time.Second)
	for {
		response, err := client.Get("https://" + endpoint)
		if err == nil {
			proxyRequireStatus(t, response, err, http.StatusMethodNotAllowed)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", endpoint, err)
		}
		select {
		case <-stopped:
			t.Fatalf("fixture stopped before serving: %v", serveErr)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func proxyRequireStatus(t *testing.T, response *http.Response, err error, want int) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != want {
		t.Fatalf("%s %s: got %d, want %d", response.Request.Method, response.Request.URL, response.StatusCode, want)
	}
}

func proxyRejectsTLS(t *testing.T, endpoint string, clients ...*tls.Config) {
	t.Helper()
	for _, invalid := range clients {
		response, err := proxyHTTPClient(t, invalid).Get(endpoint)
		if err == nil {
			response.Body.Close()
			t.Fatalf("%s accepted a foreign or insufficient TLS connection", endpoint)
		}
	}
}

func proxyTLSFixture(t *testing.T, dir, address, name string) (apiconfig.ControllerListener, *tls.Config) {
	t.Helper()
	pub, authorityKey := proxyKeyPair(t)
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		Subject:   pkix.Name{CommonName: name + " fixture CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	caDER := proxyCert(t, ca, ca, pub, authorityKey)
	issue := func(n int64, purpose x509.ExtKeyUsage, uri string) ([]byte, []byte) {
		pub, private := proxyKeyPair(t)
		identity, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(n), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{purpose},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{identity},
		}
		key, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxyCert(t, leaf, ca, pub, authorityKey)}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	}
	server, key := issue(2, x509.ExtKeyUsageServerAuth, "spiffe://iori.test/server/"+name)
	client, clientKey := issue(3, x509.ExtKeyUsageClientAuth, "spiffe://iori.test/client/"+name)
	identity, err := tls.X509KeyPair(client, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		t.Fatal("could not load test CA")
	}
	return apiconfig.ControllerListener{
		Address: address, CertificateFile: proxyFile(t, dir, name+".crt", server),
		KeyFile: proxyFile(t, dir, name+".key", key), ClientCAFile: proxyFile(t, dir, name+"-ca.crt", root),
	}, &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS12}
}

func proxyKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func proxyCert(t *testing.T, cert, issuer *x509.Certificate, public ed25519.PublicKey, private ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, cert, issuer, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func proxyHTTPClient(t *testing.T, config *tls.Config) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: config}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: time.Second}
}

func reserveProxySocket(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func proxyFixtureDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(root, "iori-proxy-test.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func proxyFixtureConfig(t *testing.T, dir string, listeners ...apiconfig.ProxyListener) string {
	t.Helper()
	return proxyJSONFile(t, dir, "proxy.json", map[string]any{"version": 1, "listeners": listeners})
}

func proxyJSONFile(t *testing.T, dir, name string, data any) string {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return proxyFile(t, dir, name, raw)
}

func proxyFile(t *testing.T, dir, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
