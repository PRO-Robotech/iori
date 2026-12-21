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
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
)

const (
	proxyRegistryPath = "/v1/check-manifest"
	proxyReadbackPath = "/v1/kubernetes/deployment:observe"
)

func TestProxyServesTypedListenersSeparately(t *testing.T) {
	dir := proxyFixtureDir(t)
	registrySocket := reserveProxySocket(t)
	kubeSocket := reserveProxySocket(t)
	registryAddress, kubeAddress := registrySocket.Addr().String(), kubeSocket.Addr().String()
	registryProfile, registryTLS := proxyRegistryFixture(t, dir, registryAddress)
	kubeProfile, kubeTLS := proxyKubernetesFixture(t, dir, kubeAddress)
	proxy := proxyFixtureConfig(t, dir, registryProfile, kubeProfile)
	registrySocket.Close()
	kubeSocket.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	var proxyErr error
	go func() {
		defer close(stopped)
		proxyErr = runProxy(ctx, proxy)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
			if !t.Failed() && proxyErr != nil {
				t.Error(proxyErr)
			}
		case <-time.After(12 * time.Second):
			t.Error("proxy did not shut down")
		}
	})

	registryTLS.MaxVersion = tls.VersionTLS12
	registry := proxyHTTPClient(t, registryTLS)
	kubernetes := proxyHTTPClient(t, kubeTLS)
	for _, check := range []struct {
		client *http.Client
		addr   string
		path   string
		want   int
	}{
		{registry, registryAddress, proxyRegistryPath, http.StatusMethodNotAllowed},
		{kubernetes, kubeAddress, proxyReadbackPath, http.StatusMethodNotAllowed},
		{registry, registryAddress, proxyReadbackPath, http.StatusNotFound},
		{kubernetes, kubeAddress, proxyRegistryPath, http.StatusNotFound},
		{kubernetes, kubeAddress, "/api/v1/namespaces", http.StatusNotFound},
	} {
		deadline := time.Now().Add(3 * time.Second)
		for {
			response, err := check.client.Get("https://" + check.addr + check.path)
			if err == nil {
				response.Body.Close()
				if response.StatusCode != check.want {
					t.Fatalf("GET %s: got %d, want %d", check.path, response.StatusCode, check.want)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("GET %s: %v", check.path, err)
			}
			select {
			case <-stopped:
				t.Fatalf("proxy stopped before serving: %v", proxyErr)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	wrongIdentity := kubeTLS.Clone()
	wrongIdentity.Certificates = registryTLS.Certificates
	noIdentity := kubeTLS.Clone()
	noIdentity.Certificates = nil
	obsoleteTLS := kubeTLS.Clone()
	obsoleteTLS.MaxVersion = tls.VersionTLS12
	for _, invalid := range []*tls.Config{wrongIdentity, noIdentity, obsoleteTLS} {
		response, err := proxyHTTPClient(t, invalid).Get("https://" + kubeAddress + proxyReadbackPath)
		if err == nil {
			response.Body.Close()
			t.Fatal("Kubernetes readback accepted a foreign or insufficient TLS connection")
		}
	}
	response, err := kubernetes.Post("https://"+kubeAddress+proxyReadbackPath, "application/json",
		strings.NewReader(`{"version":1,"scope":{"accountId":"other"}}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatal("Kubernetes readback did not enforce the original scope")
	}
}

func TestProxyRollsBackFailedBind(t *testing.T) {
	dir := proxyFixtureDir(t)
	available := reserveProxySocket(t)
	occupied := reserveProxySocket(t)
	address := available.Addr().String()
	first, _ := proxyRegistryFixture(t, dir, address)
	second, _ := proxyKubernetesFixture(t, dir, occupied.Addr().String())
	path := proxyFixtureConfig(t, dir, first, second)
	available.Close()
	if err := runProxy(t.Context(), path); err == nil || !strings.Contains(err.Error(), `bind proxy listener "readback"`) {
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
	for _, mode := range []string{"portal-enroll", "controller-enroll", "openbao-binding-lease", "openbao-binding-enrollment", "proxy"} {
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

func proxyRegistryFixture(t *testing.T, dir, address string) (apiconfig.ProxyListener, *tls.Config) {
	t.Helper()
	listen, client := proxyTLSFixture(t, dir, address, "registry")
	path := proxyJSONFile(t, dir, "registry.json", map[string]any{
		"version": 1, "installationId": "iori", "registryId": "registry", "timeout": "2s",
		"callerUri": "spiffe://iori.test/client/registry", "listen": listen, "emptyScopes": true,
		"upstream": map[string]any{"origin": "https://registry.example", "caFile": listen.ClientCAFile},
		"profiles": map[string]any{"amd64": map[string]any{"platforms": []string{"linux/amd64"}}},
	})
	return apiconfig.ProxyListener{Name: "registry", Mode: "registry", ConfigFile: path}, client
}

func proxyKubernetesFixture(t *testing.T, dir, address string) (apiconfig.ProxyListener, *tls.Config) {
	t.Helper()
	listen, client := proxyTLSFixture(t, dir, address, "readback")
	path := proxyJSONFile(t, dir, "kube.json", map[string]any{
		"version": 1, "installationId": "iori", "targetId": "target", "timeout": "2s",
		"listener": map[string]any{"callerUri": "spiffe://iori.test/client/readback", "listen": listen},
		"kubernetes": map[string]any{
			"origin": "https://kube.example", "caFile": listen.ClientCAFile,
			"tokenFile": proxyFile(t, dir, "token", []byte("fixture-only")),
		},
		"slot": map[string]any{
			"accountId": "account", "projectId": "project", "applicationId": "application", "environmentId": "environment",
			"componentId": "component", "clusterId": "cluster", "namespaceUid": "namespace-uid",
			"serviceAccountUid": "account-uid", "deploymentName": "application", "deploymentUid": "deployment-uid",
			"selectorLabels": map[string]string{"app": "application"},
		},
	})
	return apiconfig.ProxyListener{Name: "readback", Mode: "kubernetes", ConfigFile: path}, client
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
