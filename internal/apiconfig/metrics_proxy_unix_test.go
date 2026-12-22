//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/metricsproxy"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

func metricsProfileFixture(t *testing.T) (metricsListenerProfile, MTLS, func(string, string, x509.ExtKeyUsage) MTLS) {
	t.Helper()
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	serial := int64(10)
	issue := func(name, identity string, usage x509.ExtKeyUsage) MTLS {
		t.Helper()
		serial++
		if usage == x509.ExtKeyUsageServerAuth {
			return effectTestCertificate(t, dir, caFile, caKey, name, identity, usage, serial, "localhost")
		}
		return testServiceIdentity(t, dir, caFile, caKey, name, identity, usage, serial, nil)
	}
	proxy := issue("proxy", metricsgrant.ProxyIdentity, x509.ExtKeyUsageServerAuth)
	client := issue("client", observabilityhttp.VictoriaStatsProxyClientURI, x509.ExtKeyUsageClientAuth)
	gateway := issue("proof", metricsgrant.SigningIdentity, x509.ExtKeyUsageCodeSigning)
	api := issue("api", metricsgrant.APICaller, x509.ExtKeyUsageClientAuth)
	if err := os.Remove(gateway.KeyFile); err != nil {
		t.Fatal(err)
	}
	p := metricsListenerProfile{Version: 1, InstallationID: "isolated", ClusterID: "iori-kind", Audience: "https://iori.example.test",
		RegistryUID: "c00d9d8f-f4cc-4d47-ae75-60d58a1657e9", Client: client, GatewayCertificateFile: gateway.CertificateFile,
		Listen: HTTPSListener{Address: "127.0.0.1:8443", CertificateFile: proxy.CertificateFile, KeyFile: proxy.KeyFile}}
	p.Attempts.Generation = "f4e3cb17-72b9-4fe7-8de0-16a88fe425d3"
	p.Attempts.FenceAt = time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	p.Attempts.AgentTokenFile = "/vault/secrets/metrics.token"
	p.Attempts.ServerPin = strings.Repeat("a", 64)
	return p, api, issue
}

func TestOpenApplicationMetricsListener(t *testing.T) {
	p, api, issue := metricsProfileFixture(t)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedFixtureDir(t)
	config := writeFile(t, dir, "profile.json", raw, 0644)
	server, release, err := OpenApplicationMetrics(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	if server.TLSConfig.MinVersion != tls.VersionTLS13 || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert ||
		server.TLSConfig.VerifyConnection == nil || server.TLSConfig.GetConfigForClient == nil || !server.TLSConfig.SessionTicketsDisabled {
		t.Fatal("incomplete mutual TLS")
	}
	listener := effectTestListener(t)
	effectTestServe(t, server, listener)
	post := func(files MTLS) (int, error) {
		cfg, err := files.Load()
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}
		client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		res, err := client.Post("https://"+listener.Addr().String()+metricsproxy.Path, "application/json", bytes.NewBufferString(`{"proof":"invalid"}`))
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		return res.StatusCode, nil
	}
	if status, err := post(api); err != nil || status != http.StatusForbidden {
		t.Fatalf("valid API transport, invalid proof: %d %v", status, err)
	}
	if _, err := post(p.Client); err == nil {
		t.Fatal("proxy identity accepted in place of the API")
	}
	if _, err := post(issue("gateway", metricsgrant.GatewayCaller, x509.ExtKeyUsageClientAuth)); err == nil {
		t.Fatal("Gateway bypassed the API")
	}
	first, err := server.TLSConfig.GetConfigForClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	issue("proxy", metricsgrant.ProxyIdentity, x509.ExtKeyUsageServerAuth)
	refreshed, err := server.TLSConfig.GetConfigForClient(nil)
	if err != nil || refreshed.Certificates[0].Leaf.Equal(first.Certificates[0].Leaf) {
		t.Fatal("listener failed to reload a valid renewal")
	}
	// A trust-manager update can arrive before the newly issued leaves.
	// A running listener must not reuse any material from the former CA.
	writeTLSFiles(t, filepath.Dir(api.CAFile))
	if _, err := server.TLSConfig.GetConfigForClient(nil); err == nil {
		t.Fatal("kept serving the old leaf under new trust")
	}
	issue("proxy", metricsgrant.ProxyIdentity, x509.ExtKeyUsageServerAuth)
	if _, err := post(api); err == nil {
		t.Fatal("old API client accepted under a new root")
	}
	api = issue("api", metricsgrant.APICaller, x509.ExtKeyUsageClientAuth)
	if status, err := post(api); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("old signer should be unavailable: %d %v", status, err)
	}
	issue("proof", metricsgrant.SigningIdentity, x509.ExtKeyUsageCodeSigning)
	if status, err := post(api); err != nil || status != http.StatusForbidden {
		t.Fatalf("new root and leaves did not recover: %d %v", status, err)
	}
	issue("proof", metricsgrant.APICaller, x509.ExtKeyUsageClientAuth)
	if status, err := post(api); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("untrusted new signer: %d %v", status, err)
	}
	issue("proxy", metricsgrant.APIIdentity, x509.ExtKeyUsageServerAuth)
	if _, err := post(api); err == nil {
		t.Fatal("accepted a different server identity after rotation")
	}
}

func TestProtectedMetricsProfilesFailClosed(t *testing.T) {
	p, api, issue := metricsProfileFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*metricsListenerProfile)
	}{
		{"wrong client", func(v *metricsListenerProfile) { v.Client = api }},
		{"missing signer", func(v *metricsListenerProfile) { v.GatewayCertificateFile = "" }},
		{"other signer", func(v *metricsListenerProfile) { v.GatewayCertificateFile = api.CertificateFile }},
		{"foreign listener", func(v *metricsListenerProfile) {
			v.Listen.CertificateFile, v.Listen.KeyFile = api.CertificateFile, api.KeyFile
		}},
		{"bad registry", func(v *metricsListenerProfile) { v.RegistryUID = "latest" }},
		{"unset generation", func(v *metricsListenerProfile) { v.Attempts.Generation = "" }},
		{"bad server pin", func(v *metricsListenerProfile) { v.Attempts.ServerPin = strings.Repeat("A", 64) }},
		{"missing fence", func(v *metricsListenerProfile) { v.Attempts.FenceAt = "" }},
		{"relative credential", func(v *metricsListenerProfile) { v.Attempts.AgentTokenFile = "agent.token" }},
		{"caller URL", func(v *metricsListenerProfile) { v.Audience = "https://example.test/path" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := p
			tc.change(&profile)
			if srv, err := profile.open(); err == nil || srv != nil {
				t.Fatal("invalid profile created a server")
			}
		})
	}
	trust := metricsgrant.Trust{InstallationID: p.InstallationID, ClusterID: p.ClusterID, Origin: p.Audience}
	endpoint := metricsProxyEndpoint{Origin: "https://iori-proxy.prt-iori.svc.cluster.local:11443", TLS: api}
	reader, err := endpoint.reader(trust)
	if err != nil {
		t.Fatal(err)
	}
	installed, ok := reader.(metricsProxyReader)
	if !ok {
		t.Fatal("unexpected fallback")
	}
	issue("api", metricsgrant.GatewayCaller, x509.ExtKeyUsageClientAuth)
	if _, err := installed.client(); err == nil {
		t.Fatal("reused previous API credential after issuer changed the identity")
	}
	issue("api", metricsgrant.APICaller, x509.ExtKeyUsageClientAuth)
	if _, err := installed.client(); err != nil {
		t.Fatal("did not recover on new API identity")
	}
	if _, err := installed.Read(t.Context(), store.Address{}, appmetrics.Query{}); err == nil {
		t.Fatal("read without Gateway context")
	}
}

func TestApplicationMetricsProfilePinsAPIServerAndGatewayTrust(t *testing.T) {
	p, api, issue := metricsProfileFixture(t)
	public := issue("public", metricsgrant.APIIdentity, x509.ExtKeyUsageServerAuth)
	private := issue("private", "spiffe://iori-kind.local/owners/controller", x509.ExtKeyUsageServerAuth)
	cfg := Config{
		Public:  HTTPSListener{Address: ":8443", CertificateFile: public.CertificateFile, KeyFile: public.KeyFile},
		Private: ControllerListener{Address: ":8444", CertificateFile: private.CertificateFile, KeyFile: private.KeyFile, ClientCAFile: private.CAFile},
	}
	base, err := cfg.LoadServer()
	if err != nil || base.GatewayIdentity != nil {
		t.Fatal("changed an unselected listener")
	}
	cfg.Runtime.Victoria = &victoriaConfig{ClusterID: p.ClusterID, RegistryUID: p.RegistryUID,
		MetricsProxy: &metricsProxyEndpoint{Origin: "https://iori-proxy.prt-iori.svc.cluster.local:11443", TLS: api}}
	server, err := cfg.LoadServer()
	if err != nil || server.GatewayIdentity == nil {
		t.Fatal("missing mTLS ingress for required Gateway")
	}
	first, _, err := server.GatewayIdentity()
	if err != nil {
		t.Fatal(err)
	}
	issue("public", metricsgrant.ProxyIdentity, x509.ExtKeyUsageServerAuth)
	if _, _, err := server.GatewayIdentity(); err == nil {
		t.Fatal("chose Proxy certificate during API renewal")
	}
	if _, err := cfg.LoadServer(); err == nil {
		t.Fatal("started with a different server identity")
	}
	issue("public", metricsgrant.APIIdentity, x509.ExtKeyUsageServerAuth)
	next, _, err := server.GatewayIdentity()
	if err != nil || next.Leaf.Equal(first.Leaf) {
		t.Fatal("failed to load renewed API certificate")
	}
	writeTLSFiles(t, filepath.Dir(api.CAFile))
	if _, _, err := server.GatewayIdentity(); err == nil {
		t.Fatal("served stale material after a root switch")
	}
	issue("public", metricsgrant.APIIdentity, x509.ExtKeyUsageServerAuth)
	renewed, roots, err := server.GatewayIdentity()
	if err != nil || renewed.Leaf.Equal(next.Leaf) || roots == nil {
		t.Fatal("API did not adopt the newly issued trust bundle")
	}
	cfg.Runtime.Victoria.MetricsProxy.TLS.CAFile = ""
	if _, err := cfg.LoadServer(); err == nil {
		t.Fatal("fell back to a server-only API")
	}
}
