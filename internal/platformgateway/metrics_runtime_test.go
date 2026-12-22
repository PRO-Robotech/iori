// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

func (f *runtimeFixture) metricsGeneration(serial int64) map[string][]byte {
	f.t.Helper()
	raw := f.materials(serial)
	api := f.leaf(gatewayIdentityProfile{usage: x509.ExtKeyUsageClientAuth, san: metricsgrant.GatewayCaller}, serial+3)
	f.issue(raw, "api", api, "backend", runtimeKey(f.t))
	leaf := f.leaf(gatewayIdentityProfile{usage: x509.ExtKeyUsageCodeSigning, san: metricsgrant.SigningIdentity}, serial+4)
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	parent := f.roots["backend"]
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent.cert, public, parent.key)
	if err != nil {
		f.t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		f.t.Fatal(err)
	}
	raw["gateway-proof.crt"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw["gateway-proof.key"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return raw
}

func TestProtectedGatewayActivationAndRenewal(t *testing.T) {
	fixture := newRuntimeFixture(t)
	base := fixture.materials(5)
	fixture.publish(base)
	material := fixture.loadedMaterial()
	open := func() (*Gateway, error) {
		return material.newRuntimeGateway(routeTestHosts, material.upstreams(), NewPolicy(policyUser(), nil))
	}
	t.Setenv("IORI_GATEWAY_METRICS_INSTALLATION_ID", "install")
	t.Setenv("IORI_GATEWAY_METRICS_CLUSTER_ID", "iori-kind")
	t.Setenv("IORI_GATEWAY_METRICS_REGISTRY_UID", "")
	if g, err := open(); g != nil || err == nil {
		t.Fatal("missing registry UID selected a weaker profile")
	}
	t.Setenv("IORI_GATEWAY_METRICS_REGISTRY_UID", "ed7daf76-3f52-48bf-ac9f-25f17d072f53")
	if g, err := open(); g != nil || err == nil {
		t.Fatal("missing credentials selected a weaker profile")
	}
	first := fixture.metricsGeneration(15)
	fixture.publish(first)
	gateway, err := open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.CloseIdleConnections)
	if gateway.metrics == nil {
		t.Fatal("protected route not installed")
	}
	sign := gateway.metrics.SigningKey
	key, err := sign()
	if err != nil {
		t.Fatal(err)
	}
	api := gateway.upstreams[Iori].transport.reads.TLSClientConfig
	client, err := api.GetClientCertificate(runtimeCertificateRequest(fixture.roots["backend"]))
	if err != nil || client.Leaf.SerialNumber.Int64() != 18 || api.VerifyConnection == nil {
		t.Fatal("wrong gateway client")
	}
	broken := fixture.metricsGeneration(25)
	broken["gateway-proof.key"] = first["gateway-proof.key"]
	fixture.publish(broken)
	if _, err := sign(); err == nil {
		t.Fatal("signed from a mixed generation")
	}
	if _, err := api.GetClientCertificate(nil); err == nil {
		t.Fatal("presented client from invalid generation")
	}
	fixture.publish(fixture.metricsGeneration(35))
	next, err := sign()
	if err != nil || next.Equal(key) {
		t.Fatal("signer did not rotate")
	}
	rotated, err := api.GetClientCertificate(runtimeCertificateRequest(fixture.roots["backend"]))
	if err != nil || rotated.Leaf.SerialNumber.Int64() != 38 {
		t.Fatal("API credentials did not rotate")
	}
	wrong := fixture.metricsGeneration(45)
	wrong["api.crt"], wrong["api.key"] = wrong["iam.crt"], wrong["iam.key"]
	fixture.publish(wrong)
	if _, err := sign(); err == nil {
		t.Fatal("accepted a Kaname credential as Iori Gateway")
	}
}

func TestGatewayMetricsDialUsesCurrentSystemRoot(t *testing.T) {
	fixture := newRuntimeFixture(t)
	fixture.publish(fixture.metricsGeneration(100))
	material := fixture.loadedMaterial()
	t.Setenv("IORI_GATEWAY_METRICS_INSTALLATION_ID", "install")
	t.Setenv("IORI_GATEWAY_METRICS_CLUSTER_ID", "iori-kind")
	t.Setenv("IORI_GATEWAY_METRICS_REGISTRY_UID", "ed7daf76-3f52-48bf-ac9f-25f17d072f53")
	g, err := material.newRuntimeGateway(routeTestHosts, material.upstreams(), NewPolicy(policyUser(), nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.CloseIdleConnections)
	server := func(f *runtimeFixture, clientAuth tls.ClientAuthType) string {
		leaf := f.leaf(gatewayIdentityProfile{san: ioriKindHost, usage: x509.ExtKeyUsageServerAuth}, 250)
		uri, err := url.Parse(metricsgrant.APIIdentity)
		if err != nil {
			t.Fatal(err)
		}
		leaf.URIs = []*url.URL{uri}
		raw := make(map[string][]byte)
		f.issue(raw, "upstream", leaf, "backend", runtimeKey(t))
		pair, err := tls.X509KeyPair(raw["upstream.crt"], raw["upstream.key"])
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(f.roots["backend"].cert)
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: clientAuth, ClientCAs: pool, MinVersion: tls.VersionTLS13}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	check := func(address string, allowed bool) {
		t.Helper()
		for _, tr := range []*http.Transport{g.upstreams[Iori].transport.reads, g.upstreams[Iori].transport.writes} {
			conn, err := tr.DialTLSContext(t.Context(), "tcp", address)
			if conn != nil {
				_ = conn.Close()
			}
			if (err == nil) != allowed {
				t.Fatalf("allowed=%v, handshake error %v", allowed, err)
			}
		}
	}
	old := server(fixture, tls.RequireAndVerifyClientCert)
	next := newRuntimeFixture(t)
	replacement := server(next, tls.RequireAndVerifyClientCert)
	check(old, true)
	check(replacement, false)
	check(server(fixture, tls.NoClientCert), false)
	extra := fixture.metricsGeneration(135)
	extra["backend-ca.crt"] = append(extra["backend-ca.crt"], next.roots["backend"].pem...)
	fixture.publish(extra)
	if _, err := g.metrics.SigningKey(); err == nil {
		t.Fatal("two roots selected for the single system CA")
	}
	check(old, false)
	mixed := fixture.metricsGeneration(150)
	mixed["backend-ca.crt"] = next.roots["backend"].pem
	fixture.publish(mixed)
	if _, err := g.metrics.SigningKey(); err == nil {
		t.Fatal("accepted old signer after trust changed")
	}
	check(old, false)
	fixture.publish(next.metricsGeneration(200))
	if _, err := g.metrics.SigningKey(); err != nil {
		t.Fatal(err)
	}
	check(replacement, true)
	check(old, false)
}
