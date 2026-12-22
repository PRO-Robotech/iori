// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/metricsproxy"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	metricsInstallationEnv = "IORI_GATEWAY_METRICS_INSTALLATION_ID"
	metricsClusterEnv      = "IORI_GATEWAY_METRICS_CLUSTER_ID"
	metricsRegistryEnv     = "IORI_GATEWAY_METRICS_REGISTRY_UID"
)

func protectedMetricsEnabled() bool {
	for _, name := range []string{metricsInstallationEnv, metricsClusterEnv, metricsRegistryEnv} {
		if _, ok := os.LookupEnv(name); ok {
			return true
		}
	}
	return false
}

// An incomplete protected profile must never select the legacy path.
func (m gatewayMaterial) newRuntimeGateway(hosts Hosts, upstreams map[Backend]Upstream, policy *Policy) (*Gateway, error) {
	if !protectedMetricsEnabled() {
		return New(hosts, upstreams, policy)
	}
	trust := metricsgrant.Trust{InstallationID: os.Getenv(metricsInstallationEnv), ClusterID: os.Getenv(metricsClusterEnv), Origin: "https://" + hosts.Primary}
	registry, err := observationregistry.NewProjectedMetrics(kubeobserve.UID(os.Getenv(metricsRegistryEnv)))
	if err != nil || !trust.Valid() {
		return nil, gatewayMaterialError
	}
	if _, _, _, err = m.metricsCredentials(); err != nil {
		return nil, err
	}
	api := upstreams[Iori]
	api.TLS = &tls.Config{RootCAs: m.trust.backend, MinVersion: tls.VersionTLS13, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		client, _, _, err := m.metricsCredentials()
		if err != nil {
			return nil, err
		}
		return &client, nil
	}}
	upstreams[Iori] = api
	scope := metricsproxy.ProjectedScope{Trust: trust, Registry: registry}
	g, err := NewWithMetricsProof(hosts, upstreams, policy, MetricsAdmission{
		Trust: trust, Target: scope.Target,
		SigningKey: func() (ed25519.PrivateKey, error) {
			_, signer, _, err := m.metricsCredentials()
			return signer, err
		},
	})
	if err != nil {
		return nil, err
	}
	exchange := g.upstreams[Iori].transport
	for _, transport := range []*http.Transport{exchange.reads, exchange.writes} {
		transport.DialTLSContext = m.metricsDialer(transport.TLSClientConfig)
	}
	for _, backend := range []Backend{Login, Issuer, Catalog} {
		exchange := g.upstreams[backend].transport
		for _, transport := range []*http.Transport{exchange.reads, exchange.writes} {
			// Each protected exchange authenticates the peer against the current projection.
			transport.DisableKeepAlives = true
			transport.DialTLSContext = m.kanameDialer(transport.TLSClientConfig, backend == Login)
		}
	}
	return g, nil
}

func (m gatewayMaterial) metricsDialer(base *tls.Config) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		client, _, roots, err := m.metricsCredentials()
		if err != nil {
			return nil, err
		}
		cfg := base.Clone()
		cfg.RootCAs = roots
		return dialGatewayTLS(ctx, network, address, cfg, &client)
	}
}

// Load both credentials from one pinned Kubernetes projected-volume generation.
// Only this process receives the signing key. Renewal requires no restart.
func (m gatewayMaterial) metricsCredentials() (tls.Certificate, ed25519.PrivateKey, *x509.CertPool, error) {
	var client tls.Certificate
	var key ed25519.PrivateKey
	var roots *x509.CertPool
	err := withGatewayGeneration(m.directory, func(projection, generation *os.Root) error {
		raw, err := readGatewayFile(projection, generation, "backend-ca.crt", false, 128<<10)
		if err != nil {
			return gatewayMaterialError
		}
		roots, err = ownerhttp.SystemRoots(raw, time.Now())
		if err != nil {
			return gatewayMaterialError
		}
		now := time.Now()
		cert, _, err := readGatewayIdentity(projection, generation, gatewayIdentityProfile{
			file: "api", san: metricsgrant.GatewayCaller, tag: 6, usage: x509.ExtKeyUsageClientAuth,
		}, roots, now)
		if err != nil {
			return gatewayMaterialError
		}
		proof, _, err := readGatewayIdentity(projection, generation, gatewayIdentityProfile{
			file: "gateway-proof", san: metricsgrant.SigningIdentity, tag: 6, usage: x509.ExtKeyUsageCodeSigning,
		}, roots, now)
		if err != nil {
			return gatewayMaterialError
		}
		public, valid := metricsgrant.SigningPublicKey(proof.Certificate[0], roots, now)
		signer, ok := proof.PrivateKey.(ed25519.PrivateKey)
		if !valid || !ok || !public.Equal(signer.Public()) || public.Equal(cert.Leaf.PublicKey) {
			return gatewayMaterialError
		}
		client, key = cert, signer
		return nil
	})
	if err != nil {
		return tls.Certificate{}, nil, nil, gatewayMaterialError
	}
	return client, key, roots, nil
}
