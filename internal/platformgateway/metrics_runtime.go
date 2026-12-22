// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/metricsproxy"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

// An incomplete protected profile must never select the legacy path.
func (m gatewayMaterial) newRuntimeGateway(hosts Hosts, upstreams map[Backend]Upstream, policy *Policy) (*Gateway, error) {
	installation, setInstallation := os.LookupEnv("IORI_GATEWAY_METRICS_INSTALLATION_ID")
	cluster, setCluster := os.LookupEnv("IORI_GATEWAY_METRICS_CLUSTER_ID")
	registryUID, setRegistry := os.LookupEnv("IORI_GATEWAY_METRICS_REGISTRY_UID")
	if !setInstallation && !setCluster && !setRegistry {
		return New(hosts, upstreams, policy)
	}
	trust := metricsgrant.Trust{InstallationID: installation, ClusterID: cluster, Origin: "https://" + hosts.Primary}
	registry, err := observationregistry.NewProjectedMetrics(kubeobserve.UID(registryUID))
	if err != nil || !trust.Valid() {
		return nil, gatewayMaterialError
	}
	if _, _, err = m.metricsCredentials(); err != nil {
		return nil, err
	}
	api := upstreams[Iori]
	api.TLS = &tls.Config{RootCAs: m.trust.backend, MinVersion: tls.VersionTLS13, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		client, _, err := m.metricsCredentials()
		if err != nil {
			return nil, err
		}
		return &client, nil
	}}
	upstreams[Iori] = api
	scope := metricsproxy.ProjectedScope{Trust: trust, Registry: registry}
	return NewWithMetricsProof(hosts, upstreams, policy, MetricsAdmission{
		Trust: trust, Target: scope.Target,
		SigningKey: func() (ed25519.PrivateKey, error) {
			_, signer, err := m.metricsCredentials()
			return signer, err
		},
	})
}

// Load both credentials from one pinned Kubernetes projected-volume generation.
// Only this process receives the signing key. Renewal requires no restart.
func (m gatewayMaterial) metricsCredentials() (tls.Certificate, ed25519.PrivateKey, error) {
	var client tls.Certificate
	var key ed25519.PrivateKey
	err := withGatewayGeneration(m.directory, func(projection, generation *os.Root) error {
		now := time.Now()
		cert, err := readGatewayIdentity(projection, generation, gatewayIdentityProfile{
			file: "api", san: metricsgrant.GatewayCaller, tag: 6, usage: x509.ExtKeyUsageClientAuth,
		}, m.trust.backend, now)
		if err != nil {
			return gatewayMaterialError
		}
		proof, err := readGatewayIdentity(projection, generation, gatewayIdentityProfile{
			file: "gateway-proof", san: metricsgrant.SigningIdentity, tag: 6, usage: x509.ExtKeyUsageCodeSigning,
		}, m.trust.backend, now)
		if err != nil {
			return gatewayMaterialError
		}
		public, valid := metricsgrant.SigningPublicKey(proof.Certificate[0], m.trust.backend, now)
		signer, ok := proof.PrivateKey.(ed25519.PrivateKey)
		if !valid || !ok || !public.Equal(signer.Public()) || public.Equal(cert.Leaf.PublicKey) {
			return gatewayMaterialError
		}
		client, key = cert, signer
		return nil
	})
	if err != nil {
		return tls.Certificate{}, nil, gatewayMaterialError
	}
	return client, key, nil
}
