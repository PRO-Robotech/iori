// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/metricsattempt"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/metricsproxy"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

const ProxyApplicationMetricsMode = "application-metrics"

type metricsListenerProfile struct {
	Version                int           `json:"version"`
	InstallationID         string        `json:"installationId"`
	ClusterID              string        `json:"clusterId"`
	Audience               string        `json:"audience"`
	RegistryUID            string        `json:"configMapUid"`
	Listen                 HTTPSListener `json:"listen"`
	Client                 MTLS          `json:"client"`
	GatewayCertificateFile string        `json:"gatewayCertificateFile"`
	Attempts               struct {
		Generation     string `json:"generation"`
		FenceAt        string `json:"fenceAt"`
		AgentTokenFile string `json:"agentTokenFile"`
		ServerPin      string `json:"serverSpkiSha256"`
	} `json:"attempts"`
}

// OpenApplicationMetrics adds one private listener to the existing Proxy.
// Only the Gateway leaf certificate is projected here. The sole outbound
// identity is the installed Proxy ServiceAccount, shared by its two clients.
func OpenApplicationMetrics(ctx context.Context, path string) (*http.Server, func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, errMetricsProfile
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errMetricsProfile
	}
	defer clear(raw)
	var profile metricsListenerProfile
	if err := decodeStrictJSON(raw, &profile, "application metrics listener"); err != nil {
		return nil, nil, err
	}
	server, err := profile.open()
	if err != nil {
		return nil, nil, err
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	return server, func() {}, nil
}

func (p metricsListenerProfile) open() (*http.Server, error) {
	trust := metricsgrant.Trust{InstallationID: p.InstallationID, ClusterID: p.ClusterID, Origin: p.Audience}
	pin, ok := canonicalPublicPin(p.Attempts.ServerPin, false)
	fenceAt, err := time.Parse(time.RFC3339Nano, p.Attempts.FenceAt)
	if p.Version != 1 || !ok || err != nil || !trust.Valid() || !validListenerAddress(p.Listen.Address) {
		return nil, errMetricsProfile
	}
	registry, err := observationregistry.NewProjectedMetrics(kubeobserve.UID(p.RegistryUID))
	if err != nil {
		return nil, errMetricsProfile
	}
	scope := metricsproxy.ProjectedScope{Trust: trust, Registry: registry}
	clientTLS := func() (*tls.Config, error) {
		cfg, err := p.Client.Load()
		if err != nil || !metricsIdentity(&cfg.Certificates[0], cfg.RootCAs, observabilityhttp.VictoriaStatsProxyClientURI, x509.ExtKeyUsageClientAuth) {
			return nil, errMetricsProfile
		}
		cfg.MinVersion = tls.VersionTLS13
		return cfg, nil
	}
	outbound, err := clientTLS()
	if err != nil {
		return nil, err
	}
	serving := metricsServingIdentity(p.Listen, outbound.RootCAs, metricsgrant.ProxyIdentity)
	if _, err = serving(nil); err != nil {
		return nil, err
	}
	key := func() (ed25519.PublicKey, error) { return p.gatewayKey(outbound.RootCAs) }
	if _, err = key(); err != nil {
		return nil, err
	}
	attempts, err := metricsattempt.New(metricsattempt.Config{
		InstallationID: p.InstallationID, Generation: p.Attempts.Generation, FenceAt: fenceAt,
		AgentTokenFile: p.Attempts.AgentTokenFile, Origin: "https://openbao.prt-openbao.svc.cluster.local:8200",
		ServerSPKISHA256: pin, LoadTLS: clientTLS,
	})
	if err != nil {
		return nil, errMetricsProfile
	}
	logs, err := appmetrics.NewBoundVictoriaLogs(p.ClusterID, clientTLS)
	if err != nil {
		return nil, err
	}
	handler, err := metricsproxy.NewHandler(metricsproxy.Config{Trust: trust, PublicKey: key, Resolve: scope.Resolve, Attempts: attempts, Reader: logs, Concurrency: 8})
	if err != nil {
		return nil, err
	}
	server := ownerHTTPServer(p.Listen.Address, &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: outbound.RootCAs,
		GetCertificate: serving, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if !metricsgrant.VerifiedClient(s, metricsgrant.APICaller) {
				return errMetricsProfile
			}
			return nil
		},
	}, 5*time.Second)
	server.Handler = handler
	server.ReadTimeout = 3 * time.Second
	server.ReadHeaderTimeout = 2 * time.Second
	server.WriteTimeout = 8 * time.Second
	return server, nil
}

// cert-manager projects only tls.crt for this identity. Reject bundled keys,
// other PEM types and untrusted signers, including on a renewal.
func (p metricsListenerProfile) gatewayKey(roots *x509.CertPool) (ed25519.PublicKey, error) {
	raw, err := readMaterial(p.GatewayCertificateFile, maxCertificateSize, false)
	if err != nil {
		return nil, errMetricsProfile
	}
	defer clear(raw)
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.Equal(bytes.TrimSpace(raw), bytes.TrimSpace(pem.EncodeToMemory(block))) {
		return nil, errMetricsProfile
	}
	public, ok := metricsgrant.SigningPublicKey(block.Bytes, roots, time.Now())
	if !ok {
		return nil, errMetricsProfile
	}
	return public, nil
}
