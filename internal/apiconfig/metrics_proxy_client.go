// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/metricsproxy"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
)

var errMetricsProfile = errors.New("invalid protected application metrics profile")

// The API gets a client identity and the system CA. Neither Gateway signing
// material nor credentials for the Proxy's destinations belong in this profile.
type metricsProxyEndpoint struct {
	Origin string `json:"origin"`
	TLS    MTLS   `json:"tls"`
}

func (p metricsProxyEndpoint) gateway(cfg *apiserver.Config, listener HTTPSListener) error {
	roots, err := LoadRoots(p.TLS.CAFile)
	if err != nil {
		return errMetricsProfile
	}
	get := metricsServingIdentity(listener, roots, metricsgrant.APIIdentity)
	if _, err = get(nil); err != nil {
		return err
	}
	cfg.GatewayRoots, cfg.GatewayCertificate = roots, get
	return nil
}

func metricsServingIdentity(files HTTPSListener, roots *x509.CertPool, uri string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := loadKeyPair(files.CertificateFile, files.KeyFile)
		if err != nil || !metricsIdentity(&pair, roots, uri, x509.ExtKeyUsageServerAuth) {
			return nil, errMetricsProfile
		}
		return &pair, nil
	}
}

func metricsIdentity(pair *tls.Certificate, roots *x509.CertPool, uri string, usage x509.ExtKeyUsage) bool {
	if pair == nil || len(pair.Certificate) == 0 || roots == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !ownerhttp.MatchesPeerURI(leaf, uri) || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != usage || len(leaf.UnknownExtKeyUsage) != 0 || !time.Now().Before(leaf.NotAfter) {
		return false
	}
	if usage == x509.ExtKeyUsageClientAuth && (leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		!ownerhttp.MatchesOnlyURI(leaf, uri)) {
		return false
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}})
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
		return false
	}
	root := chains[0][1]
	if !root.IsCA || root.CheckSignatureFrom(root) != nil {
		return false
	}
	pair.Leaf = leaf
	return true
}

func (p metricsProxyEndpoint) reader(trust metricsgrant.Trust) (service.ApplicationMetricsReader, error) {
	installed := metricsProxyReader{endpoint: p, trust: trust}
	if _, err := installed.client(); err != nil {
		return nil, errMetricsProfile
	}
	return installed, nil
}

type metricsProxyReader struct {
	endpoint metricsProxyEndpoint
	trust    metricsgrant.Trust
}

func (r metricsProxyReader) client() (*metricsproxy.Client, error) {
	tlsConfig, err := r.endpoint.TLS.Load()
	if err != nil || !metricsIdentity(&tlsConfig.Certificates[0], tlsConfig.RootCAs, metricsgrant.APICaller, x509.ExtKeyUsageClientAuth) {
		return nil, errMetricsProfile
	}
	return metricsproxy.NewClient(r.trust, r.endpoint.Origin, tlsConfig.Certificates[0], tlsConfig.RootCAs)
}

func (r metricsProxyReader) Read(ctx context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
	// ownerhttp pins one identity per client. Load the current projected pair
	// for each exchange, including a renewal that changed the public key.
	if ctx == nil || ctx.Err() != nil {
		return nil, appmetrics.ErrUnavailable
	}
	c, err := r.client()
	if err != nil {
		return nil, appmetrics.ErrUnavailable
	}
	return c.Read(ctx, address, query)
}
