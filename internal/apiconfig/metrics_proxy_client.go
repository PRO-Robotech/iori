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

func metricsSystemRoots(file string) (*x509.CertPool, error) {
	raw, err := readMaterial(file, maxCertificateSize, false)
	if err != nil {
		return nil, errMetricsProfile
	}
	defer clear(raw)
	return ownerhttp.SystemRoots(raw, time.Now())
}

func metricsClientTLS(files MTLS, uri string) (*tls.Config, error) {
	roots, err := metricsSystemRoots(files.CAFile)
	if err != nil {
		return nil, errMetricsProfile
	}
	pair, err := loadKeyPair(files.CertificateFile, files.KeyFile)
	if err != nil || !metricsIdentity(&pair, roots, uri, x509.ExtKeyUsageClientAuth) {
		return nil, errMetricsProfile
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}, nil
}

// The API gets a client identity and the system CA. Neither Gateway signing
// material nor credentials for the Proxy's destinations belong in this profile.
type metricsProxyEndpoint struct {
	Origin string `json:"origin"`
	TLS    MTLS   `json:"tls"`
}

func (p metricsProxyEndpoint) gateway(cfg *apiserver.Config, listener HTTPSListener) error {
	get := metricsServingIdentity(listener, p.TLS.CAFile, metricsgrant.APIIdentity)
	if _, _, err := get(); err != nil {
		return err
	}
	cfg.GatewayIdentity = get
	return nil
}

func metricsServingIdentity(files HTTPSListener, caFile, uri string) metricsgrant.ServerMaterial {
	return func() (tls.Certificate, *x509.CertPool, error) {
		roots, err := metricsSystemRoots(caFile)
		if err != nil {
			return tls.Certificate{}, nil, errMetricsProfile
		}
		pair, err := loadKeyPair(files.CertificateFile, files.KeyFile)
		if err != nil || !metricsIdentity(&pair, roots, uri, x509.ExtKeyUsageServerAuth) {
			return tls.Certificate{}, nil, errMetricsProfile
		}
		return pair, roots, nil
	}
}

func metricsIdentity(pair *tls.Certificate, roots *x509.CertPool, uri string, usage x509.ExtKeyUsage) bool {
	return len(systemIdentityChain(pair, roots, uri, usage, time.Now())) == 2
}

func systemIdentityChain(pair *tls.Certificate, roots *x509.CertPool, uri string, usage x509.ExtKeyUsage, now time.Time) []*x509.Certificate {
	if pair == nil || len(pair.Certificate) == 0 || roots == nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !ownerhttp.MatchesPeerURI(leaf, uri) || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != usage || len(leaf.UnknownExtKeyUsage) != 0 || !now.Before(leaf.NotAfter) {
		return nil
	}
	if usage == x509.ExtKeyUsageClientAuth && (leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		!ownerhttp.MatchesOnlyURI(leaf, uri)) {
		return nil
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}, CurrentTime: now})
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
		return nil
	}
	root := chains[0][1]
	if !root.IsCA || root.CheckSignatureFrom(root) != nil {
		return nil
	}
	pair.Leaf = leaf
	return chains[0]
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
	tlsConfig, err := metricsClientTLS(r.endpoint.TLS, metricsgrant.APICaller)
	if err != nil {
		return nil, errMetricsProfile
	}
	return metricsproxy.NewClient(r.trust, r.endpoint.Origin, tlsConfig.Certificates[0], tlsConfig.RootCAs)
}

func (r metricsProxyReader) Read(ctx context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
	series, err := r.ReadCovered(ctx, address, query)
	return series.Samples, err
}

func (r metricsProxyReader) ReadCovered(ctx context.Context, address store.Address, query appmetrics.Query) (appmetrics.Series, error) {
	// ownerhttp pins one identity per client. Load the current projected pair
	// for each exchange, including a renewal that changed the public key.
	if ctx == nil || ctx.Err() != nil {
		return appmetrics.Series{}, appmetrics.ErrUnavailable
	}
	c, err := r.client()
	if err != nil {
		return appmetrics.Series{}, appmetrics.ErrUnavailable
	}
	return c.ReadCovered(ctx, address, query)
}
