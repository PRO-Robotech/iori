// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"slices"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func currentAdmissionClientCertificate(files MTLS) func(context.Context) (tls.Certificate, error) {
	return func(ctx context.Context) (tls.Certificate, error) {
		if err := ctx.Err(); err != nil {
			return tls.Certificate{}, err
		}
		return loadAdmissionKeyPair(files.CertificateFile, files.KeyFile)
	}
}

func nativeJobServerPin(path string, owner ownerhttp.Config) ([sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	invalid := errors.New("native Job requires its projected proxy server certificate and verified TLS identity")
	origin, err := url.Parse(owner.Origin)
	if err != nil || !validMaterialPath(path) || owner.RootCAs == nil ||
		!installedProxyEndpoint(owner.Origin, owner.PeerURI, installationProxyPolicyOrigin) {
		return empty, invalid
	}
	raw, err := readMaterial(path, maxCertificateSize, false)
	if err != nil {
		return empty, invalid
	}
	chain := []*x509.Certificate{}
	for raw = bytes.TrimSpace(raw); len(raw) > 0; raw = bytes.TrimSpace(raw) {
		if len(chain) >= 4 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return empty, invalid
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return empty, invalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return empty, invalid
		}
		chain, raw = append(chain, cert), rest
	}
	if len(chain) == 0 || chain[0].IsCA || !ownerhttp.MatchesPeerURI(chain[0], owner.PeerURI) ||
		!slices.Contains(chain[0].ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return empty, invalid
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		if !cert.IsCA {
			return empty, invalid
		}
		intermediates.AddCert(cert)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: origin.Hostname(), Roots: owner.RootCAs, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return empty, invalid
	}
	return sha256.Sum256(chain[0].RawSubjectPublicKeyInfo), nil
}
