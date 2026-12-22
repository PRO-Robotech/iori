// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observabilityhttp

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// VictoriaStatsProxyClientURI is the URI SAN for the target tls-iori-proxy-client profile.
const VictoriaStatsProxyClientURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy"

// NewVictoriaStatsProxy uses the installed VictoriaLogs statistics endpoint and
// requires the peer to request the Proxy component's authenticated TLS identity.
func NewVictoriaStatsProxy(loadTLS func() (*tls.Config, error), maxReplyBytes int64) (*Client, error) {
	return newClient(Config{
		URL: VictoriaStatsURL, PathSuffix: "/select/logsql/stats_query_range", LoadTLS: loadTLS,
		ReplyType: "application/json", MaxReplyBytes: maxReplyBytes,
	}, true)
}

func verifiedProxyStatsTLS(creds *tls.Config) (*tls.Config, error) {
	verified, err := verifiedClientTLS(creds, true)
	if err != nil || len(creds.Certificates) != 1 || len(creds.Certificates[0].Certificate) == 0 {
		return nil, errInvalidConfig
	}
	certificate := creds.Certificates[0]
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	now := time.Now()
	if err != nil || !ownerhttp.MatchesOnlyURI(leaf, VictoriaStatsProxyClientURI) ||
		now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.UnknownExtKeyUsage) != 0 ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) ||
		len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 {
		return nil, errInvalidConfig
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errInvalidConfig
	}
	publicKey, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(publicKey, leaf.RawSubjectPublicKeyInfo) {
		return nil, errInvalidConfig
	}
	certificate.Leaf = leaf
	verified.Certificates = []tls.Certificate{certificate}
	return verified, nil
}
