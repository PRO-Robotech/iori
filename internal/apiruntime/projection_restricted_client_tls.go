// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type restrictedProjectionClient struct {
	uri string
	pin func() ([sha256.Size]byte, error)
}

// The additional CA is shared across installation peers, but only these exact
// leaves may authenticate with it. The original projection peers must verify
// with the original roots.
func configureRestrictedProjectionClients(config *tls.Config, serverLeaf *x509.Certificate,
	ca []byte, extra ...restrictedProjectionClient,
) (*tls.Config, error) {
	if config == nil || config.ClientCAs == nil || config.ClientAuth != tls.RequireAndVerifyClientCert ||
		config.MinVersion < tls.VersionTLS13 || config.GetConfigForClient != nil ||
		!ownerhttp.MatchesPeerURI(serverLeaf, kindidentity.DatabaseEnrollmentDirectoryServerURI) {
		return nil, errors.New("restricted projection peers require an installed private TLS listener")
	}
	block, remaining := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(remaining)) != 0 {
		return nil, errors.New("restricted projection peers require one dedicated client CA")
	}
	anchor, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !anchor.IsCA || !anchor.BasicConstraintsValid || anchor.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("restricted projection peers require a client CA certificate")
	}
	tlsConfig := config.Clone()
	tlsConfig.ClientCAs = config.ClientCAs.Clone()
	tlsConfig.ClientCAs.AddCert(anchor)
	if config.ClientCAs.Equal(tlsConfig.ClientCAs) {
		return nil, errors.New("restricted projection peers require their own client CA")
	}
	peers := make(map[string]func() ([sha256.Size]byte, error), len(extra))
	for _, peer := range extra {
		if !ownerhttp.ValidPeerURI(peer.uri) || peer.pin == nil || peers[peer.uri] != nil || ownerhttp.MatchesPeerURI(serverLeaf, peer.uri) {
			return nil, errors.New("invalid restricted projection peer enrollment")
		}
		peers[peer.uri] = peer.pin
	}
	serverPin := sha256.Sum256(serverLeaf.RawSubjectPublicKeyInfo)
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return dborderowner.ErrDenied
		}
		leaf := state.PeerCertificates[0]
		var pin func() ([sha256.Size]byte, error)
		if len(leaf.URIs) == 1 {
			uri := leaf.URIs[0].String()
			if ownerhttp.MatchesPeerURI(leaf, uri) {
				pin = peers[uri]
			}
		}
		if !slices.ContainsFunc(state.VerifiedChains, func(chain []*x509.Certificate) bool {
			return len(chain) != 0 && chain[len(chain)-1].Equal(anchor) == (pin != nil)
		}) {
			return dborderowner.ErrDenied
		}
		if pin != nil {
			expect, err := pin()
			if err != nil || expect == ([sha256.Size]byte{}) || expect == serverPin ||
				sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != expect || len(leaf.ExtKeyUsage) != 1 ||
				leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 {
				return dborderowner.ErrDenied
			}
			return nil
		}
		if config.VerifyConnection != nil {
			return config.VerifyConnection(state)
		}
		return nil
	}
	return tlsConfig, nil
}
