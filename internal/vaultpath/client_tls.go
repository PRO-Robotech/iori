// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"reflect"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func newDispatchTransport(config ClientConfig, host string, timeout time.Duration) (*http.Transport, error) {
	if !ownerhttp.ValidPeerURI(config.PeerURI) || config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) {
		return nil, errDispatchConfig
	}
	certificate, chain, err := dispatchCertificate(config.ClientCertificate, config.PeerURI)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		ServerName: host, RootCAs: config.RootCAs.Clone(), MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], config.PeerURI) ||
				bytes.Equal(state.PeerCertificates[0].RawSubjectPublicKeyInfo, certificate.Leaf.RawSubjectPublicKeyInfo) {
				return vaultkv.ErrUnavailable
			}
			return nil
		},
	}
	dialer := &net.Dialer{Timeout: timeout}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Transport{
		DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			handshake := tlsConfig.Clone()
			requested := false
			handshake.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if !ownerhttp.CertificateChainValidAt(chain, time.Now()) || request.SupportsCertificate(&certificate) != nil {
					return nil, vaultkv.ErrUnavailable
				}
				requested = true
				return &certificate, nil
			}
			conn, err := (&tls.Dialer{NetDialer: dialer, Config: handshake}).DialContext(ctx, network, address)
			if err != nil {
				return nil, vaultkv.ErrUnavailable
			}
			if !requested {
				_ = conn.Close()
				return nil, vaultkv.ErrUnavailable
			}
			return conn, nil
		},
		Protocols: protocols, DisableKeepAlives: true, DisableCompression: true,
		ResponseHeaderTimeout: timeout, MaxResponseHeaderBytes: 32 << 10,
	}, nil
}

func dispatchCertificate(source tls.Certificate, peerURI string) (tls.Certificate, []*x509.Certificate, error) {
	signer, ok := source.PrivateKey.(crypto.Signer)
	if !ok || len(source.Certificate) == 0 || nilSigner(signer) {
		return tls.Certificate{}, nil, errDispatchConfig
	}
	certificate := tls.Certificate{
		Certificate:                  make([][]byte, len(source.Certificate)),
		PrivateKey:                   signer,
		SupportedSignatureAlgorithms: slices.Clone(source.SupportedSignatureAlgorithms),
	}
	chain := make([]*x509.Certificate, len(certificate.Certificate))
	for i, der := range source.Certificate {
		certificate.Certificate[i] = bytes.Clone(der)
		parsed, err := x509.ParseCertificate(certificate.Certificate[i])
		if err != nil {
			return tls.Certificate{}, nil, errDispatchConfig
		}
		chain[i] = parsed
	}
	leaf := chain[0]
	if len(leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) || leaf.URIs[0].String() == peerURI ||
		!ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) || !ownerhttp.CertificateChainValidAt(chain, time.Now()) {
		return tls.Certificate{}, nil, errDispatchConfig
	}
	key, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(key, leaf.RawSubjectPublicKeyInfo) {
		return tls.Certificate{}, nil, errDispatchConfig
	}
	certificate.Leaf = leaf
	return certificate, chain, nil
}

func nilSigner(signer crypto.Signer) bool {
	if key, ok := signer.(ed25519.PrivateKey); ok {
		return len(key) != ed25519.PrivateKeySize
	}
	value := reflect.ValueOf(signer)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
