// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsgrant

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// ServerMaterial must verify the projected serving pair against the currently
// installed root before returning either one. A broken renewal fails closed.
type ServerMaterial func() (tls.Certificate, *x509.CertPool, error)

// ServerTLS pins the caller independently of each new system trust generation.
// Every handshake receives its own immutable certificate and trust pool.
func ServerTLS(caller string, read ServerMaterial) (*tls.Config, error) {
	invalid := errors.New("invalid protected metrics listener")
	if read == nil || (caller != APICaller && caller != GatewayCaller) {
		return nil, invalid
	}
	load := func(*tls.ClientHelloInfo) (*tls.Config, error) {
		leaf, roots, err := read()
		if err != nil || leaf.Leaf == nil || len(leaf.Certificate) == 0 || leaf.PrivateKey == nil || roots == nil || roots.Equal(x509.NewCertPool()) {
			return nil, invalid
		}
		return &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots.Clone(),
			SessionTicketsDisabled: true, Certificates: []tls.Certificate{leaf}, NextProtos: []string{"http/1.1"},
			VerifyConnection: func(state tls.ConnectionState) error {
				if !VerifiedClient(state, caller) {
					return invalid
				}
				return nil
			},
		}, nil
	}
	cfg, err := load(nil)
	if err != nil {
		return nil, err
	}
	cfg.Certificates = nil
	cfg.GetConfigForClient = load
	return cfg, nil
}
