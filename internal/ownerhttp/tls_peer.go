// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"crypto/tls"
	"crypto/x509"
	"time"
)

// CertificateChainValidAt checks the validity periods of a previously
// verified chain or the certificate material retained by the local peer.
func CertificateChainValidAt(chain []*x509.Certificate, now time.Time) bool {
	if len(chain) == 0 {
		return false
	}
	for _, cert := range chain {
		if cert == nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return false
		}
	}
	return true
}

// PeerValidAt checks whether the presented TLS leaf still has a time-valid
// chain among the paths verified by the completed handshake.
func PeerValidAt(state tls.ConnectionState, now time.Time) bool {
	if !state.HandshakeComplete || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return false
	}
	leaf := state.PeerCertificates[0]
	for _, chain := range state.VerifiedChains {
		if len(chain) != 0 && leaf.Equal(chain[0]) && CertificateChainValidAt(chain, now) {
			return true
		}
	}
	return false
}
