// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
)

// The existing private Iori listener has one server identity. Each client
// identity has its own issuing authority and a disjoint set of methods.
// Never allow the issuer CA to authenticate the publisher, or vice versa.
func (a *managedIssuerAuthority) mount(server *http.Server, issuerPEM []byte) error {
	if server == nil || server.Handler == nil || server.TLSConfig == nil || server.TLSConfig.VerifyConnection == nil ||
		server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil ||
		server.TLSConfig.MinVersion != tls.VersionTLS13 || !server.TLSConfig.SessionTicketsDisabled {
		return errors.New("managed HTTPS requires a private, verified TLS listener")
	}
	issuer, err := issuercontrol.NewAssignmentHandler(a, a.projection.installationID, a.projection.cluster)
	if err != nil {
		return err
	}
	publisher := server.Handler
	tlsConfig := server.TLSConfig
	checkPublisher := tlsConfig.VerifyConnection
	publisherRoots := tlsConfig.ClientCAs.Clone()
	issuerRoots := x509.NewCertPool()
	roots := publisherRoots.Clone()
	if !issuerRoots.AppendCertsFromPEM(issuerPEM) || issuerRoots.Equal(publisherRoots) || !roots.AppendCertsFromPEM(issuerPEM) {
		return errors.New("managed HTTPS requires dedicated client trust")
	}
	tlsConfig.ClientCAs = roots
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if issuercontrol.IsAssignmentPeer(&state) {
			return verifyManagedPeer(state, issuerRoots)
		}
		if err := checkPublisher(state); err != nil {
			return err
		}
		return verifyManagedPeer(state, publisherRoots)
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if issuercontrol.IsAssignmentPeer(r.TLS) {
			issuer.ServeHTTP(w, r)
			return
		}
		publisher.ServeHTTP(w, r)
	})
	return nil
}

func verifyManagedPeer(state tls.ConnectionState, roots *x509.CertPool) error {
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return issuercontrol.ErrInvalidAssignment
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}
