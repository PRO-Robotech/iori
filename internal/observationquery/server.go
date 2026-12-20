// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package observationquery exposes Iori's fixed private observability queries.
package observationquery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const callerURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"

// Run serves installed, read-only observation queries until ctx is canceled.
// read must return the current verified registry snapshot.
func Run(ctx context.Context, read func() (*observationregistry.Registry, error)) error {
	if read == nil {
		return errors.New("observation query requires a registry reader")
	}
	transport := backendTransport()
	defer transport.CloseIdleConnections()
	server := NewServer(read, transport, "/etc/iori/tls/tls.crt", "/etc/iori/tls/tls.key", "/etc/iori/reader/ca.crt")
	var config net.ListenConfig
	listener, err := config.Listen(ctx, "tcp", ":8443")
	if err != nil {
		return err
	}
	defer listener.Close()
	return serve(ctx, server, listener)
}

// NewServer configures the private query server with a registry reader, backend
// transport, and projected mTLS files. The caller serves it over TLS.
func NewServer(read func() (*observationregistry.Registry, error), transport http.RoundTripper,
	certFile, keyFile, caFile string,
) *http.Server {
	handler := newQueryHandler(read, transport)
	handler.workloadCluster = os.Getenv("IORI_WORKLOAD_USAGE_CLUSTER_ID")
	return newQueryServer(handler, readerTLS(certFile, keyFile, caFile))
}

func serve(ctx context.Context, server *http.Server, listener net.Listener) error {
	shutdown := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		drain, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		err := server.Shutdown(drain)
		if err != nil {
			_ = server.Close()
		}
		shutdown <- err
	})
	err := server.ServeTLS(listener, "", "")
	if !stop() {
		if shutdownErr := <-shutdown; shutdownErr != nil {
			return shutdownErr
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newQueryServer(handler http.Handler, config *tls.Config) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Server{
		Handler: handler, TLSConfig: config, Protocols: protocols,
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 3 * time.Second, IdleTimeout: 15 * time.Second,
		MaxHeaderBytes: 8 << 10, ErrorLog: log.New(io.Discard, "", 0),
	}
}

func readerTLS(certFile, keyFile, caFile string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			pair, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return nil, errors.New("invalid observation query serving certificate")
			}
			pem, err := os.ReadFile(caFile)
			cas := x509.NewCertPool()
			if err != nil || !cas.AppendCertsFromPEM(pem) {
				return nil, errors.New("invalid observation query reader CA")
			}
			// Full handshakes verify the current CA and the exact encoded URI SAN.
			return &tls.Config{
				MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
				Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cas,
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
						!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], callerURI) {
						return errors.New("invalid observation query reader identity")
					}
					return nil
				},
			}, nil
		},
	}
}
