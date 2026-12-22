// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func (g *kanameGeneration) dialHTTP(transport *http.Transport, timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		// net/http applies its enabled ALPN protocols before calling the dialer.
		return ownerhttp.DialMutualTLS(ctx, network, address, nil, transport.TLSClientConfig, g.valid)
	}
}

type kanameMutualTLS struct {
	credentials.TransportCredentials
	config  *tls.Config
	allowed func() bool
}

func newKanameMutualTLS(base *tls.Config, allowed func() bool) *kanameMutualTLS {
	config := base.Clone()
	return &kanameMutualTLS{TransportCredentials: credentials.NewTLS(config), config: config, allowed: allowed}
}

func (m *kanameMutualTLS) Clone() credentials.TransportCredentials {
	return newKanameMutualTLS(m.config, m.allowed)
}

func (m *kanameMutualTLS) OverrideServerName(name string) error {
	if err := m.TransportCredentials.OverrideServerName(name); err != nil {
		return err
	}
	m.config.ServerName = name
	return nil
}

func (m *kanameMutualTLS) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	config, requested, err := ownerhttp.MutualTLSClientConfig(m.config, m.allowed)
	if err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	conn, auth, err := credentials.NewTLS(config).ClientHandshake(ctx, authority, raw)
	if err != nil {
		return nil, nil, err
	}
	verified, ok := auth.(credentials.TLSInfo)
	if !requested() || !m.allowed() || !ok || verified.State.NegotiatedProtocol != "h2" {
		_ = conn.Close()
		return nil, nil, ErrUnavailable
	}
	return conn, auth, nil
}
