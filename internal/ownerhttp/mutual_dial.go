// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"context"
	"crypto/tls"
	"net"
)

// DialMutualTLS never returns a server-only connection to the HTTP transport.
// The caller sets its own time budget, trust, peer identity and ALPN profile.
func DialMutualTLS(ctx context.Context, network, address string, dialer *net.Dialer, cfg *tls.Config, allowed func() bool) (net.Conn, error) {
	if ctx == nil || cfg == nil || cfg.RootCAs == nil {
		return nil, ErrInvalidConfig
	}
	handshake, requested, err := MutualTLSClientConfig(cfg, allowed)
	if err != nil {
		return nil, err
	}
	secure := tls.Dialer{NetDialer: dialer, Config: handshake}
	conn, err := secure.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if !requested() || ctx.Err() != nil || (allowed != nil && !allowed()) {
		_ = conn.Close()
		return nil, ErrUnavailable
	}
	return conn, nil
}
