// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type mutualTLS struct {
	credentials.TransportCredentials
	config       *tls.Config
	clientExpiry time.Time
	generation   *authorityGeneration
}

func newMutualTLS(config *tls.Config, clientExpiry time.Time) mutualTLS {
	return mutualTLS{TransportCredentials: credentials.NewTLS(config), config: config, clientExpiry: clientExpiry}
}

func (m mutualTLS) Clone() credentials.TransportCredentials {
	clone := newMutualTLS(m.config.Clone(), m.clientExpiry)
	clone.generation = m.generation
	return clone
}

func (m mutualTLS) ClientHandshake(ctx context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	var peerDeadline time.Time
	config, clientCertificateRequested, err := ownerhttp.MutualTLSClientConfig(m.config, func() bool {
		return m.generation == nil || (m.generation.valid() && time.Now().Before(peerDeadline))
	})
	if err != nil {
		return nil, nil, errTLS
	}
	if m.generation != nil {
		verify := config.VerifyConnection
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if err := verify(state); err != nil {
				return err
			}
			peerDeadline = ownerhttp.SystemChainDeadline(state, time.Now())
			if !m.generation.valid() || peerDeadline.IsZero() {
				return errTLS
			}
			return nil
		}
	}
	conn, auth, err := credentials.NewTLS(config).ClientHandshake(ctx, config.ServerName, raw)
	if err != nil {
		return nil, nil, errTLS
	}
	verified, ok := auth.(credentials.TLSInfo)
	// A server may complete TLS without requesting any client certificate.
	// Give gRPC a transport only after the bound client certificate was sent.
	if !clientCertificateRequested() || !ok {
		_ = conn.Close()
		return nil, nil, errTLS
	}
	expiresAt := m.clientExpiry
	if m.generation != nil {
		m.generation.deadline.Shorten(peerDeadline)
		expiresAt = m.generation.deadline.Time()
		if m.generation.retired.Load() {
			expiresAt = time.Time{}
		}
	} else if peerExpiry := verifiedChainExpiry(verified.State.VerifiedChains); peerExpiry.Before(expiresAt) {
		expiresAt = peerExpiry
	}
	if !time.Now().Before(expiresAt) {
		_ = conn.Close()
		return nil, nil, errTLS
	}
	return boundConnection(conn, expiresAt), auth, nil
}

func verifiedChainExpiry(chains [][]*x509.Certificate) time.Time {
	var latest time.Time
	for _, chain := range chains {
		if until := chainExpiry(chain); until.After(latest) {
			latest = until
		}
	}
	return latest
}

func chainExpiry(chain []*x509.Certificate) time.Time {
	var until time.Time
	for _, cert := range chain {
		if until.IsZero() || cert.NotAfter.Before(until) {
			until = cert.NotAfter
		}
	}
	return until
}

type expiringConn struct {
	net.Conn
	expiresAt time.Time
	timer     *time.Timer
}

func boundConnection(conn net.Conn, expiresAt time.Time) *expiringConn {
	return &expiringConn{Conn: conn, expiresAt: expiresAt, timer: time.AfterFunc(time.Until(expiresAt), func() {
		_ = conn.Close()
	})}
}

func (c *expiringConn) Close() error {
	c.timer.Stop()
	return c.Conn.Close()
}

func (c *expiringConn) Write(p []byte) (int, error) {
	if !time.Now().Before(c.expiresAt) {
		return 0, errTLS
	}
	return c.Conn.Write(p)
}

func (c *expiringConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !time.Now().Before(c.expiresAt) {
		return 0, errTLS
	}
	return n, err
}
