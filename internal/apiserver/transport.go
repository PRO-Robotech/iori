// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"net"
	"slices"
	"sync"
	"time"
)

func validOwnerServerCertificate(config *tls.Config, projection bool) bool {
	if config.GetConfigForClient != nil {
		return false
	}
	// The image import listener supplies both an initial pair and a reload
	// callback. Only the Vault projection may start with the callback alone.
	if !projection || config.GetCertificate == nil {
		return len(config.Certificates) == 1 && validServerCertificate(config.Certificates[0])
	}
	// The CNPG fence reloads the projected Vault server pair for each handshake.
	if len(config.Certificates) != 0 || !config.SessionTicketsDisabled {
		return false
	}
	cert, err := config.GetCertificate(&tls.ClientHelloInfo{})
	return err == nil && cert != nil && validServerCertificate(*cert)
}

func validServerCertificate(cert tls.Certificate) bool {
	if len(cert.Certificate) == 0 {
		return false
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || key == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.IsCA {
		return false
	}
	if (len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0) &&
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) &&
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return false
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	expected, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return false
	}
	actual, err := x509.MarshalPKIXPublicKey(key.Public())
	return err == nil && bytes.Equal(expected, actual)
}

// privateListener tracks TCP connections from Accept, including handshakes that
// gRPC has yet to register as transports. The drain deadline can release every
// socket even while gRPC is still waiting for a handshake or RPC handler.
type privateListener struct {
	net.Listener
	mu    sync.Mutex
	conns map[*privateConn]struct{}
}

func (l *privateListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns == nil {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	tracked := &privateConn{Conn: conn, listener: l}
	l.conns[tracked] = struct{}{}
	return tracked, nil
}

func (l *privateListener) forceClose() {
	_ = l.Listener.Close()
	l.mu.Lock()
	conns := l.conns
	l.conns = nil
	l.mu.Unlock()
	for conn := range conns {
		_ = conn.Conn.Close()
	}
}

type privateConn struct {
	net.Conn
	listener *privateListener
}

func (c *privateConn) Close() error {
	err := c.Conn.Close()
	c.listener.mu.Lock()
	delete(c.listener.conns, c)
	c.listener.mu.Unlock()
	return err
}
