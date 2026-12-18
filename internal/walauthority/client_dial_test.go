// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWALClientReleasesCanceledTLSConnections(t *testing.T) {
	t.Run("caller canceled", func(t *testing.T) { checkWALDialRelease(t, context.Canceled) })
	t.Run("caller deadline", func(t *testing.T) { checkWALDialRelease(t, context.DeadlineExceeded) })
}

func checkWALDialRelease(t *testing.T, callerError error) {
	t.Helper()
	const ordinaryLimit = 8
	var verified atomic.Int32
	ca := newAuthorityTestCA(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified.Add(1)
		writeReply(t, w, testReply(testRequest(t, r)))
	}))
	gate := &walStalledDialListener{
		Listener: server.Listener, remaining: ordinaryLimit, accepted: make(chan net.Conn, ordinaryLimit),
	}
	server.Listener = gate
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.roots,
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", testPeer)},
	}
	server.StartTLS()
	defer func() {
		server.Close()
		for len(gate.accepted) > 0 {
			_ = (<-gate.accepted).Close()
		}
	}()
	config := testConfig(t, ca)
	config.Origin, config.Timeout = server.URL, maxTimeout
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}

	held, cancelHeld := context.WithTimeout(t.Context(), 800*time.Millisecond)
	defer cancelHeld()
	results := make(chan error, ordinaryLimit)
	for range ordinaryLimit {
		go func() {
			_, err := client.Open(held, testPrimary())
			results <- err
		}()
	}
	sockets := make([]net.Conn, 0, ordinaryLimit)
	for range ordinaryLimit {
		conn := waitWALDiagnostic(t, gate.accepted)
		defer conn.Close()
		sockets = append(sockets, conn)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var firstByte [1]byte
		if _, err := io.ReadFull(conn, firstByte[:]); err != nil {
			t.Fatalf("stalled connection did not start its TLS handshake: %v", err)
		}
	}
	if callerError == context.Canceled {
		cancelHeld()
	}
	for range ordinaryLimit {
		if err := waitWALDiagnostic(t, results); !errors.Is(err, errUnavailable) {
			t.Fatalf("interrupted Open = %v", err)
		}
	}
	if got := held.Err(); got != callerError {
		t.Fatalf("caller context = %v, want %v", got, callerError)
	}

	started := time.Now()
	next, cancelNext := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancelNext()
	approval, err := client.Open(next, testPrimary())
	elapsed := time.Since(started)
	if err != nil || approval.Generation != 23 || verified.Load() != 1 {
		t.Errorf("fresh Open after %v returned %v with %d verified requests in %s", callerError, err, verified.Load(), elapsed)
	}
	closed := 0
	for _, conn := range sockets {
		_ = conn.SetReadDeadline(started.Add(750 * time.Millisecond))
		if _, err := io.Copy(io.Discard, conn); err == nil {
			closed++
		}
	}
	if closed != ordinaryLimit {
		t.Fatalf("%v closed %d/%d abandoned TLS sockets within the observation window", callerError, closed, ordinaryLimit)
	}
	t.Logf("fresh Open used mTLS in %s and all %d interrupted sockets closed", elapsed, closed)
}

type walStalledDialListener struct {
	net.Listener
	remaining int
	accepted  chan net.Conn
}

func (l *walStalledDialListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil || l.remaining == 0 {
			return conn, err
		}
		l.remaining--
		l.accepted <- conn
	}
}
