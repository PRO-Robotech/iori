// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestServerCertificateRequiresServerUsage(t *testing.T) {
	if validServerCertificate(testCert(t, x509.ExtKeyUsageClientAuth)) {
		t.Fatal("accepted a client-only certificate as a server certificate")
	}
	if !validServerCertificate(testCert(t, x509.ExtKeyUsageServerAuth)) {
		t.Fatal("rejected a valid server certificate")
	}
}

func TestRunReleasesFirstListenerOnBindFailure(t *testing.T) {
	s, listeners, _, _ := testServer(t, &drainAuthority{}, healthy, healthy)
	if err := listeners[0].Close(); err != nil {
		t.Fatal(err)
	}
	// The private address remains reserved, so Run must unwind the earlier bind.
	err := s.Run(t.Context())
	if err == nil || err.Error() != "could not bind private gRPC listener" {
		t.Fatalf("unexpected bind result: %v", err)
	}
	conn, err := net.DialTimeout("tcp", s.config.PublicAddress, time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatal("public listener remained open after the private bind failure")
	}
}
