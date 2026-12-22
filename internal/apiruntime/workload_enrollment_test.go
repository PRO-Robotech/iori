// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestWorkloadEnrollmentVerifierRefreshesProtectedTrust(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/operations/iop0123456789abcdefg" || r.Header.Get("Authorization") != "Bearer encoded.header.signature" {
			t.Error("unexpected workload enrollment exchange")
		}
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	current := roots
	profile := WorkloadEnrollment{KanameRESTOrigin: server.URL, KanameRESTRoots: roots,
		KanameRESTReadTLS: func() (ioriclient.WorkloadEnrollmentTLS, error) {
			return ioriclient.WorkloadEnrollmentTLS{
				Config:       &tls.Config{RootCAs: current, VerifyConnection: func(tls.ConnectionState) error { return nil }},
				PeerDeadline: ownerhttp.SystemChainDeadline,
			}, nil
		}}
	expected := ioriclient.NativeWorkloadEnrollment{
		AccountID: "acc0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg", ServiceAccountID: "sva0123456789abcdefg",
		ServiceAccountOperationID: "iop1123456789abcdefg", ClientID: "soc0123456789abcdefg", OperationID: "iop0123456789abcdefg",
		SubjectID: "user:usr-test", Audience: "https://vault.test", ExpiresAt: time.Now().Add(time.Hour),
	}
	check := func() {
		t.Helper()
		verifier, err := profile.openVerifier(time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer verifier.Close()
		if err := verifier.VerifyWorkloadEnrollment(t.Context(), expected, "encoded.header.signature"); !errors.Is(err, ioriclient.ErrNativeWorkloadEnrollmentRejected) {
			t.Fatalf("unexpected enrollment result: %v", err)
		}
	}
	check()
	current = x509.NewCertPool()
	if verifier, err := profile.openVerifier(time.Second); err == nil {
		verifier.Close()
		t.Fatal("invalid current trust selected the startup CA pool")
	}
	current = roots
	check()
	if requests.Load() != 2 {
		t.Fatalf("expected the two TLS-verified evidence reads, got %d", requests.Load())
	}
}
