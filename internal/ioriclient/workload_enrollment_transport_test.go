// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWorkloadEnrollmentOperationKeepsEarliestTLSPeerDeadline(t *testing.T) {
	expected, input := enrollmentVerifierFixture(t)
	verifyReplies := map[string][]byte{
		nativeKanameOperationsPath + expected.OperationID: federationTestOperation(t, federationTestResult(input, expected.ExpiresAt), expected.ClientID),
		nativeKanameOperationsPath + expected.ServiceAccountOperationID: federationTestJSON(t,
			workloadServiceAccountTestOperation(t, expected.ServiceAccountOperationID, federationServiceAccount())),
		federationPath: federationTestJSON(t, federationServiceAccount()),
	}
	for _, tc := range []struct {
		name    string
		reads   int32
		verify  bool
		observe func(*testing.T, *WorkloadEnrollmentVerifier, NativeWorkloadEnrollmentObservation) error
	}{
		{name: "verify", reads: 3, verify: true},
		{name: "observe account", reads: 4, observe: func(t *testing.T, c *WorkloadEnrollmentVerifier, expected NativeWorkloadEnrollmentObservation) error {
			_, err := c.ObserveWorkloadEnrollment(t.Context(), expected, nativeBearer)
			return err
		}},
		{name: "observe known account", reads: 2, observe: func(t *testing.T, c *WorkloadEnrollmentVerifier, expected NativeWorkloadEnrollmentObservation) error {
			ticket := WorkloadServiceAccountTicket{OperationID: federationSAOp, ServiceAccountID: federationSVA}
			_, err := c.ObserveKnownWorkloadEnrollment(t.Context(), expected, ticket, nativeBearer)
			return err
		}},
		{name: "observe issuance", reads: 6, observe: func(t *testing.T, c *WorkloadEnrollmentVerifier, expected NativeWorkloadEnrollmentObservation) error {
			_, err := c.ObserveWorkloadFederationIssuance(t.Context(), expected, observationTestAudience, nativeBearer)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			observation := newWorkloadObservationTestFixture(t)
			serve := observation.handler(t)
			if tc.verify {
				serve = func(w http.ResponseWriter, req *http.Request) {
					body, ok := verifyReplies[req.URL.Path]
					if !ok || req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer "+nativeBearer {
						t.Errorf("unexpected verification request: %s %s", req.Method, req.URL.Path)
						http.NotFound(w, req)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(body)
				}
			}
			cutoff := time.Now().Add(time.Second)
			var requests, peers atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if requests.Add(1) == 2 {
					// This valid reply from a later peer would complete after
					// the deadline of the evidence already read on the first connection.
					select {
					case <-req.Context().Done():
						return
					case <-time.After(time.Until(cutoff.Add(300 * time.Millisecond))):
					}
				}
				serve(w, req)
			}))
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			profile := WorkloadEnrollmentTLS{
				Config: &tls.Config{RootCAs: roots, VerifyConnection: func(tls.ConnectionState) error { return nil }},
				PeerDeadline: func(_ tls.ConnectionState, now time.Time) time.Time {
					if peers.Add(1) == 1 {
						return cutoff
					}
					return now.Add(time.Hour)
				},
			}
			client, err := NewWorkloadEnrollmentVerifierWithTLS(server.URL, profile, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			run := func() error {
				if tc.verify {
					return client.VerifyWorkloadEnrollment(t.Context(), expected, nativeBearer)
				}
				return tc.observe(t, client, observation.expected)
			}
			if err := run(); ExitCode(err) != 10 || requests.Load() != 2 || time.Now().Before(cutoff) {
				t.Fatalf("operation should stop at the first peer's deadline: got %v after %d reads", err, requests.Load())
			}
			if err := run(); err != nil || requests.Load() != 2+tc.reads {
				t.Fatalf("next operation should use its own peer deadlines: got %v after %d reads", err, requests.Load())
			}
		})
	}
}

func TestWorkloadEnrollmentBodyRejectsBufferedDataAtCutoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const reply = `{"done":true}`
		deadline := time.Now().Add(time.Second)
		body := workloadEnrollmentBody{ReadCloser: io.NopCloser(strings.NewReader(reply)), deadline: deadline}
		if got, err := io.ReadAll(body); err != nil || string(got) != reply {
			t.Fatalf("verified buffered response before deadline: got %q, %v", got, err)
		}
		body.ReadCloser = io.NopCloser(strings.NewReader(reply))
		time.Sleep(time.Until(deadline))
		if _, err := io.ReadAll(body); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("buffered response at deadline: got error %v", err)
		}
	})
}
