// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const podRegistrationPeer = "spiffe://iori.test/launchers/job-pod-registration"

type podRegistrationFunc func(context.Context, launchadmission.JobPodRegistration) error

func (f podRegistrationFunc) RegisterJobPod(ctx context.Context, candidate launchadmission.JobPodRegistration) error {
	return f(ctx, candidate)
}

func testPodRegistration() launchadmission.JobPodRegistration {
	return launchadmission.JobPodRegistration{
		Namespace: testScope.Address.AccountID, ServiceAccount: "iap-0123456789abcdefg",
		JobName: jobledger.JobName(testKey), JobUID: "3094aaef-e365-45a0-9e89-8e17055d0542",
		PodName: "worker-fjcxz", PodUID: "73ad3e02-2137-474c-82a1-4ae6d7021286",
		AdmissionUID: "2c4a76ae-85e3-44b5-930e-64540088ea96", ShapeDigest: testDigest,
		ProfileID: "approved", ProfileDigest: testDigest, LaunchPlanDigest: testDigest,
		AssignmentGeneration: "1", Revision: "2",
		Creator: "system:serviceaccount:kube-system:job-controller", CreatorUID: "11637bc0-8e88-4eb1-a492-5edf45604078",
	}
}

func TestJobPodRegistrationRequiresExactPeerAndCanonicalCandidate(t *testing.T) {
	candidate := testPodRegistration()
	var got launchadmission.JobPodRegistration
	server, err := NewJobPodRegistrationHandler(podRegistrationPeer, time.Second, podRegistrationFunc(func(_ context.Context, p launchadmission.JobPodRegistration) error {
		got = p
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(jobPodRegistrationWire{Version: version, Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	trusted := activeRunTLS(t, podRegistrationPeer)
	body := string(canonical)
	for _, test := range []struct {
		name, path, body string
		peer             *tls.ConnectionState
		status           int
	}{
		{"ordinary Job reader", JobPodRegistrationPath, body, activeRunTLS(t, "spiffe://iori.test/readers/job-delivery"), http.StatusForbidden},
		{"neighbor route", ActiveRunPath, body, trusted, http.StatusNotFound},
		{"duplicate field", JobPodRegistrationPath, `{"version":1,` + body[1:], trusted, http.StatusBadRequest},
		{"version change", JobPodRegistrationPath, strings.Replace(body, `"version":1`, `"version":2`, 1), trusted, http.StatusBadRequest},
		{"truncated request", JobPodRegistrationPath, body[:len(body)-1], trusted, http.StatusBadRequest},
		{"exact registration", JobPodRegistrationPath, body, trusted, http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body))
			req.TLS = test.peer
			req.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			server.ServeHTTP(response, req)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if test.status == http.StatusNoContent {
				if got != candidate || response.Body.Len() != 0 {
					t.Fatal("registration did not reach the owner as an exact candidate")
				}
			} else if got != (launchadmission.JobPodRegistration{}) {
				t.Fatal("rejected request reached the owner")
			}
		})
	}
}

func TestJobPodRegistrationClientPinsOwnerAndRequiresConfirmation(t *testing.T) {
	const serverPeer = "spiffe://iori.test/owners/job-effect"
	authority := newCA(t)
	clientCert := newPeer(t, authority, podRegistrationPeer)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(serverPeer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := newCert(t, &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, authority.cert, &key.PublicKey, authority.key)
	pool := x509.NewCertPool()
	pool.AddCert(authority.cert)
	var calls atomic.Int32
	var reject atomic.Bool
	candidate := testPodRegistration()
	handler, err := NewJobPodRegistrationHandler(podRegistrationPeer, time.Second, podRegistrationFunc(func(_ context.Context, p launchadmission.JobPodRegistration) error {
		calls.Add(1)
		if p != candidate || reject.Load() {
			return jobledger.ErrUnavailable
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw, authority.cert.Raw}, PrivateKey: key, Leaf: leaf}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	config := ownerhttp.Config{Origin: server.URL, PeerURI: serverPeer, ClientCertificate: clientCert, RootCAs: pool, Timeout: 2 * time.Second}
	client, err := NewJobPodRegistrationClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.RegisterJobPod(t.Context(), candidate); err != nil || calls.Load() != 1 {
		t.Fatalf("confirmed candidate got %v after %d calls", err, calls.Load())
	}
	reject.Store(true)
	if err := client.RegisterJobPod(t.Context(), candidate); err == nil || calls.Load() != 2 {
		t.Fatalf("uncertain owner result accepted, error %v after %d calls", err, calls.Load())
	}
	config.PeerURI = "spiffe://iori.test/owners/another"
	foreign, err := NewJobPodRegistrationClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := foreign.RegisterJobPod(t.Context(), candidate); err == nil || calls.Load() != 2 {
		t.Fatalf("untrusted owner reached the candidate, error %v after %d calls", err, calls.Load())
	}
}
