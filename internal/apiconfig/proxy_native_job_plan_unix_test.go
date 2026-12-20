//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobplatform"
)

func TestNativeJobPlanPeerPinsTheVerifiedControllerKey(t *testing.T) {
	expires := time.Now().Add(time.Minute)
	current := launchAdmissionTestPeer(t, installationControllerProxyURI, expires)
	replacement := launchAdmissionTestPeer(t, installationControllerProxyURI, expires)
	pin := sha256.Sum256(current.RawSubjectPublicKeyInfo)
	for _, test := range []struct {
		name     string
		peer     *x509.Certificate
		verified bool
		want     int
	}{
		{"installed peer", current, true, http.StatusNoContent},
		{"replacement key with same URI", replacement, true, http.StatusForbidden},
		{"unverified leaf", current, false, http.StatusForbidden},
		{"missing peer", nil, false, http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://proxy.example"+jobplatform.ProtectedPlanPath, nil)
			request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
			if test.peer != nil {
				request.TLS.PeerCertificates = []*x509.Certificate{test.peer}
			}
			if test.verified {
				request.TLS.VerifiedChains = [][]*x509.Certificate{{test.peer}}
			}
			reply := httptest.NewRecorder()
			servePinnedJobPeer(reply, request, pin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			if reply.Code != test.want {
				t.Fatalf("peer response = %d, want %d", reply.Code, test.want)
			}
		})
	}
}
