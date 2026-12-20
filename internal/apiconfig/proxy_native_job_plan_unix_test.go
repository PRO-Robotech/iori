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

func TestNativeJobMigrationApprovalProxyPinsDifferentReadAndWritePeers(t *testing.T) {
	before := time.Now().Add(time.Minute)
	controller := launchAdmissionTestPeer(t, installationControllerProxyURI, before)
	api := launchAdmissionTestPeer(t, installationAPIProxyURI, before)
	delivery := launchAdmissionTestPeer(t, installationProxyInternalURI, before)
	replacementController := launchAdmissionTestPeer(t, installationControllerProxyURI, before)
	replacementAPI := launchAdmissionTestPeer(t, installationAPIProxyURI, before)
	expiredAPI := launchAdmissionTestPeer(t, installationAPIProxyURI, time.Now().Add(-time.Second))
	pins := nativeJobPlanPeerPins{controller: sha256.Sum256(controller.RawSubjectPublicKeyInfo),
		api: sha256.Sum256(api.RawSubjectPublicKeyInfo), delivery: sha256.Sum256(delivery.RawSubjectPublicKeyInfo)}
	accepted := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := pins.handler(http.HandlerFunc(http.NotFound), accepted, nil, nil)
	expiredPins := pins
	expiredPins.api = sha256.Sum256(expiredAPI.RawSubjectPublicKeyInfo)
	expiredHandler := expiredPins.handler(http.HandlerFunc(http.NotFound), accepted, nil, nil)
	for _, test := range []struct {
		name, path string
		peer       *x509.Certificate
		want       int
	}{
		{"controller reads", jobplatform.NativeJobMigrationApprovalReadPath, controller, http.StatusNoContent},
		{"API writes", jobplatform.NativeJobMigrationApprovalWritePath, api, http.StatusNoContent},
		{"API cannot read", jobplatform.NativeJobMigrationApprovalReadPath, api, http.StatusForbidden},
		{"controller cannot write", jobplatform.NativeJobMigrationApprovalWritePath, controller, http.StatusForbidden},
		{"delivery cannot read", jobplatform.NativeJobMigrationApprovalReadPath, delivery, http.StatusForbidden},
		{"delivery cannot write", jobplatform.NativeJobMigrationApprovalWritePath, delivery, http.StatusForbidden},
		{"different controller key", jobplatform.NativeJobMigrationApprovalReadPath, replacementController, http.StatusForbidden},
		{"different API key", jobplatform.NativeJobMigrationApprovalWritePath, replacementAPI, http.StatusForbidden},
		{"expired API certificate", jobplatform.NativeJobMigrationApprovalWritePath, expiredAPI, http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://proxy.example"+test.path, nil)
			req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
				PeerCertificates: []*x509.Certificate{test.peer}, VerifiedChains: [][]*x509.Certificate{{test.peer}}}
			reply := httptest.NewRecorder()
			route := handler
			if test.peer == expiredAPI {
				route = expiredHandler
			}
			route.ServeHTTP(reply, req)
			if reply.Code != test.want {
				t.Fatalf("peer response = %d, want %d", reply.Code, test.want)
			}
		})
	}
}
