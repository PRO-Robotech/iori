//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestJobAdmissionListenerPinsKubernetesAPIServer(t *testing.T) {
	const apiServerURI = "spiffe://installed.test/kubernetes/apiserver"
	directory := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, directory)
	server := effectTestCertificate(t, directory, caFile, caKey, "server", effectTestServerURI, x509.ExtKeyUsageServerAuth, 2)
	apiserver := effectTestCertificate(t, directory, caFile, caKey, "apiserver", apiServerURI, x509.ExtKeyUsageClientAuth, 3)
	controller := effectTestCertificate(t, directory, caFile, caKey, "controller", effectTestControlURI, x509.ExtKeyUsageClientAuth, 4)
	listener := effectTestListener(t)
	profile := jobOwnerListener{ControllerListener: ControllerListener{Address: listener.Addr().String(),
		CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: caFile}, PeerURI: apiServerURI}
	httpServer, err := profile.open("Job admission webhook", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	httpServer.Handler = jobWebhook(apiServerURI, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	effectTestServe(t, httpServer, listener)

	request := func(t *testing.T, material MTLS, path string, wantStatus int) {
		t.Helper()
		trust, err := material.Load()
		if err != nil {
			t.Fatal(err)
		}
		transport := &http.Transport{TLSClientConfig: trust}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: time.Second}
		response, err := client.Post("https://"+listener.Addr().String()+path, "application/json", strings.NewReader(`{}`))
		if err != nil {
			if wantStatus == 0 {
				return
			}
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != wantStatus {
			t.Fatalf("status %d, want %d", response.StatusCode, wantStatus)
		}
	}
	t.Run("pinned peer exact path", func(t *testing.T) { request(t, apiserver, jobAdmissionPath, http.StatusNoContent) })
	t.Run("different verified peer", func(t *testing.T) { request(t, controller, jobAdmissionPath, 0) })
	t.Run("escaped path", func(t *testing.T) { request(t, apiserver, "/v1/%61dmission", http.StatusNotFound) })
	t.Run("query", func(t *testing.T) { request(t, apiserver, jobAdmissionPath+"?", http.StatusNotFound) })
	t.Run("wall clock validity verified again", func(t *testing.T) {
		trust, err := apiserver.Load()
		if err != nil {
			t.Fatal(err)
		}
		leaf := *trust.Certificates[0].Leaf
		leaf.NotAfter = time.Now().Add(-time.Second)
		req := httptest.NewRequest(http.MethodPost, jobAdmissionPath, nil)
		req.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{&leaf},
			VerifiedChains: [][]*x509.Certificate{{&leaf}}}
		response := httptest.NewRecorder()
		httpServer.Handler.ServeHTTP(response, req)
		if response.Code != http.StatusForbidden {
			t.Fatalf("status %d from stale mTLS connection", response.Code)
		}
	})
	if got := calls.Load(); got != 1 {
		t.Fatalf("admission handler called %d times, want 1", got)
	}
}
