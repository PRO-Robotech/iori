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
	profile := jobListener(ControllerListener{Address: listener.Addr().String(),
		CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: caFile}, apiServerURI)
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
	t.Run("different verified peer", func(t *testing.T) { request(t, controller, jobAdmissionPath+"?timeout=5s", 0) })
	t.Run("escaped path", func(t *testing.T) { request(t, apiserver, "/v1/%61dmission", http.StatusNotFound) })
	for _, query := range []string{"timeout=1s", "timeout=5s", "timeout=30s"} {
		t.Run(query, func(t *testing.T) {
			request(t, apiserver, jobAdmissionPath+"?"+query, http.StatusNoContent)
		})
	}
	for _, test := range []struct {
		name  string
		query string
	}{
		{"bare question mark", ""},
		{"missing timeout value", "timeout="},
		{"zero timeout", "timeout=0s"},
		{"timeout above admission limit", "timeout=31s"},
		{"fractional timeout", "timeout=2.5s"},
		{"noncanonical timeout", "timeout=5000ms"},
		{"malformed encoding", "timeout=%ZZ"},
		{"duplicate timeout", "timeout=5s&timeout=5s"},
		{"foreign parameter", "extra=5s"},
		{"timeout with foreign parameter", "timeout=5s&extra=5s"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request(t, apiserver, jobAdmissionPath+"?"+test.query, http.StatusNotFound)
		})
	}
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
	if got := calls.Load(); got != 4 {
		t.Fatalf("admission handler called %d times, want 4", got)
	}
}

func TestJobEffectOwnerProfileSeparatesListenersAndCredentials(t *testing.T) {
	const profile = `{
		"version":1,"timeout":"10s",
		"control":{"address":":9443"},
		"reader":{"address":":9444","certificateFile":"/keys/read.crt","keyFile":"/keys/read.key","clientCAFile":"/keys/read-ca.crt","peerUri":"spiffe://installed.test/iori/job-read"},
		"webhook":{"address":":9445","certificateFile":"/keys/webhook.crt","keyFile":"/keys/webhook.key","clientCAFile":"/keys/webhook-ca.crt","peerUri":"spiffe://installed.test/kubernetes/apiserver","writer":{"username":"system:serviceaccount:iori:job-writer"},"statusWriter":{"username":"system:serviceaccount:kube-system:job-controller"}},
		"controller":{"controlPeerUri":"spiffe://installed.test/controller/job-control","connection":{"peerUri":"spiffe://installed.test/iori/private"},"bearerFile":"/keys/controller-token"},
		"kubernetes":{"tokenFile":"/keys/kubernetes-write","readTokenFile":"/keys/kubernetes-read"},
		"authority":{"origin":"https://job-platform.test:9443","path":"/internal/job-platform/v1:observe","peerUri":"spiffe://installed.test/platform/job-authority","tls":{"caFile":"/keys/authority-ca.crt"}},
		"wal":{"owner":{"peerUri":"spiffe://installed.test/wal/authority"},"timeout":"2s"}
	}`
	var cfg jobEffectConfiguration
	if err := decodeStrictJSON([]byte(profile), &cfg, "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Webhook == nil || cfg.Webhook.listener().Address != ":9445" || cfg.Authority.Path != "/internal/job-platform/v1:observe" ||
		cfg.Reader.ClientCAFile != "/keys/read-ca.crt" {
		t.Fatalf("private owner profile was not decoded")
	}
	t.Run("reject listener collision", func(t *testing.T) {
		copy := cfg
		copy.Reader.Address = copy.Control.Address
		if _, err := copy.validate(); err == nil {
			t.Fatal("reused listener address accepted")
		}
	})
	t.Run("reject shared peer", func(t *testing.T) {
		copy := cfg
		copy.Reader.PeerURI = copy.Webhook.PeerURI
		if _, err := copy.validate(); err == nil {
			t.Fatal("reused kube-apiserver identity accepted")
		}
	})
	t.Run("reject reused write token for observations", func(t *testing.T) {
		copy := cfg
		copy.Kubernetes.ReadTokenFile = copy.Kubernetes.TokenFile
		if _, err := copy.validate(); err == nil {
			t.Fatal("reused Kubernetes writer credential accepted")
		}
	})
	t.Run("additional owner relies on shared namespace guard", func(t *testing.T) {
		copy := cfg
		copy.Webhook = nil
		if _, err := copy.validate(); err != nil {
			t.Fatal(err)
		}
	})
}
