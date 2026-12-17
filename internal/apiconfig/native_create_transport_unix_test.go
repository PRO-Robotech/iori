//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativeadmission"
)

func TestInstalledNativeAdmissionAuthenticatesTransportBeforeReview(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	const serverName = "iori-controller-native-create.prt-iori.svc"
	const callerURI = "spiffe://fixture.test/kubernetes/kube-apiserver"
	now := time.Now()
	ca := newProjectionTestCA(t, "admission fixture", 1, now, nil)
	serverKey := newProjectionTestKey(t)
	serverLeaf := projectionTestLeaf(serverName, 2, now)
	serverLeaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	serverLeaf.DNSNames = []string{serverName}
	_, chain := ca.issue(t, serverLeaf, serverKey, nil)
	keyBytes, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := cfg.StateDirectory
	cfg.AccountTemplate.InstallationWorkload.NativeAdmission = &assignmentNativeCreateAdmission{
		CallerURI: callerURI,
		Listen: ControllerListener{
			Address:         ":9444",
			CertificateFile: writeFile(t, dir, "admission.crt", chain, 0644),
			KeyFile:         writeFile(t, dir, "admission.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}), 0600),
			ClientCAFile:    writeFile(t, dir, "admission-ca.crt", ca.pem, 0644),
		},
	}
	runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	listener := runtime.Admission
	var arrived atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived.Add(1)
		listener.Handler.ServeHTTP(w, r)
	}))
	server.TLS = listener.TLSConfig.Clone()
	server.Config.ErrorLog = listener.ErrorLog
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	for _, tc := range []struct {
		name, uri string
		bearer    bool
		want      int
	}{
		{"bearer only fails during TLS", "", true, 0},
		{"different client with bearer fails peer check", "spiffe://fixture.test/iori-controller", true, http.StatusForbidden},
		{"API server without bearer reaches review parser", callerURI, false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: serverName}
			var requested atomic.Bool
			if tc.uri == "" {
				trust.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					requested.Store(true)
					return &tls.Certificate{}, nil
				}
			} else {
				uri, err := url.Parse(tc.uri)
				if err != nil {
					t.Fatal(err)
				}
				key := newProjectionTestKey(t)
				template := projectionTestLeaf("caller", 3, now)
				template.URIs = []*url.URL{uri}
				leaf, _ := ca.issue(t, template, key, nil)
				trust.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}
			}
			transport := &http.Transport{TLSClientConfig: trust}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+nativeadmission.NativeCreatePath, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tc.bearer {
				// A stand-in only. The handshake must finish before HTTP headers can be used.
				req.Header.Set("Authorization", "Bearer fixture")
			}
			before := arrived.Load()
			resp, err := client.Do(req)
			if resp != nil {
				defer resp.Body.Close()
			}
			if tc.want == 0 {
				if !requested.Load() || err == nil || resp != nil || arrived.Load() != before {
					t.Fatalf("expected TLS rejection before HTTP, client certificate requested=%t, err=%v", requested.Load(), err)
				}
				return
			}
			if err != nil || resp.StatusCode != tc.want || arrived.Load() != before+1 {
				t.Fatalf("request must reach HTTP and return %d, response=%v err=%v", tc.want, resp, err)
			}
		})
	}
}
