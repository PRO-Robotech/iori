//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativeadmission"
)

const admissionTestDNS = "iori-controller-native-create.prt-iori.svc"

func TestInstalledNativeAdmissionUsesServerTLS(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	now := time.Now()
	ca := newProjectionTestCA(t, "admission fixture", 1, now, nil)
	dir := cfg.StateDirectory
	cert, key := writeAdmissionTestPair(t, dir, ca, 2, now)
	cfg.AccountTemplate.InstallationWorkload.NativeAdmission = &assignmentNativeCreateAdmission{
		Listen: HTTPSListener{Address: ":9444", CertificateFile: cert, KeyFile: key},
	}
	runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	server := runtime.Admission
	if server == nil || server.TLSConfig.ClientAuth != tls.NoClientCert || server.TLSConfig.ClientCAs != nil {
		t.Fatal("configured native admission must serve HTTPS without client authentication")
	}
	var arrived atomic.Int32
	handler := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived.Add(1)
		if r.Header.Get("Authorization") != "" || len(r.TLS.PeerCertificates) != 0 {
			t.Error("expected neither a bearer nor a client certificate")
		}
		handler.ServeHTTP(w, r)
	})
	listener := effectTestListener(t)
	effectTestServe(t, server, listener)
	origin := "https://" + listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	for _, tc := range []struct {
		name      string
		roots     *x509.CertPool
		dns       string
		wantError func(error) bool
	}{
		{"trusted service without client credentials", roots, admissionTestDNS, nil},
		{"foreign CA", x509.NewCertPool(), admissionTestDNS, func(err error) bool {
			return errors.As(err, new(x509.UnknownAuthorityError))
		}},
		{"wrong service name", roots, "other.prt-iori.svc", func(err error) bool {
			return errors.As(err, new(x509.HostnameError))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: tc.roots, ServerName: tc.dns}
			var requested atomic.Bool
			trust.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				requested.Store(true)
				return &tls.Certificate{}, nil
			}
			client := admissionTestClient(t, trust)
			before := arrived.Load()
			resp, err := postAdmissionReview(t, client, origin+nativeadmission.NativeCreatePath, "{}")
			if resp != nil {
				defer resp.Body.Close()
			}
			if requested.Load() {
				t.Fatal("webhook requested a client certificate")
			}
			if tc.wantError != nil {
				if !tc.wantError(err) || resp != nil || arrived.Load() != before {
					t.Fatalf("expected server verification failure before HTTP, response=%v err=%v", resp, err)
				}
				return
			}
			if err != nil || resp.StatusCode != http.StatusBadRequest || arrived.Load() != before+1 {
				t.Fatalf("request must reach the admission parser, response=%v err=%v", resp, err)
			}
		})
	}

	client := admissionTestClient(t, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: admissionTestDNS})
	for _, tc := range []struct {
		name, path, body, denial string
	}{
		{"foreign CREATE actor", nativeadmission.NativeCreatePath,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"operation":"CREATE",
			"uid":"33112233-4455-4677-8899-aabbccddeeff","name":"acc11111111111111",
			"kind":{"version":"v1","kind":"Namespace"},"resource":{"version":"v1","resource":"namespaces"},
			"userInfo":{"username":"system:serviceaccount:fixture:intruder"},
			"options":{"apiVersion":"meta.k8s.io/v1","kind":"CreateOptions"}}}`,
			`"allowed":false,"status":{"code":403,"reason":"Forbidden","message":"native CREATE requires the installed writer"}`},
		{"scale subresource", nativeadmission.NativeUpdatePath,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"operation":"UPDATE",
			"uid":"33112233-4455-4677-8899-aabbccddeeff","name":"ien-11111111111111111","namespace":"acc11111111111111111",
			"subResource":"scale","kind":{"group":"autoscaling","version":"v1","kind":"Scale"},
			"resource":{"group":"apps","version":"v1","resource":"deployments"},
			"options":{"apiVersion":"meta.k8s.io/v1","kind":"UpdateOptions"}}}`,
			`"allowed":false,"status":{"code":400,`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response, err := postAdmissionReview(t, client, origin+tc.path+"?timeout=5s", tc.body)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(body), tc.denial) {
				t.Fatalf("expected admission denial, status=%d body=%s err=%v", response.StatusCode, body, err)
			}
		})
	}
}

func TestAdmissionListenerReloadsProjectedServingPair(t *testing.T) {
	dir := protectedFixtureDir(t)
	now := time.Now()
	ca := newProjectionTestCA(t, "admission fixture", 1, now, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	generations := []string{testGeneration, "..2026_12_04_04_05_07.139125793", "..2026_12_04_04_05_08.139125793"}
	for _, generation := range generations {
		if err := os.Mkdir(filepath.Join(dir, generation), 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeAdmissionTestPair(t, filepath.Join(dir, generations[0]), ca, 2, now)
	writeAdmissionTestPair(t, filepath.Join(dir, generations[1]), ca, 3, now)
	writeAdmissionTestPair(t, filepath.Join(dir, generations[2]), ca, 4, now)
	keyPath := filepath.Join(dir, generations[1], "tls.key")
	otherKey, err := os.ReadFile(filepath.Join(dir, generations[0], "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, otherKey, 0600); err != nil {
		t.Fatal(err)
	}
	link(t, generations[0], filepath.Join(dir, "..data"))
	for _, file := range []string{"tls.crt", "tls.key"} {
		link(t, "..data/"+file, filepath.Join(dir, file))
	}
	listen := HTTPSListener{Address: ":9444", CertificateFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}
	server, err := admissionListener(listen, "admission fixture", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	listener := effectTestListener(t)
	effectTestServe(t, server, listener)
	trust := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: admissionTestDNS, ClientSessionCache: tls.NewLRUClientSessionCache(2)}
	client := admissionTestClient(t, trust)
	for i, wantSerial := range []int64{2, 0, 4} {
		if i != 0 {
			next := filepath.Join(dir, "..data_tmp")
			link(t, generations[i], next)
			if err := os.Rename(next, filepath.Join(dir, "..data")); err != nil {
				t.Fatal(err)
			}
		}
		response, err := postAdmissionReview(t, client, "https://"+listener.Addr().String()+"/validate", "{}")
		if wantSerial == 0 {
			if err == nil || response != nil {
				t.Fatalf("mispaired certificate must fail TLS, response=%v err=%v", response, err)
			}
			if _, err := admissionListener(listen, "admission fixture", time.Second); err == nil {
				t.Fatal("accepted a mispaired certificate at startup")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent || response.TLS.DidResume ||
			response.TLS.PeerCertificates[0].SerialNumber.Int64() != wantSerial {
			t.Fatalf("expected fresh serving leaf %d, got TLS %+v", wantSerial, response.TLS)
		}
	}
}

func writeAdmissionTestPair(t *testing.T, dir string, ca projectionTestCA, serial int64, now time.Time) (string, string) {
	t.Helper()
	serverKey := newProjectionTestKey(t)
	leaf := projectionTestLeaf(admissionTestDNS, serial, now)
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	leaf.DNSNames = []string{admissionTestDNS}
	_, chain := ca.issue(t, leaf, serverKey, nil)
	key, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, dir, "tls.crt", chain, 0644),
		writeFile(t, dir, "tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)
}

func admissionTestClient(t *testing.T, trust *tls.Config) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: trust, DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

func postAdmissionReview(t *testing.T, client *http.Client, url, body string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	return client.Do(req)
}
