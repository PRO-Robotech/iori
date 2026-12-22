// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindbaotls

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type renewalTestBody struct {
	io.ReadCloser
	closed atomic.Bool
}

func (body *renewalTestBody) Close() error {
	body.closed.Store(true)
	return body.ReadCloser.Close()
}

func TestRenewalRoutesAndCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body, forwarded string
		status                              int
	}{
		{"health", "GET", healthPath, "", "", http.StatusOK},
		{"login", "POST", loginPath, `{"jwt":"jwt-fixture","role":"bao-openbao-server","extra":"discarded"}`,
			`{"role":"bao-openbao-server","jwt":"jwt-fixture"}`, http.StatusOK},
		{"sign", "POST", signPath, `{"csr":"fixture"}`, `{"csr":"fixture"}`, http.StatusOK},
		{"health operation", "POST", healthPath, "", "", http.StatusNotFound},
		{"other role", "POST", loginPath, `{"role":"bao-native-admission","jwt":"jwt-fixture"}`, "", http.StatusForbidden},
		{"missing JWT", "POST", loginPath, `{"role":"bao-openbao-server"}`, "", http.StatusForbidden},
		{"other issuer", "POST", "/v1/pki-native-admission-server/sign/native-admission", "", "", http.StatusNotFound},
		{"KV", "GET", "/v1/platform-secrets/data/prt-kaname", "", "", http.StatusNotFound},
		{"Shamir", "POST", "/v1/sys/unseal", "", "", http.StatusNotFound},
		{"rewritten path", "GET", "/v1/sys/%68ealth", "", "", http.StatusNotFound},
		{"health status override", "GET", healthPath + "?sealedcode=200", "", "", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			handler := renewalHandler(testTransport(func(r *http.Request) (*http.Response, error) {
				called = true
				if r.URL.String() != kindidentity.OpenBaoBootstrapOrigin+tc.path || r.Method != tc.method {
					t.Fatal("unexpected OpenBao upstream route")
				}
				if r.Header.Get("X-Vault-Namespace") != "" || r.Header.Get("Authorization") != "" {
					t.Fatal("forwarded a requester-supplied administrative header")
				}
				if (r.Header.Get("X-Vault-Token") == "fixture-token") != (tc.path == signPath) {
					t.Fatal("incorrect credential forwarding")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != tc.forwarded {
					t.Fatal("unexpected forwarded payload")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}))
			request := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			request.Header.Set("X-Vault-Token", "fixture-token")
			request.Header.Set("X-Vault-Namespace", "foreign")
			request.Header.Set("Authorization", "Bearer discarded")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != tc.status || called != (tc.status == http.StatusOK) {
				t.Fatalf("got status %v and upstream called %t", recorder.Code, called)
			}
		})
	}
}

func TestRenewalUpstreamRotatesPinnedLeaf(t *testing.T) {
	now := time.Now().Add(-time.Minute)
	ca, caKey := tlsFixtureCA(t, "Unusable bootstrap CA", 1, 0, now, time.Hour, nil, nil)
	keyA, keyB, otherKey := tlsFixtureKey(t), tlsFixtureKey(t), tlsFixtureKey(t)
	leafA := tlsFixtureBootstrapLeaf(t, 2, now, keyA)
	leafB := tlsFixtureBootstrapLeaf(t, 3, now, keyB)
	otherLeaf := tlsFixtureBootstrapLeaf(t, 4, now, otherKey)
	sameKeyLeaf := tlsFixtureBootstrapLeaf(t, 5, now, keyB)
	expiredLeaf := tlsFixtureBootstrapLeaf(t, 6, now.Add(-25*time.Hour), keyB)
	pair := func(chain, key []byte) *tls.Certificate {
		t.Helper()
		certificate, err := tls.X509KeyPair(chain, key)
		if err != nil {
			t.Fatal(err)
		}
		return &certificate
	}
	chainA, chainB, keyPEMA, keyPEMB := certPEM(leafA), certPEM(leafB), keyPEM(t, keyA), keyPEM(t, keyB)
	pairA := pair(chainA, keyPEMA)
	var active atomic.Pointer[tls.Certificate]
	active.Store(pairA)
	var handshakes, received atomic.Int32
	const token, csr = "fixture-vault-token", `{"csr":"fixture-private-csr"}`
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != csr || r.Header.Get("X-Vault-Token") != token || r.TLS.DidResume {
			t.Error("unexpected upstream credentials, payload, or resumed session")
		}
		_, _ = io.WriteString(w, "{}")
	}))
	upstream.Config.ErrorLog = log.New(io.Discard, "", 0)
	upstream.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		handshakes.Add(1)
		return active.Load(), nil
	}}
	upstream.StartTLS()
	t.Cleanup(upstream.Close)

	mount := t.TempDir()
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(mount, name)); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(chain, key []byte) {
		t.Helper()
		generation, err := os.MkdirTemp(mount, "..fixture-")
		if err != nil {
			t.Fatal(err)
		}
		tlsFixtureWrite(t, generation, "tls.crt", chain)
		tlsFixtureWrite(t, generation, "tls.key", key)
		pending := filepath.Join(mount, "..data_tmp")
		if err := os.Symlink(filepath.Base(generation), pending); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(pending, filepath.Join(mount, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	reload := func() {
		t.Helper()
		certificate, err := tls.LoadX509KeyPair(filepath.Join(mount, "tls.crt"), filepath.Join(mount, "tls.key"))
		if err != nil {
			t.Fatal(err)
		}
		active.Store(&certificate)
	}
	transport := renewalTransport{bootstrap: mount}
	var sentBody *renewalTestBody
	handler := renewalHandler(testTransport(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.URL.Host = upstream.Listener.Addr().String()
		sentBody = &renewalTestBody{ReadCloser: r.Body}
		r.Body = sentBody
		return transport.RoundTrip(r)
	}))
	call := func(name string, status int, wantHandshakes, wantReceived int32) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			beforeHandshake, beforeReceived := handshakes.Load(), received.Load()
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, signPath, strings.NewReader(csr))
			request.Header.Set("X-Vault-Token", token)
			response := httptest.NewRecorder()
			sentBody = nil
			handler.ServeHTTP(response, request)
			if got := response.Code; got != status {
				t.Errorf("status = %d, want %d", got, status)
			}
			if got := handshakes.Load() - beforeHandshake; got != wantHandshakes {
				t.Errorf("TLS handshakes = %d, want %d", got, wantHandshakes)
			}
			if got := received.Load() - beforeReceived; got != wantReceived {
				t.Errorf("upstream HTTP requests = %d, want %d", got, wantReceived)
			}
			if wantHandshakes == 0 && (sentBody == nil || !sentBody.closed.Load()) {
				t.Error("request body was not closed on the projection error")
			}
		})
	}

	call("before first projection", http.StatusBadGateway, 0, 0)
	publish(chainA, keyPEMA)
	reload()
	call("trust A", http.StatusOK, 1, 1)
	call("new TLS connection with upstream keepalive enabled", http.StatusOK, 1, 1)
	publish(chainB, keyPEMB)
	call("reject A while upstream reloads", http.StatusBadGateway, 1, 0)
	reload()
	pairB := active.Load()
	call("trust B", http.StatusOK, 1, 1)
	active.Store(pairA)
	call("reject old peer A", http.StatusBadGateway, 1, 0)
	active.Store(pair(certPEM(otherLeaf), keyPEM(t, otherKey)))
	call("reject another self-signed leaf with the same DNS names", http.StatusBadGateway, 1, 0)
	active.Store(pair(certPEM(sameKeyLeaf), keyPEMB))
	call("reject another leaf with the same DNS names and key", http.StatusBadGateway, 1, 0)
	active.Store(pair(append(certPEM(leafB), certPEM(ca)...), keyPEMB))
	call("reject an extra certificate after the exact pinned leaf", http.StatusBadGateway, 1, 0)
	active.Store(pairB)

	publish(nil, keyPEMB)
	call("reject empty certificate", http.StatusBadGateway, 0, 0)
	publish(append(certPEM(leafB), "corrupt data"...), keyPEMB)
	call("reject corrupt certificate", http.StatusBadGateway, 0, 0)
	publish(append(certPEM(leafB), certPEM(leafA)...), keyPEMB)
	call("reject more than one certificate", http.StatusBadGateway, 0, 0)
	publish(certPEM(ca), keyPEM(t, caKey))
	call("reject CA as leaf", http.StatusBadGateway, 0, 0)
	publish(certPEM(expiredLeaf), keyPEMB)
	call("reject expired certificate", http.StatusBadGateway, 0, 0)
	publish(chainB, keyPEMA)
	call("reject a mismatched key even when the upstream leaf matches", http.StatusBadGateway, 0, 0)
	publish(chainA, keyPEMA)
	call("reject B while the projection still holds A", http.StatusBadGateway, 1, 0)
	publish(chainB, keyPEMB)
	call("recover with B", http.StatusOK, 1, 1)
}

func TestRenewalListenerReloadsBootstrapLeaf(t *testing.T) {
	now := time.Now().Add(-time.Minute)
	keyA, keyB := tlsFixtureKey(t), tlsFixtureKey(t)
	leafA := tlsFixtureBootstrapLeaf(t, 1, now, keyA)
	leafB := tlsFixtureBootstrapLeaf(t, 2, now, keyB)
	certPEMA, certPEMB := certPEM(leafA), certPEM(leafB)
	keyPEMA, keyPEMB := keyPEM(t, keyA), keyPEM(t, keyB)
	bootstrap := t.TempDir()
	tlsFixtureWrite(t, bootstrap, "tls.crt", certPEMA)
	tlsFixtureWrite(t, bootstrap, "tls.key", keyPEMA)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = renewalTLSConfig(bootstrap)
	server.StartTLS()
	t.Cleanup(server.Close)

	clientWithPin := func(leaf *x509.Certificate) *http.Client {
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		transport := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				RootCAs:            roots,
				ServerName:         kindidentity.OpenBaoServerName,
				ClientSessionCache: tls.NewLRUClientSessionCache(1),
			},
		}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	clientA, clientB := clientWithPin(leafA), clientWithPin(leafB)
	call := func(client *http.Client, wantLeaf *x509.Certificate) {
		t.Helper()
		response, err := client.Get(server.URL + healthPath)
		if err != nil {
			if wantLeaf != nil {
				t.Fatal(err)
			}
			return
		}
		defer response.Body.Close()
		if wantLeaf == nil {
			t.Fatal("TLS handshake accepted an unavailable certificate pair")
		}
		if response.StatusCode != http.StatusNoContent || response.TLS.DidResume ||
			len(response.TLS.PeerCertificates) != 1 || !wantLeaf.Equal(response.TLS.PeerCertificates[0]) {
			t.Fatal("unexpected certificate or resumed TLS session")
		}
	}

	call(clientA, leafA)
	tlsFixtureWrite(t, bootstrap, "tls.crt", certPEMB)
	call(clientA, nil)
	call(clientB, nil)
	tlsFixtureWrite(t, bootstrap, "tls.key", keyPEMB)
	call(clientA, nil)
	call(clientB, leafB)
}
