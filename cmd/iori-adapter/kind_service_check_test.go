// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	serviceCheckTestBaoHost = "openbao.prt-openbao.svc.cluster.local:8200"
	serviceCheckTestZotHost = "zot.prt-zot.svc.cluster.local:5000"
	serviceCheckTestZot     = "https://" + serviceCheckTestZotHost
	serviceCheckTestHealth  = `{"initialized":true,"sealed":false,"standby":false,"version":"fixture"}`
	serviceCheckTestJWT     = "fixture.only.credential"
	serviceCheckTestSecret  = "untrusted-response-detail"
	serviceCheckTestBody    = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
)

func TestKindServiceCheckArguments(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"openbao"}, {"trust-manager"}, {"zot-anonymous"}, {"zot-reader", digest},
	} {
		got, valid := kindServiceCheckArgs(args)
		if !valid || (len(args) == 2 && got != args[1]) {
			t.Fatalf("invalid parse for fixed mode %q", args[0])
		}
	}
	for _, args := range [][]string{
		nil, {"openbao", "https://other.invalid"}, {"trust-manager", "https://other.invalid"}, {"zot-anonymous", digest}, {"zot-reader"},
		{"zot-reader", "sha512:" + strings.Repeat("a", 128)}, {"zot-reader", strings.ToUpper(digest)},
		{"zot-reader", digest + "/escape"}, {"zot-reader", digest + "?" + serviceCheckTestSecret},
		{"zot-reader", digest, serviceCheckTestJWT}, {serviceCheckTestSecret},
	} {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), append([]string{"kind-service-check"}, args...), &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || stderr.String() != "usage: iori-adapter "+kindServiceCheckSyntax+"\n" {
			t.Fatal("invalid arguments did not yield a fixed usage diagnostic")
		}
	}
}

func TestKindServiceCheckOpenBao(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       string
	}{
		{"active", serviceCheckTestHealth, 200, ""},
		{"sealed status", serviceCheckTestHealth, 503, "OpenBao health did not return HTTP 200 with an unencoded response"},
		{"absent flag", `{"initialized":true,"standby":false}`, 200, "OpenBao is not initialized, unsealed and active"},
		{"null flag", `{"initialized":true,"sealed":null,"standby":false}`, 200, "OpenBao is not initialized, unsealed and active"},
		{"uninitialized", `{"initialized":false,"sealed":false,"standby":false}`, 200, "OpenBao is not initialized, unsealed and active"},
		{"sealed", `{"initialized":true,"sealed":true,"standby":false}`, 200, "OpenBao is not initialized, unsealed and active"},
		{"standby", `{"initialized":true,"sealed":false,"standby":true}`, 200, "OpenBao is not initialized, unsealed and active"},
		{"malformed", serviceCheckTestSecret, 200, "invalid OpenBao health response"},
		{"oversize", serviceCheckTestHealth + strings.Repeat(" ", kindServiceCheckMaxHealth), 200, "invalid OpenBao health response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: serviceCheckRoundTrip(func(request *http.Request) (*http.Response, error) {
				assertKindServiceRequest(t, request, "https://"+serviceCheckTestBaoHost+"/v1/sys/health", "")
				return serviceCheckResponse(tc.status, tc.body, nil), nil
			})}
			assertKindServiceError(t, checkKindService(t.Context(), client, "openbao", "", nil), tc.want)
		})
	}
}

func TestKindServiceCheckZotAnonymous(t *testing.T) {
	const denied = "Zot anonymous catalog did not return HTTP 401 with a Bearer challenge"
	for _, tc := range []struct {
		name, challenge, want string
		ready, catalog        int
		requests              int
	}{
		{"bearer", `bEaReR realm="https://other.invalid/token"`, "", 200, 401, 2},
		{"unready", "", "Zot readiness did not return HTTP 200", 503, 0, 1},
		{"public catalog", "Bearer", denied, 200, 200, 2},
		{"forbidden catalog", "Bearer", denied, 200, 403, 2},
		{"missing challenge", "", denied, 200, 401, 2},
		{"different challenge", `Basic realm="Bearer"`, denied, 200, 401, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: serviceCheckRoundTrip(func(request *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					assertKindServiceRequest(t, request, serviceCheckTestZot+"/readyz", "")
					return serviceCheckResponse(tc.ready, serviceCheckTestSecret, nil), nil
				}
				assertKindServiceRequest(t, request, serviceCheckTestZot+"/v2/_catalog", "")
				header := make(http.Header)
				header.Set("WWW-Authenticate", tc.challenge)
				return serviceCheckResponse(tc.catalog, serviceCheckTestSecret, header), nil
			})}
			assertKindServiceError(t, checkKindService(t.Context(), client, "zot-anonymous", "", nil), tc.want)
			if calls != tc.requests {
				t.Fatalf("made %d requests, want %d", calls, tc.requests)
			}
		})
	}
}

func TestKindServiceCheckZotReader(t *testing.T) {
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(serviceCheckTestBody)))
	const mismatch = "Zot reader manifest differs from the pinned digest"
	for _, tc := range []struct {
		name, body, token, advertised, want string
		anonymous, authorized, requests     int
		tokenErr                            error
	}{
		{"exact manifest", serviceCheckTestBody, serviceCheckTestJWT + "\n", digest, "", 401, 200, 2, nil},
		{"public manifest", "", "", "", "Zot anonymous manifest did not return HTTP 401", 200, 0, 1, nil},
		{"invalid token", "", serviceCheckTestJWT + "\r\nInjected: header", "", "invalid projected Zot reader credential", 401, 0, 1, nil},
		{"unreadable token", "", "", "", "invalid projected Zot reader credential", 401, 0, 1, errors.New(serviceCheckTestSecret)},
		{"rejected token", serviceCheckTestSecret, serviceCheckTestJWT, "", "Zot reader manifest did not return HTTP 200 with an unencoded response", 401, 403, 2, nil},
		{"forged content", serviceCheckTestSecret, serviceCheckTestJWT, digest, mismatch, 401, 200, 2, nil},
		{"wrong advertised digest", serviceCheckTestBody, serviceCheckTestJWT, serviceCheckTestSecret, "Zot reader manifest advertises a different digest", 401, 200, 2, nil},
		{"oversize manifest", strings.Repeat(" ", kindServiceCheckMaxManifest+1), serviceCheckTestJWT, "", "invalid Zot reader manifest response", 401, 200, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := serviceCheckTestZot + "/v2/iori/system/iori-launch-init/manifests/" + digest
			requests, reads := 0, 0
			readToken := func() ([]byte, error) {
				reads++
				if requests != 1 || tc.anonymous != 401 {
					t.Fatal("read a credential before the anonymous manifest was denied")
				}
				return []byte(tc.token), tc.tokenErr
			}
			client := &http.Client{Transport: serviceCheckRoundTrip(func(request *http.Request) (*http.Response, error) {
				requests++
				if !strings.Contains(request.Header.Get("Accept"), "application/vnd.oci.image.index.v1+json") {
					t.Error("request did not explicitly accept the OCI index media type")
				}
				if requests == 1 {
					assertKindServiceRequest(t, request, endpoint, "")
					header := make(http.Header)
					header.Set("WWW-Authenticate", `Bearer realm="https://other.invalid/token"`)
					return serviceCheckResponse(tc.anonymous, serviceCheckTestSecret, header), nil
				}
				assertKindServiceRequest(t, request, endpoint, "Bearer "+serviceCheckTestJWT)
				header := make(http.Header)
				if tc.advertised != "" {
					header.Set("Docker-Content-Digest", tc.advertised)
				}
				return serviceCheckResponse(tc.authorized, tc.body, header), nil
			})}
			assertKindServiceError(t, checkKindService(t.Context(), client, "zot-reader", digest, readToken), tc.want)
			if requests != tc.requests || (reads == 1) != (tc.anonymous == 401) {
				t.Fatalf("unexpected exchange with %d requests and %d credential reads", requests, reads)
			}
		})
	}
}

func TestKindServiceCheckTLS(t *testing.T) {
	bao := strings.TrimSuffix(serviceCheckTestBaoHost, ":8200")
	cert, root := issueServiceCheckCertificate(t, bao)
	wrongDNS, otherRoot := issueServiceCheckCertificate(t, "other.invalid")
	for _, tc := range []struct {
		name string
		cert tls.Certificate
		root []byte
		max  uint16
		want string
	}{
		{"trusted service DNS", cert, root, tls.VersionTLS13, ""},
		{"untrusted issuer", cert, otherRoot, tls.VersionTLS13, "OpenBao health request failed"},
		{"wrong hostname", wrongDNS, otherRoot, tls.VersionTLS13, "OpenBao health request failed"},
		{"TLS 1.2", cert, root, tls.VersionTLS12, "OpenBao health request failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
			client := pipeServiceCheckClient(t, tc.root, tc.cert, tc.max, serviceCheckTestBaoHost, func(request *http.Request) *http.Response {
				assertKindServiceRequest(t, request, "/v1/sys/health", "")
				if request.Host != serviceCheckTestBaoHost {
					t.Error("TLS request used a different HTTP host")
				}
				return serviceCheckResponse(200, serviceCheckTestHealth, nil)
			})
			assertKindServiceError(t, checkKindService(t.Context(), client, "openbao", "", nil), tc.want)
		})
	}
	if _, err := newKindServiceCheckClient([]byte(serviceCheckTestSecret)); err == nil || err.Error() != "invalid service CA bundle" {
		t.Fatal("invalid CA did not yield the fixed diagnostic")
	}
}

func TestKindServiceCheckDoesNotRedirectReaderCredential(t *testing.T) {
	zot := strings.TrimSuffix(serviceCheckTestZotHost, ":5000")
	cert, root := issueServiceCheckCertificate(t, zot)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(serviceCheckTestBody)))
	client := pipeServiceCheckClient(t, root, cert, tls.VersionTLS13, serviceCheckTestZotHost, func(request *http.Request) *http.Response {
		if request.URL.Path != "/v2/iori/system/iori-launch-init/manifests/"+digest {
			t.Error("followed a redirect with the projected credential")
			return serviceCheckResponse(200, serviceCheckTestBody, nil)
		}
		if request.Header.Get("Authorization") == "" {
			return serviceCheckResponse(401, serviceCheckTestSecret, nil)
		}
		header := make(http.Header)
		header.Set("Location", "/redirect?detail="+serviceCheckTestSecret)
		return serviceCheckResponse(307, serviceCheckTestSecret, header)
	})
	readToken := func() ([]byte, error) { return []byte(serviceCheckTestJWT), nil }
	assertKindServiceError(t, checkKindService(t.Context(), client, "zot-reader", digest, readToken),
		"Zot reader manifest did not return HTTP 200 with an unencoded response")
}

type serviceCheckRoundTrip func(*http.Request) (*http.Response, error)

func (roundTrip serviceCheckRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func serviceCheckResponse(status int, body string, header http.Header) *http.Response {
	return &http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Header: header, Close: true,
		ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
}

func assertKindServiceRequest(t *testing.T, request *http.Request, endpoint, credential string) {
	t.Helper()
	if request.Method != http.MethodGet || request.URL.String() != endpoint || request.Header.Get("Authorization") != credential {
		t.Error("request differed from the expected method, endpoint or credential scope")
	}
}

func assertKindServiceError(t *testing.T, err error, want string) {
	t.Helper()
	if (want == "" && err != nil) || (want != "" && (err == nil || err.Error() != want)) {
		t.Errorf("service check did not yield the expected fixed diagnostic %q", want)
	}
}

// In-memory connections exercise the real HTTP transport and TLS handshake without opening a socket.
func pipeServiceCheckClient(t *testing.T, root []byte, cert tls.Certificate, max uint16, host string, reply func(*http.Request) *http.Response) *http.Client {
	t.Helper()
	client, err := newKindServiceCheckClient(root)
	if err != nil {
		t.Fatal(err)
	}
	var sessions sync.WaitGroup
	transport := client.Transport.(*http.Transport)
	if transport.Proxy != nil || client.Timeout <= 0 || transport.TLSHandshakeTimeout <= 0 || transport.MaxResponseHeaderBytes <= 0 {
		t.Fatal("service check transport must be direct and bounded")
	}
	transport.DialContext = func(_ context.Context, _, address string) (net.Conn, error) {
		if address != host {
			t.Error("transport dialed an unexpected origin or proxy")
			return nil, errors.New(serviceCheckTestSecret)
		}
		local, remote := net.Pipe()
		_ = remote.SetDeadline(time.Now().Add(2 * time.Second))
		sessions.Go(func() {
			defer remote.Close()
			server := tls.Server(remote, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: max})
			request, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			_ = request.Body.Close()
			response := reply(request)
			defer response.Body.Close()
			_ = response.Write(server)
		})
		return local, nil
	}
	t.Cleanup(func() {
		client.CloseIdleConnections()
		sessions.Wait()
	})
	return client
}

func issueServiceCheckCertificate(t *testing.T, dns string) (tls.Certificate, []byte) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		DNSNames: []string{dns}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
}
