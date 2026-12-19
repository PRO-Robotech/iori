// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
)

const kindTrustManagerAllowed = `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","response":{"uid":"$UID","allowed":true,"status":{"code":200}}}`

func TestKindTrustManagerPostsExactBundleDryRun(t *testing.T) {
	const wantBundle = `{"apiVersion":"trust.cert-manager.io/v1alpha1","kind":"Bundle","metadata":{"name":"trust-openbao-root"},
		"spec":{"sources":[{"configMap":{"name":"openbao-trust-source","key":"root.crt"}}],
		"target":{"configMap":{"key":"ca.crt"},"namespaceSelector":{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"In","values":["prt-openbao"]}]}}}}`
	client := &http.Client{Transport: serviceCheckRoundTrip(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != "https://trust-manager.prt-trust-manager.svc:443/validate-trust-cert-manager-io-v1alpha1-bundle" ||
			request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" ||
			request.Header.Get("Accept") != "application/json" || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
			t.Fatal("unexpected request method, destination, content type, or credential")
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		var review struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Request    struct {
				UID       string            `json:"uid"`
				Operation string            `json:"operation"`
				Kind      map[string]string `json:"kind"`
				Resource  map[string]string `json:"resource"`
				Name      string            `json:"name"`
				Namespace string            `json:"namespace"`
				DryRun    bool              `json:"dryRun"`
				Object    map[string]any    `json:"object"`
			} `json:"request"`
		}
		var bundle map[string]any
		if err := json.Unmarshal(body, &review); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(wantBundle), &bundle); err != nil {
			t.Fatal(err)
		}
		r := review.Request
		if review.APIVersion != "admission.k8s.io/v1" || review.Kind != "AdmissionReview" ||
			r.Operation != "CREATE" || !r.DryRun || r.Name != "trust-openbao-root" || r.Namespace != "" ||
			!reflect.DeepEqual(r.Kind, map[string]string{"group": "trust.cert-manager.io", "version": "v1alpha1", "kind": "Bundle"}) ||
			!reflect.DeepEqual(r.Resource, map[string]string{"group": "trust.cert-manager.io", "version": "v1alpha1", "resource": "bundles"}) ||
			!reflect.DeepEqual(r.Object, bundle) {
			t.Fatal("request differed from the expected cluster-scoped Bundle CREATE dry-run")
		}
		if parsed, err := uuid.Parse(r.UID); err != nil || parsed == uuid.Nil {
			t.Fatal("request did not carry a generated UID")
		}
		return kindTrustManagerResponse(r.UID, kindTrustManagerAllowed, 200, "text/plain; charset=utf-8", ""), nil
	})}
	if err := checkKindTrustManager(t.Context(), client, 0); err != nil {
		t.Fatal(err)
	}
}

func TestKindTrustManagerRejectsInvalidResponse(t *testing.T) {
	for _, tc := range []struct {
		name, body, contentType, encoding string
		status                            int
	}{
		{"denial", strings.Replace(kindTrustManagerAllowed, "true", "false", 1), "application/json", "", 200},
		{"version", strings.Replace(kindTrustManagerAllowed, "/v1", "/v1beta1", 1), "application/json", "", 200},
		{"kind", strings.Replace(kindTrustManagerAllowed, "AdmissionReview", "Bundle", 1), "application/json", "", 200},
		{"UID", strings.Replace(kindTrustManagerAllowed, "$UID", "different", 1), "application/json", "", 200},
		{"patch", strings.Replace(kindTrustManagerAllowed, `"allowed":true`, `"allowed":true,"patch":"W10="`, 1), "application/json", "", 200},
		{"patch type", strings.Replace(kindTrustManagerAllowed, `"allowed":true`, `"allowed":true,"patchType":"JSONPatch"`, 1), "application/json", "", 200},
		{"duplicate decision", strings.Replace(kindTrustManagerAllowed, `"allowed":true`, `"allowed":false,"allowed":true`, 1), "application/json", "", 200},
		{"contradictory status", strings.Replace(kindTrustManagerAllowed, `"code":200`, `"code":403`, 1), "application/json", "", 200},
		{"oversized", kindTrustManagerAllowed + strings.Repeat(" ", kindTrustManagerMaxReply), "application/json", "", 200},
		{"encoded", kindTrustManagerAllowed, "application/json", "gzip", 200},
		{"wrong media type", kindTrustManagerAllowed, "text/html", "", 200},
		{"redirect", serviceCheckTestSecret, "application/json", "", 307},
		{"bad status", serviceCheckTestSecret, "application/json", "", 503},
		{"unparseable", serviceCheckTestSecret, "application/json", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: serviceCheckRoundTrip(func(request *http.Request) (*http.Response, error) {
				calls++
				return kindTrustManagerResponse(kindTrustManagerRequestUID(t, request), tc.body, tc.status, tc.contentType, tc.encoding), nil
			})}
			err := checkKindTrustManager(t.Context(), client, 0)
			if err == nil || strings.Contains(err.Error(), serviceCheckTestSecret) || calls != 1 {
				t.Fatalf("invalid webhook response escaped the bounded check, requests=%d", calls)
			}
		})
	}
}

func TestKindTrustManagerRetriesConnectionRefusedAndStopsAtDeadline(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: serviceCheckRoundTrip(func(request *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return kindTrustManagerResponse(kindTrustManagerRequestUID(t, request), kindTrustManagerAllowed, 200, "application/json", ""), nil
	})}
	if err := checkKindTrustManager(t.Context(), client, 0); err != nil || calls != 2 {
		t.Fatalf("webhook failed to recover after a connection refusal: %v", err)
	}
	client = &http.Client{Transport: serviceCheckRoundTrip(func(*http.Request) (*http.Response, error) {
		return nil, syscall.ECONNREFUSED
	})}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := checkKindTrustManager(ctx, client, time.Hour); !errors.Is(err, errKindTrustManagerDeadline) {
		t.Fatalf("webhook wait did not honor the context deadline: %v", err)
	}
}

func TestKindTrustManagerPinsAndVerifiesWebhookCertificate(t *testing.T) {
	cert, pemCert := kindTrustManagerFixtureCertificate(t, kindTrustManagerDNS)
	other, wrongPEM := kindTrustManagerFixtureCertificate(t, "other.invalid")
	for _, bad := range [][]byte{wrongPEM, append(bytes.Clone(pemCert), pemCert...), []byte(serviceCheckTestSecret)} {
		if _, err := newKindTrustManagerClient(bad); err == nil {
			t.Fatal("accepted a trust file without the exact webhook certificate")
		}
	}
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
	client, err := newKindTrustManagerClient(pemCert)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*http.Transport)
	if transport.Proxy != nil || transport.TLSClientConfig.InsecureSkipVerify ||
		transport.TLSClientConfig.MinVersion != tls.VersionTLS13 || client.Timeout <= 0 {
		t.Fatal("webhook transport is not direct, hostname verified and bounded")
	}
	if err := transport.TLSClientConfig.VerifyConnection(tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{other.Leaf, cert.Leaf}}, PeerCertificates: []*x509.Certificate{other.Leaf},
	}); err == nil {
		t.Fatal("a different leaf was accepted despite the exact certificate pin")
	}
	pipe := pipeServiceCheckClient(t, pemCert, cert, tls.VersionTLS13, kindTrustManagerHost, func(request *http.Request) *http.Response {
		if request.Host != kindTrustManagerHost || request.URL.Path != kindTrustManagerPath {
			t.Error("webhook request did not reach the pinned Service")
		}
		header := make(http.Header)
		header.Set("Location", "https://other.invalid/")
		return serviceCheckResponse(http.StatusTemporaryRedirect, serviceCheckTestSecret, header)
	})
	transport.DialContext = pipe.Transport.(*http.Transport).DialContext
	defer client.CloseIdleConnections()
	response, err := client.Get(kindTrustManagerEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatal("webhook transport followed the redirect")
	}
}

func kindTrustManagerFixtureCertificate(t *testing.T, dns string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dns},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{dns},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func kindTrustManagerRequestUID(t *testing.T, request *http.Request) string {
	t.Helper()
	var review struct {
		Request struct {
			UID string `json:"uid"`
		} `json:"request"`
	}
	if err := json.NewDecoder(request.Body).Decode(&review); err != nil || review.Request.UID == "" {
		t.Fatal("webhook request did not include an AdmissionReview UID")
	}
	return review.Request.UID
}

func kindTrustManagerResponse(uid, body string, status int, media, encoding string) *http.Response {
	header := make(http.Header)
	header.Set("Content-Type", media)
	if encoding != "" {
		header.Set("Content-Encoding", encoding)
	}
	return serviceCheckResponse(status, strings.ReplaceAll(body, "$UID", uid), header)
}
