// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const consumerCAActiveHealth = `{"initialized":true,"sealed":false,"standby":false,"performance_standby":false,"version":"2.7.3"}`

func TestConsumerServingCAUsesSinglePinnedTLSExchange(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://unexpected.invalid:8080")
	now := time.Now().Truncate(time.Second)
	rootKey, serverKey, otherKey := kindPKITestKey(t), kindPKITestKey(t), kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	issuer := kindPKITestCA(t, "Iori Kind openbao-server CA", 2, 0, now, kindPKICATTL, serverKey, root, rootKey)
	other := kindPKITestCA(t, "Iori Kind backend-servers CA", 3, 0, now, kindPKICATTL, otherKey, root, rootKey)
	ca := trustManagerPEM(issuer)
	for _, wrong := range [][]byte{trustManagerPEM(root), trustManagerPEM(other), bytes.Join([][]byte{ca, trustManagerPEM(root)}, []byte("\n"))} {
		if _, err := newConsumerServingCAClient(wrong); err == nil {
			t.Fatal("client trusted outside the sole verified serving issuer")
		}
	}

	good := consumerCAServingLeaf(t, now, issuer, serverKey, OpenBaoServerName)
	wrongDNS := consumerCAServingLeaf(t, now, issuer, serverKey, "another.prt-openbao.svc.cluster.local")
	wrongIssuer := consumerCAServingLeaf(t, now, other, otherKey, OpenBaoServerName)
	for _, tc := range []struct {
		name         string
		certificate  tls.Certificate
		code         int
		body         string
		encoding     string
		wantAccepted bool
	}{
		{name: "active service", certificate: good, code: 200, body: consumerCAActiveHealth, wantAccepted: true},
		{name: "wrong hostname", certificate: wrongDNS, code: 200, body: consumerCAActiveHealth},
		{name: "other issuer under the same platform root", certificate: wrongIssuer, code: 200, body: consumerCAActiveHealth},
		{name: "redirect", certificate: good, code: 307, body: "fixture private redirect"},
		{name: "ready status under sealed state", certificate: good, code: 200, body: strings.Replace(consumerCAActiveHealth, `"sealed":false`, `"sealed":true`, 1)},
		{name: "standby", certificate: good, code: 200, body: strings.Replace(consumerCAActiveHealth, `"standby":false`, `"standby":true`, 1)},
		{name: "performance standby", certificate: good, code: 200,
			body: strings.Replace(consumerCAActiveHealth, `"performance_standby":false`, `"performance_standby":true`, 1)},
		{name: "uninitialized", certificate: good, code: 200, body: strings.Replace(consumerCAActiveHealth, `"initialized":true`, `"initialized":false`, 1)},
		{name: "missing flags", certificate: good, code: 200, body: `{"initialized":true}`},
		{name: "conflicting repeated flags", certificate: good, code: 200, body: `{"initialized":false,"initialized":true,"standby":false,"sealed":false}`},
		{name: "oversize", certificate: good, code: 200, body: consumerCAActiveHealth + strings.Repeat(" ", maxConsumerCAHealth)},
		{name: "encoded", certificate: good, code: 200, body: consumerCAActiveHealth, encoding: "gzip"},
		{name: "non-200", certificate: good, code: 503, body: "fixture private response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := newConsumerServingCAClient(ca)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			transport := client.Transport.(*http.Transport)
			if transport.Proxy != nil || !transport.DisableKeepAlives || transport.TLSClientConfig.InsecureSkipVerify ||
				transport.TLSClientConfig.ServerName != OpenBaoServerName || client.Timeout <= 0 {
				t.Fatal("serving probe was not direct, bounded and hostname-verified")
			}
			var sessions sync.WaitGroup
			var attempts atomic.Int32
			transport.DialContext = func(_ context.Context, _, address string) (net.Conn, error) {
				attempts.Add(1)
				if address != OpenBaoServerName+":8200" {
					t.Error("serving health tried to dial a different destination")
					return nil, io.ErrUnexpectedEOF
				}
				local, remote := net.Pipe()
				_ = remote.SetDeadline(time.Now().Add(2 * time.Second))
				sessions.Go(func() {
					defer remote.Close()
					server := tls.Server(remote, &tls.Config{Certificates: []tls.Certificate{tc.certificate}, MinVersion: tls.VersionTLS12})
					request, err := http.ReadRequest(bufio.NewReader(server))
					if err != nil {
						return
					}
					defer request.Body.Close()
					if request.Host != OpenBaoServerName+":8200" || request.URL.RequestURI() != "/v1/sys/health" || request.Method != http.MethodGet ||
						server.ConnectionState().ServerName != OpenBaoServerName || request.Header.Get("Authorization") != "" ||
						request.Header.Get("X-Vault-Token") != "" || request.Header.Get("Cookie") != "" {
						t.Error("serving health request changed origin, method, path, or credential scope")
					}
					header := make(http.Header)
					header.Set("Content-Type", "application/json")
					if tc.code == http.StatusTemporaryRedirect {
						header.Set("Location", "https://unexpected.invalid/"+tc.body)
					}
					if tc.encoding != "" {
						header.Set("Content-Encoding", tc.encoding)
					}
					response := &http.Response{
						StatusCode: tc.code, ProtoMajor: 1, ProtoMinor: 1, ContentLength: int64(len(tc.body)),
						Header: header, Body: io.NopCloser(strings.NewReader(tc.body)), Close: true,
					}
					_ = response.Write(server)
				})
				return local, nil
			}
			err = readConsumerCAHealth(t.Context(), client)
			sessions.Wait()
			if (err == nil) != tc.wantAccepted || (err != nil && strings.Contains(err.Error(), "fixture private")) || attempts.Load() != 1 {
				t.Fatalf("unexpected serving health result: %v (%d attempts)", err, attempts.Load())
			}
		})
	}
}

func consumerCAServingLeaf(t *testing.T, now time.Time, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, dns string) tls.Certificate {
	t.Helper()
	key := kindPKITestKey(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(4), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{dns}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, issuer.Raw}, PrivateKey: key}
}
