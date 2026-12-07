// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	dispatchTestPeer    = "spiffe://local.invalid/vault/guard"
	dispatchTestCaller  = "spiffe://local.invalid/iori/api"
	dispatchTestAttempt = "12345678-1234-4234-8234-123456789abc"
	dispatchTestBearer  = "token.claims.signature"
	dispatchTestProof   = "proof.claims.signature"
)

func TestDispatchAcceptsOnlyExactGuardReceipts(t *testing.T) {
	absent := []byte(`{"errors":[]}`)
	receipt, err := json.Marshal(dispatchReceipt{Version: 1, AttemptID: dispatchTestAttempt, StatusCode: http.StatusNotFound, Body: absent})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		status        int
		reply         string
		want          error
		deniedAttempt string
	}{
		{name: "authoritative absence", status: http.StatusOK, reply: string(receipt)},
		{name: "unframed absence", status: http.StatusNotFound, reply: string(absent), want: vaultkv.ErrUnavailable},
		{name: "wrong attempt", status: http.StatusOK, reply: strings.Replace(string(receipt), dispatchTestAttempt,
			"12345678-1234-4234-8234-123456789abd", 1), want: vaultkv.ErrUnavailable},
		{name: "duplicate member", status: http.StatusOK, reply: `{"version":1,` + string(receipt[1:]), want: vaultkv.ErrUnavailable},
		{name: "foreign member", status: http.StatusOK, reply: `{"other":1,` + string(receipt[1:]), want: vaultkv.ErrUnavailable},
		{name: "credential failure", status: http.StatusUnauthorized, reply: "denied", want: access.ErrUnauthenticated},
		{name: "unbound guard denial", status: http.StatusForbidden, reply: "denied", want: vaultkv.ErrUnavailable},
		{name: "guard denial for another attempt", status: http.StatusForbidden, reply: "denied",
			deniedAttempt: "12345678-1234-4234-8234-123456789abd", want: vaultkv.ErrUnavailable},
		{name: "bound IAM denial", status: http.StatusForbidden, reply: "denied",
			deniedAttempt: dispatchTestAttempt, want: vaultkv.ErrPermissionDenied},
		{name: "replayed attempt", status: http.StatusConflict, reply: "denied", want: vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := dispatchTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() !=
					"/v1/kv/data/acc/project/ien-0123456789abcdefg/secret/ise-0123456789abcdefg/7?version=1" ||
					r.Header.Get("Authorization") != "Bearer "+dispatchTestBearer || r.Header.Get("X-Iori-Vault-Proof") != dispatchTestProof ||
					r.Header.Get("X-Vault-Namespace") != "installation/iori" || r.Header.Get("Content-Type") != "" ||
					r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || r.ProtoMajor != 1 {
					t.Error("dispatch changed the canonical request or peer transport")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.deniedAttempt != "" {
					w.Header().Set(DeniedAttemptHeader, tc.deniedAttempt)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.reply))
			})
			client, err := NewClient(config)
			if err != nil {
				t.Fatal(err)
			}
			reply, err := client.Dispatch(t.Context(), dispatchTestOperation(config.Endpoint), dispatchTestProof, []byte(dispatchTestBearer))
			if err != tc.want {
				t.Fatalf("dispatch error=%v, want %v", err, tc.want)
			}
			if tc.want == nil {
				if reply.StatusCode != http.StatusNotFound || !bytes.Equal(reply.Body, absent) {
					t.Fatal("authoritative receipt did not preserve the Vault result")
				}
			} else if reply.StatusCode != 0 || reply.Body != nil {
				t.Fatal("outer response supplied an unverified Vault result")
			}
		})
	}
}

func TestDispatchKeepsCredentialsOnPinnedOrigin(t *testing.T) {
	var redirects, guardCalls atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirects.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(foreign.Close)
	config := dispatchTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		guardCalls.Add(1)
		http.Redirect(w, r, foreign.URL, http.StatusTemporaryRedirect)
	})
	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	op := dispatchTestOperation(config.Endpoint)
	op.Request.Endpoint.Origin = config.Origin
	if _, err := client.Dispatch(t.Context(), op, dispatchTestProof, []byte(dispatchTestBearer)); err != vaultkv.ErrUnavailable {
		t.Fatalf("altered authority returned %v", err)
	}
	untrusted := config
	untrusted.PeerURI += "-foreign"
	foreignClient, err := NewClient(untrusted)
	if err != nil {
		t.Fatal(err)
	}
	op = dispatchTestOperation(config.Endpoint)
	if _, err := foreignClient.Dispatch(t.Context(), op, dispatchTestProof, []byte(dispatchTestBearer)); err != vaultkv.ErrUnavailable {
		t.Fatalf("foreign route identity returned %v", err)
	}
	if guardCalls.Load() != 0 {
		t.Fatal("invalid authority or peer received the protected request")
	}
	op = dispatchTestOperation(config.Endpoint)
	if _, err := client.Dispatch(t.Context(), op, dispatchTestProof, []byte(dispatchTestBearer)); err != vaultkv.ErrUnavailable ||
		redirects.Load() != 0 || guardCalls.Load() != 1 {
		t.Fatalf("redirect escaped the guard: %v, foreign=%d guard=%d", err, redirects.Load(), guardCalls.Load())
	}
	sameOrigin := config
	sameOrigin.Origin = "https://VAULT.FIXTURE.INVALID:443/"
	if client, err := NewClient(sameOrigin); err == nil || client != nil {
		t.Fatal("underlying Vault origin was accepted as the protected route")
	}
}

func dispatchTestOperation(endpoint vaultkv.Endpoint) vaultkv.ProtectedOperation {
	return vaultkv.ProtectedOperation{Request: vaultkv.GrantRequest{
		Endpoint: endpoint, AttemptID: dispatchTestAttempt, Deadline: time.Now().Add(vaultkv.MaxOperationTime),
		Path: "acc/project/ien-0123456789abcdefg/secret/ise-0123456789abcdefg/7",
		Target: vaultkv.Target{AccountID: "acc", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg",
			EnvironmentID: "ien-0123456789abcdefg", Kind: vaultkv.KindSecret, ResourceID: "ise-0123456789abcdefg", Version: 7},
		Purpose: vaultkv.PurposeRead, Operation: vaultkv.OperationDataRead,
	}}
}

func dispatchTestTLS(t *testing.T, handler http.HandlerFunc) ClientConfig {
	t.Helper()
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issue := func(serial byte, peer string, usage x509.ExtKeyUsage) tls.Certificate {
		uri, err := url.Parse(peer)
		if err != nil {
			t.Fatal(err)
		}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{serial}, ed25519.SeedSize))
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(serial)), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			URIs: []*url.URL{uri}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, root, key.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{issue(2, dispatchTestPeer, x509.ExtKeyUsageServerAuth)},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return ClientConfig{
		Origin: server.URL, PeerURI: dispatchTestPeer, RootCAs: roots,
		ClientCertificate: issue(3, dispatchTestCaller, x509.ExtKeyUsageClientAuth),
		Endpoint: vaultkv.Endpoint{Origin: "https://vault.fixture.invalid", KVMount: "kv",
			Namespace: "installation/iori", AuthMode: vaultkv.AuthProtectedOAuth},
		Timeout: vaultkv.MaxOperationTime,
	}
}
