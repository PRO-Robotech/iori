// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

type databaseEnrollmentReadTransport func(*http.Request) (*http.Response, error)

func (transport databaseEnrollmentReadTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestOpenBaoDatabaseEnrollmentReaderUsesOnlyExactGetPaths(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "facility", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	const generation = "c3c9a796-51ef-415b-904d-83ca9cf049d6"
	names, err := DatabaseEnrollmentNames(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	child := strings.TrimPrefix(names.Namespace, DatabaseEnrollmentParentNamespace+"/") + "/"
	namespacePath := openBaoDatabaseNamespacePath(names.Namespace)
	paths := map[string]any{
		namespacePath: map[string]any{"path": names.Namespace + "/", "id": "namespace-id", "locked": false, "tainted": false,
			"custom_metadata": map[string]any{"iori_database_generation": generation}},
		child + "sys/auth":       map[string]any{"iori-d5-cert/": map[string]any{}},
		child + "sys/mounts":     map[string]any{"iori-kv/": map[string]any{}, "iori-d5-kv/": map[string]any{}},
		child + "iori-kv/config": map[string]any{"cas_required": true}, child + "iori-d5-kv/config": map[string]any{"cas_required": true},
	}
	for _, suffix := range []string{"", "-auth", "-role", "-policy", "-lookup", "-binding"} {
		name := names.Provisioner + suffix
		paths[child+"auth/iori-d5-cert/certs/"+name] = map[string]any{"name": name}
		paths[child+"sys/policies/acl/"+name] = map[string]any{"name": name}
		paths[child+"identity/entity/name/"+name] = map[string]any{"name": name}
	}
	leaf := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("served cert"), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}
	server := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	for _, mode := range []string{"valid", "foreign credential", "service credential", "overlong credential", "namespace replaced"} {
		t.Run(mode, func(t *testing.T) {
			counts := make(map[string]int)
			credentials := 0
			requestTransport := databaseEnrollmentReadTransport(func(request *http.Request) (*http.Response, error) {
				path := strings.TrimPrefix(request.URL.Path, "/v1/")
				counts[path]++
				if request.Method != http.MethodGet || request.URL.Host != "bao.test:8200" {
					t.Fatalf("unexpected request to %s %s", request.Method, request.URL.Host)
				}
				public := path == "sys/health" || path == openBaoEnrollmentIssuerPath
				if public && (request.Header.Get("X-Vault-Token") != "" || request.Header.Get("X-Vault-Namespace") != "") {
					t.Fatal("a public OpenBao path received the reader credential")
				}
				var body any
				if path == "sys/health" {
					body = map[string]any{"initialized": true, "sealed": false, "standby": false}
				} else {
					data := paths[path]
					if path == openBaoEnrollmentIssuerPath {
						data = map[string]any{"certificate": "public issuer"}
					} else if data == nil || request.Header.Get("X-Vault-Token") != "hvb.scoped-reader" ||
						request.Header.Get("X-Vault-Namespace") != DatabaseEnrollmentParentNamespace {
						t.Fatalf("unexpected private route or credential scope at %s", path)
					}
					if mode == "namespace replaced" && path == namespacePath && counts[path] == 2 {
						data = map[string]any{"path": names.Namespace + "/", "id": "replacement", "locked": false, "tainted": false,
							"custom_metadata": map[string]any{"iori_database_generation": generation}}
					}
					body = map[string]any{"data": data, "request_id": "c3c9a796-51ef-415b-904d-83ca9cf049d7",
						"lease_id": "", "lease_duration": 0, "renewable": false}
				}
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(bytes.NewReader(raw)), TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}, PeerCertificates: []*x509.Certificate{leaf}}}, nil
			})
			reader := OpenBaoDatabaseEnrollmentReader{server: server, clientExpiry: leaf.NotAfter,
				native: OpenBaoBindingEnrollmentReader{origin: url.URL{Scheme: "https", Host: "bao.test:8200"}, client: &http.Client{Transport: requestTransport}},
				credential: func(_ context.Context, actual dborderowner.Scope, attempt string) (OpenBaoDatabaseEnrollmentReadCredential, error) {
					credentials++
					if actual != scope || attempt != generation {
						t.Fatal("credential request changed the scope or generation")
					}
					credential := OpenBaoDatabaseEnrollmentReadCredential{Scope: actual, Generation: attempt, Namespace: DatabaseEnrollmentParentNamespace,
						Token: "hvb.scoped-reader", ExpiresAt: time.Now().Add(30 * time.Second)}
					if mode == "foreign credential" {
						credential.Scope.Address.ProjectID = "foreign"
					}
					if mode == "service credential" {
						credential.Token = "hvs.service"
					}
					if mode == "overlong credential" {
						credential.ExpiresAt = time.Now().Add(time.Minute)
					}
					return credential, nil
				}}
			result, err := reader.Read(t.Context(), scope, generation)
			if credentials != 1 || (mode == "valid") != (err == nil) {
				t.Fatalf("credentials=%d err=%v", credentials, err)
			}
			if mode == "valid" && (result.ServerSPKISHA256 != server || len(counts) != len(paths)+2 || counts[namespacePath] != 2 ||
				counts[openBaoEnrollmentIssuerPath] != 2 || counts["sys/health"] != 2) {
				t.Fatal("read did not close on the same active provider and sole namespace")
			}
			if (mode == "foreign credential" || mode == "service credential" || mode == "overlong credential") && len(counts) != 1 {
				t.Fatal("invalid credential reached a private native path")
			}
		})
	}
}

func TestOpenBaoDatabaseEnrollmentRequiresPinnedMutualTLS(t *testing.T) {
	now := time.Now()
	root := enrollmentTestTLSCertificate(t, nil, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Minute), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	serving := enrollmentTestTLSCertificate(t, &root, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Minute), DNSNames: []string{"bao.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	client := enrollmentTestTLSCertificate(t, &root, &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Minute), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	roots := x509.NewCertPool()
	roots.AddCert(root.Leaf)
	for _, mode := range []string{"mutual", "wrong pin", "no client request"} {
		t.Run(mode, func(t *testing.T) {
			pin := sha256.Sum256(serving.Leaf.RawSubjectPublicKeyInfo)
			if mode == "wrong pin" {
				pin[0] ^= 1
			}
			reader, err := NewOpenBaoDatabaseEnrollmentReader(OpenBaoDatabaseEnrollmentReaderConfig{Origin: "https://bao.test", RootCAs: roots,
				ClientCertificate: client, ServerSPKISHA256: pin,
				ReadCredential: func(context.Context, dborderowner.Scope, string) (OpenBaoDatabaseEnrollmentReadCredential, error) {
					return OpenBaoDatabaseEnrollmentReadCredential{}, dborderowner.ErrUnavailable
				}})
			if err != nil {
				t.Fatal(err)
			}
			serverCfg := &tls.Config{Certificates: []tls.Certificate{serving}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
			if mode == "no client request" {
				serverCfg.ClientAuth = tls.NoClientCert
			}
			source, destination := net.Pipe()
			defer source.Close()
			defer destination.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			server := tls.Server(destination, serverCfg)
			result := make(chan error, 1)
			go func() { result <- server.HandshakeContext(ctx) }()
			transport := reader.native.client.Transport.(*http.Transport)
			conn, err := dialOpenBaoDatabaseEnrollment(ctx, "tcp", "bao.test:443",
				func(context.Context, string, string) (net.Conn, error) { return source, nil }, transport.TLSClientConfig, &client)
			serverErr := <-result
			if mode == "mutual" {
				if err != nil || serverErr != nil || len(server.ConnectionState().VerifiedChains) == 0 {
					t.Fatalf("pinned mutual TLS failed: client=%v server=%v", err, serverErr)
				}
				_ = destination.Close()
				_ = conn.Close()
			} else if err == nil {
				t.Fatal("connected without the required endpoint pin and TLS client request")
			}
		})
	}
}

func enrollmentTestTLSCertificate(t *testing.T, parent *tls.Certificate, template *x509.Certificate) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, signer := template, key
	if parent != nil {
		issuer, signer = parent.Leaf, parent.PrivateKey.(*ecdsa.PrivateKey)
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}
}
