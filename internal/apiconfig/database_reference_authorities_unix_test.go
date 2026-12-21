//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestDatabaseReferenceLeaseClientPinsMutualTLSAndExactSignedReply(t *testing.T) {
	authority := newDatabaseReferenceTestAuthority(t)
	var mode atomic.Int32
	var calls atomic.Int32
	server := authority.serve(t, authority.serving, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != DatabaseReferenceLeasePath ||
			r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 ||
			!bytes.Equal(r.TLS.PeerCertificates[0].Raw, authority.clientLeaf.Raw) ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
			t.Error("lease request escaped the exact authenticated transport")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var request dborderowner.OpenBaoBindingFenceRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request != authority.request {
			t.Error("lease request was changed in transit")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if mode.Load() == 4 {
			http.Redirect(w, r, "/wrong", http.StatusTemporaryRedirect)
			return
		}
		if mode.Load() == 1 {
			request.Challenge[0] ^= 1
		}
		if mode.Load() == 2 {
			request.Enrollment.Enrollment.Read.Vault.Namespace = "other"
		}
		lease := dborderowner.OpenBaoBindingFenceLease{Request: request, IssuedAt: time.Now().UTC()}
		lease.ValidUntil = lease.IssuedAt.Add(10 * time.Second)
		proof, err := dborderowner.OpenBaoBindingFenceLeaseProofBody(lease)
		if err != nil {
			t.Error("could not create fixture signing message")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		raw, err := json.Marshal(dborderowner.OpenBaoBindingSignedFenceLease{Lease: lease, Signature: ed25519.Sign(authority.signing, proof)})
		if err != nil {
			t.Error("could not encode fixture proof")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if mode.Load() == 3 {
			raw = append(raw[:len(raw)-1], []byte(`,"unknown":null}`)...)
		}
		if mode.Load() == 5 {
			raw = append(raw[:len(raw)-1], []byte(`,"lease":{}}`)...)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(append(raw, '\n'))
	})
	cfg := authority.config(server.URL)
	client, _, _, err := cfg.openWithTrust(time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := client.read(t.Context(), authority.request)
	if err != nil || signed.Lease.Request != authority.request {
		t.Fatal("valid signed lease was not received over authenticated TLS")
	}
	proof, err := dborderowner.OpenBaoBindingFenceLeaseProofBody(signed.Lease)
	if err != nil || !ed25519.Verify(authority.signing.Public().(ed25519.PublicKey), proof, signed.Signature) {
		t.Fatal("transport changed signed lease data")
	}
	for i := int32(1); i <= 5; i++ {
		mode.Store(i)
		receipt, err := client.read(t.Context(), authority.request)
		if !errors.Is(err, dborderowner.ErrUnavailable) || len(receipt.Signature) != 0 || calls.Load() != i+1 {
			t.Fatalf("bad reply %d was accepted or retried", i)
		}
	}
}

func TestDatabaseReferenceLeaseClientRejectsSubstitutedServingIdentity(t *testing.T) {
	authority := newDatabaseReferenceTestAuthority(t)
	other := effectTestCertificate(t, authority.dir, authority.ca, authority.caKey, "same-uri-wrong-key",
		authority.peerURI, x509.ExtKeyUsageServerAuth, 4)
	var calls atomic.Int32
	server := authority.serve(t, other, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	cfg := authority.config(server.URL)
	client, _, _, err := cfg.openWithTrust(time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.read(t.Context(), authority.request); !errors.Is(err, dborderowner.ErrUnavailable) || calls.Load() != 0 {
		t.Fatal("another server certificate from the same CA and SPIFFE URI saw the challenged request")
	}
	cfg.PeerURI = "spiffe://database.example/other"
	if _, _, _, err := cfg.openWithTrust(time.Second, nil); err == nil {
		t.Fatal("a signer certificate was mounted under the wrong expected URI")
	}
}

type databaseReferenceTestAuthority struct {
	dir, ca, caKey string
	peerURI        string
	client         MTLS
	serving        MTLS
	clientLeaf     *x509.Certificate
	signing        ed25519.PrivateKey
	request        dborderowner.OpenBaoBindingFenceRequest
}

func newDatabaseReferenceTestAuthority(t *testing.T) databaseReferenceTestAuthority {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const peer = "spiffe://database.example/installation-authority"
	serving := effectTestCertificate(t, dir, ca, caKey, "installation", peer, x509.ExtKeyUsageServerAuth, 2)
	client := effectTestCertificate(t, dir, ca, caKey, "fence-client", "spiffe://database.example/fence-client", x509.ExtKeyUsageClientAuth, 3)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := dborderowner.Scope{InstallationID: "install", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	registry := dborderowner.Config{Scope: scope, ClusterID: "cluster", NamespaceUID: "cb271230-4d2b-4b52-a564-6746439e53a8",
		Vault:           vaultkv.Endpoint{Origin: "https://openbao.example", Namespace: "tenants/one", KVMount: "infra/database", AuthMode: vaultkv.AuthProtectedOAuth},
		VaultPathPrefix: "infra/database/data/account/staging",
	}
	binding, err := registry.ExpectedBinding(dborderowner.Key{Scope: scope, RequestID: "primary"})
	if err != nil {
		t.Fatal(err)
	}
	request := dborderowner.OpenBaoBindingFenceRequest{
		Challenge: [sha256.Size]byte{7}, ServerSPKISHA256: sha256.Sum256([]byte("fixture OpenBao server")),
		Generation: "71a322cb-c06f-4684-bd3d-f2c65a809019", MountAccessor: "kv_fixture",
		Enrollment: dborderowner.OpenBaoBindingFenceEnrollment{
			Enrollment: dborderowner.OpenBaoBindingIssuerEnrollment{
				Read: dborderowner.OpenBaoBindingRead{
					Scope: scope, Vault: registry.Vault, Version: binding.Reference.Version,
					Path: strings.Replace(binding.Reference.Path, "/data/", "/subkeys/", 1),
				},
				Role: "db-ref-role", Policy: "db-ref-policy",
			},
			PolicyExpiresAt: time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC), TokenExplicitMaxTTL: 15 * time.Second,
		},
	}
	return databaseReferenceTestAuthority{dir: dir, ca: ca, caKey: caKey, peerURI: peer,
		client: client, serving: serving, clientLeaf: scopedOwnerTestLeaf(t, client), signing: key, request: request}

}

func (a databaseReferenceTestAuthority) config(origin string) databaseReferenceLeaseSigner {
	pair, _ := tls.LoadX509KeyPair(a.serving.CertificateFile, a.serving.KeyFile)
	pin := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
	return databaseReferenceLeaseSigner{Origin: origin, PeerURI: a.peerURI, PeerSPKISHA256: hex.EncodeToString(pin[:]),
		ServingCertificateFile: a.serving.CertificateFile, ClientCertificateFile: a.client.CertificateFile, ClientKeyFile: a.client.KeyFile}
}

func (a databaseReferenceTestAuthority) credential(t *testing.T, name string, serial int64, _ string) MTLS {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	ca, err := tls.LoadX509KeyPair(a.ca, a.caKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca.Leaf, public, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return MTLS{CAFile: a.ca,
		CertificateFile: writeFile(t, a.dir, name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0644),
		KeyFile:         writeFile(t, a.dir, name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)}
}

func (a databaseReferenceTestAuthority) serve(t *testing.T, serving MTLS, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(serving.CertificateFile, serving.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := LoadRoots(a.ca)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
