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
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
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
	client, _, _, err := cfg.open(time.Second)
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
	client, _, _, err := cfg.open(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.read(t.Context(), authority.request); !errors.Is(err, dborderowner.ErrUnavailable) || calls.Load() != 0 {
		t.Fatal("another server certificate from the same CA and SPIFFE URI saw the challenged request")
	}
	cfg.PeerURI = "spiffe://database.example/other"
	if _, _, _, err := cfg.open(time.Second); err == nil {
		t.Fatal("a signer certificate was mounted under the wrong expected URI")
	}
}

func TestDatabaseReferenceInstalledAuthoritiesLoadDedicatedIdentities(t *testing.T) {
	authority := newDatabaseReferenceTestAuthority(t)
	cfg := databaseReferenceTestConfig(t)
	cfg.OpenBao.CAFile = authority.ca
	cfg.OpenBao.AuthMount = "db-certs"
	cfg.OpenBao.LeaseSigner = authority.config("https://127.0.0.1:8443")
	profile := func(name string, serial int64, entity string) databaseReferenceCertificate {
		return authority.credential(t, name, serial, entity)
	}
	cfg.OpenBao.MountRead = profile("mount-read", 5, "a674eec3-122f-44e9-8577-dbab573a45e7")
	cfg.Orders[0].RoleRead = profile("role-read", 6, "d6033158-548a-43a2-97ae-8fca6df5d51e")
	cfg.Orders[0].PolicyRead = profile("policy-read", 7, "9bc4418a-a8b1-4561-ad88-9dcebd1cbb3a")
	cfg.Orders[0].Issue = profile("issue", 8, "6968b1a8-3e96-46b7-971a-aa2a2c6bf1f2")
	plan, err := cfg.plan()
	if err != nil {
		t.Fatal(err)
	}
	materials, err := cfg.installedAuthorities(plan)
	if err != nil || materials.ports.ReadLease == nil || materials.ports.ReadCredential == nil ||
		materials.ports.IssueCredential == nil || materials.signerPeer != authority.peerURI ||
		materials.signerClient == nil || len(materials.pins) != 6 {
		t.Fatal("the installed configuration did not assemble all independent authority ports")
	}
	clientIdentity := []vaultRouteIdentity{{materials.signerClient, x509.ExtKeyUsageClientAuth}}
	reserved := []string{materials.signerPeer}
	caller := [sha256.Size]byte{2}
	if err := databaseReferenceSeparateIdentities(reserved, caller, plan.leaseKey, clientIdentity, materials.pins); err != nil {
		t.Fatal(err)
	}
	overlap := append(materials.pins, sha256.Sum256(materials.signerClient.Leaf.RawSubjectPublicKeyInfo))
	if err := databaseReferenceSeparateIdentities(reserved, caller, plan.leaseKey, clientIdentity, overlap); err == nil {
		t.Fatal("lease client key was accepted as a different installation identity")
	}
	issued := cfg.Orders[0].Issue
	cfg.Orders[0].Issue.CertificateCommonName = "unrelated-identity"
	if _, err := cfg.installedAuthorities(plan); err == nil {
		t.Fatal("installed profile accepted a certificate with a different enrollment CN")
	}
	foreignCA, _ := writeTLSFiles(t, protectedFixtureDir(t))
	cfg.Orders[0].Issue = issued
	cfg.Orders[0].Issue.CertificateCAFile = foreignCA
	if _, err := cfg.installedAuthorities(plan); err == nil {
		t.Fatal("installed profile accepted an enrolled CN signed by a different CA")
	}
	cfg.Orders[0].Issue = cfg.Orders[0].RoleRead
	if _, err := cfg.installedAuthorities(plan); err == nil {
		t.Fatal("installed profile accepted one OpenBao identity for multiple paths")
	}
	cfg.Orders[0].Issue = databaseReferenceCertificate{}
	if _, err := cfg.installedAuthorities(plan); err == nil {
		t.Fatal("installed profile supplied a credential without installed material")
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
	plan, err := databaseReferenceTestConfig(t).plan()
	if err != nil {
		t.Fatal(err)
	}
	plan.fences[0].PolicyExpiresAt = plan.fences[0].PolicyExpiresAt.UTC()
	return databaseReferenceTestAuthority{dir: dir, ca: ca, caKey: caKey, peerURI: peer,
		client: client, serving: serving, clientLeaf: scopedOwnerTestLeaf(t, client), signing: key,
		request: dborderowner.OpenBaoBindingFenceRequest{Challenge: [sha256.Size]byte{7}, ServerSPKISHA256: plan.serverPin,
			Generation: "71a322cb-c06f-4684-bd3d-f2c65a809019", MountAccessor: "kv_fixture", Enrollment: plan.fences[0]}}
}

func (a databaseReferenceTestAuthority) config(origin string) databaseReferenceLeaseSigner {
	pair, _ := tls.LoadX509KeyPair(a.serving.CertificateFile, a.serving.KeyFile)
	pin := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
	return databaseReferenceLeaseSigner{Origin: origin, PeerURI: a.peerURI, PeerSPKISHA256: hex.EncodeToString(pin[:]),
		ServingCertificateFile: a.serving.CertificateFile, ClientCertificateFile: a.client.CertificateFile, ClientKeyFile: a.client.KeyFile}
}

func (a databaseReferenceTestAuthority) credential(t *testing.T, name string, serial int64, entity string) databaseReferenceCertificate {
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
	return databaseReferenceCertificate{Role: name, Policy: "policy-" + name, EntityID: entity,
		CertificateCommonName: name, CertificateCAFile: a.ca,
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
