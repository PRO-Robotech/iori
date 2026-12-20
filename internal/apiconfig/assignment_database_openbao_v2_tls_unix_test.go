//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestV2ControllerEndpointReloadsOnlyThePinnedProjectedClientLeaf(t *testing.T) {
	const peerURI = "spiffe://fixture.example/owners/openbao-v2"
	const clientURI = "spiffe://fixture.example/clients/iori-controller"
	dir := protectedFixtureDir(t)
	caPath, caKeyPath := writeTLSFiles(t, dir)
	serverFiles := effectTestCertificate(t, dir, caPath, caKeyPath, "server", peerURI, x509.ExtKeyUsageServerAuth, 30)
	initial := effectTestCertificate(t, dir, caPath, caKeyPath, "initial", clientURI, x509.ExtKeyUsageClientAuth, 31)
	differentKey := effectTestCertificate(t, dir, caPath, caKeyPath, "different", clientURI, x509.ExtKeyUsageClientAuth, 34)
	listener := effectTestListener(t)
	server, err := ownerListener(ControllerListener{Address: listener.Addr().String(), CertificateFile: serverFiles.CertificateFile,
		KeyFile: serverFiles.KeyFile, ClientCAFile: caPath}, "OpenBao V2 fixture", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.TLS.PeerCertificates[0].SerialNumber.Int64())
	})
	effectTestServe(t, server, listener)

	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	original := observationTLSFiles{cert: read(initial.CertificateFile), key: read(initial.KeyFile), roots: read(caPath)}
	projection := protectedFixtureDir(t)
	for _, name := range []string{"client.crt", "client.key", "server-ca.crt"} {
		link(t, "..data/"+name, filepath.Join(projection, name))
	}
	project := observationProjectTLS(projection)
	project(t, original)
	files := MTLS{CertificateFile: filepath.Join(projection, "client.crt"), KeyFile: filepath.Join(projection, "client.key"),
		CAFile: filepath.Join(projection, "server-ca.crt")}
	transport, pin, err := loadV2ControllerEndpoint(ReadOwner{Origin: "https://" + listener.Addr().String(), PeerURI: peerURI, TLS: files}, time.Second)
	if err != nil || pin.ClientURI != clientURI {
		t.Fatalf("invalid initial client identity: %v", err)
	}
	transport.Path, transport.RequestLimit, transport.ResponseLimit = assignmentOpenBaoV2CredentialPath, 64, 64
	transport.PeerSPKISHA256 = sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	client, err := ownerhttp.New(transport)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := tls.LoadX509KeyPair(caPath, caKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	material, err := tls.LoadX509KeyPair(initial.CertificateFile, initial.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	renew := func(serial int64, identity string) observationTLSFiles {
		t.Helper()
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		template := *material.Leaf
		template.SerialNumber, template.URIs = big.NewInt(serial), []*url.URL{uri}
		template.NotAfter = template.NotAfter.Add(time.Minute)
		der, err := x509.CreateCertificate(rand.Reader, &template, ca.Leaf, material.Leaf.PublicKey, ca.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		return observationTLSFiles{cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: original.key, roots: original.roots}
	}
	renewed := renew(32, clientURI)
	accepted := func(want int64) {
		t.Helper()
		raw, err := client.Post(t.Context(), []byte("{}"))
		var serial int64
		if err != nil || json.Unmarshal(raw, &serial) != nil || serial != want {
			t.Fatalf("peer received certificate serial %d, want %d: %v", serial, want, err)
		}
	}
	accepted(31)
	project(t, renewed)
	accepted(32)
	for _, replacement := range []observationTLSFiles{
		renew(33, "spiffe://fixture.example/clients/another-controller"),
		{cert: read(differentKey.CertificateFile), key: read(differentKey.KeyFile), roots: original.roots},
	} {
		project(t, replacement)
		if _, err := client.Post(t.Context(), []byte("{}")); !errors.Is(err, ownerhttp.ErrUnavailable) {
			t.Fatalf("substituted client identity completed a handshake: %v", err)
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("unexpected owner requests after projecting other identities: %d", requests.Load())
	}
	project(t, renewed)
	accepted(32)
}
