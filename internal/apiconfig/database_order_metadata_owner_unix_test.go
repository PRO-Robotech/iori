//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type unavailableDatabaseMetadata struct{}

func (unavailableDatabaseMetadata) CheckDatabaseDeclarations(context.Context, referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	return nil, dborderowner.ErrUnavailable
}

func (unavailableDatabaseMetadata) ReadApprovedDatabaseBindings(context.Context, referencemeta.DatabaseWorkloadCheck) (referencemeta.DatabaseWorkloadObservation, error) {
	return referencemeta.DatabaseWorkloadObservation{}, dborderowner.ErrUnavailable
}

func TestDatabaseOrderMetadataListenerPinsRoleAndKey(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const serverURI = "spiffe://database.example/metadata"
	const declarationURI = "spiffe://database.example/declaration"
	const verifierURI = "spiffe://database.example/verifier"
	serverCert := effectTestCertificate(t, dir, ca, caKey, "server", serverURI, x509.ExtKeyUsageServerAuth, 2)
	declarationCert := effectTestCertificate(t, dir, ca, caKey, "declaration", declarationURI, x509.ExtKeyUsageClientAuth, 3)
	verifierCert := effectTestCertificate(t, dir, ca, caKey, "verifier", verifierURI, x509.ExtKeyUsageClientAuth, 4)
	wrongCert := effectTestCertificate(t, dir, ca, caKey, "wrong-key", declarationURI, x509.ExtKeyUsageClientAuth, 5)
	peers := []referencemeta.DatabaseOwnerPeer{
		{URI: declarationURI, Role: referencemeta.DatabaseDeclarationRole, SPKISHA256: sha256.Sum256(scopedOwnerTestLeaf(t, declarationCert).RawSubjectPublicKeyInfo)},
		{URI: verifierURI, Role: referencemeta.DatabaseVerifierRole, SPKISHA256: sha256.Sum256(scopedOwnerTestLeaf(t, verifierCert).RawSubjectPublicKeyInfo)},
	}
	listener := effectTestListener(t)
	profile := ControllerListener{Address: listener.Addr().String(), ClientCAFile: ca,
		CertificateFile: serverCert.CertificateFile, KeyFile: serverCert.KeyFile}
	if _, err := databaseOrderMetadataListener(profile, []referencemeta.DatabaseOwnerPeer{{URI: serverURI}}, time.Second); err == nil {
		t.Fatal("metadata listener reused its server identity as an inbound peer")
	}
	server, err := databaseOrderMetadataListener(profile, peers, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authority := unavailableDatabaseMetadata{}
	server.Handler, err = databaseOrderMetadataRoutes(referencemeta.DatabaseOwnerConfig{
		InstallationID: "installation", Peers: peers, Declaration: authority, Workload: authority,
		Vault:  vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth},
		Mounts: []string{"database"},
	})
	if err != nil {
		t.Fatal(err)
	}
	effectTestServe(t, server, listener)

	for _, test := range []struct {
		name, path string
		cert       MTLS
		maxTLS     uint16
		want       int
	}{
		{name: "declaration", path: referencemeta.DatabasePath, cert: declarationCert, maxTLS: tls.VersionTLS12, want: http.StatusMethodNotAllowed},
		{name: "verifier", path: referencemeta.DatabaseWorkloadPath, cert: verifierCert, want: http.StatusMethodNotAllowed},
		{name: "declaration on workload path", path: referencemeta.DatabaseWorkloadPath, cert: declarationCert, want: http.StatusForbidden},
		{name: "verifier on declaration path", path: referencemeta.DatabasePath, cert: verifierCert, want: http.StatusForbidden},
		{name: "same URI with unknown key", path: referencemeta.DatabasePath, cert: wrongCert},
		{name: "verifier on TLS 1.2", path: referencemeta.DatabaseWorkloadPath, cert: verifierCert, maxTLS: tls.VersionTLS12},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust, err := test.cert.Load()
			if err != nil {
				t.Fatal(err)
			}
			trust.MaxVersion = test.maxTLS
			transport := &http.Transport{TLSClientConfig: trust}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			response, err := client.Get("https://" + listener.Addr().String() + test.path)
			if err != nil {
				if test.want != 0 {
					t.Fatal(err)
				}
				return
			}
			defer response.Body.Close()
			if response.StatusCode != test.want {
				t.Fatalf("metadata response status = %d, want %d", response.StatusCode, test.want)
			}
		})
	}
}

func TestDatabaseOrderMetadataRoutesRequireEnrollment(t *testing.T) {
	authority := unavailableDatabaseMetadata{}
	config := referencemeta.DatabaseOwnerConfig{InstallationID: "installation", Declaration: authority,
		Peers: []referencemeta.DatabaseOwnerPeer{{URI: "spiffe://database.example/declaration",
			Role: referencemeta.DatabaseDeclarationRole, SPKISHA256: sha256.Sum256([]byte("declaration"))}}}
	handler, err := databaseOrderMetadataRoutes(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{referencemeta.DatabaseWorkloadPath, referencemeta.DatabasePath + "?unused=1"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("unenrolled metadata route %s returned %d", path, response.Code)
		}
	}
	config.Workload = authority
	if _, err := databaseOrderMetadataRoutes(config); err == nil {
		t.Fatal("metadata handler opened a workload route without an enrolled workload peer")
	}
}

func TestFixedDatabaseMetadataOwnerOpensWithoutInfrastructure(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	server := effectTestCertificate(t, dir, ca, caKey, "metadata", "spiffe://database.example/metadata", x509.ExtKeyUsageServerAuth, 2)
	caller := effectTestCertificate(t, dir, ca, caKey, "caller", "spiffe://database.example/declaration", x509.ExtKeyUsageClientAuth, 3)
	callerLeaf := scopedOwnerTestLeaf(t, caller)
	dsn := writeFile(t, dir, "metadata.dsn", []byte("host=127.0.0.1 port=1 user=metadata sslmode=verify-full connect_timeout=1 pool_min_conns=1"), 0600)
	cfg := DatabaseOrderMetadataRuntime{
		Database: Database{DSNFile: dsn, CAFile: ca},
		Registry: dborderowner.Config{
			Scope: dborderowner.Scope{InstallationID: "installation", Address: store.Address{
				AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
			}},
			ClusterID: "database", NamespaceUID: "00000000-0000-4000-8000-000000000001",
			Vault:           vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
			VaultPathPrefix: "database/data/account/staging",
		},
		Listen: ControllerListener{
			Address: "127.0.0.1:8443", ClientCAFile: ca, CertificateFile: server.CertificateFile, KeyFile: server.KeyFile,
		},
		Peers: []referencemeta.DatabaseOwnerPeer{{
			URI: callerLeaf.URIs[0].String(), Role: referencemeta.DatabaseDeclarationRole,
			SPKISHA256: sha256.Sum256(callerLeaf.RawSubjectPublicKeyInfo),
		}},
		OpenBaoCAFile: ca,
		Issue: func(context.Context, dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error) {
			return dborderowner.OpenBaoBindingCredential{}, dborderowner.ErrUnavailable
		},
		Declaration: unavailableDatabaseMetadata{},
		WAL:         &enrollmentWALFixture{err: dborderowner.ErrUnavailable},
	}
	owner, release, err := openDatabaseOrderMetadataOwner(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if owner.Handler == nil {
		t.Fatal("fixed metadata owner did not install its routes")
	}
}
