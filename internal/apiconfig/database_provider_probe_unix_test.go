//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestDatabaseProviderProbeMetadataMutualTLS(t *testing.T) {
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	roots, err := LoadRoots(caFile)
	if err != nil {
		t.Fatal(err)
	}
	const writerURI, metadataURI = "spiffe://provider.example/native-owner", "spiffe://provider.example/metadata-owner"
	writer := effectTestCertificate(t, dir, caFile, caKey, "writer", writerURI, x509.ExtKeyUsageServerAuth, 82)
	metadata := effectTestCertificate(t, dir, caFile, caKey, "metadata", metadataURI, x509.ExtKeyUsageClientAuth, 83)
	foreign := effectTestCertificate(t, dir, caFile, caKey, "foreign", metadataURI, x509.ExtKeyUsageClientAuth, 84)
	metadataPair, err := tls.LoadX509KeyPair(metadata.CertificateFile, metadata.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	foreignPair, err := tls.LoadX509KeyPair(foreign.CertificateFile, foreign.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	config := NativeDatabaseProviderRuntime{PeerURI: metadataURI, PeerSPKI: sha256.Sum256(metadataPair.Leaf.RawSubjectPublicKeyInfo),
		Listen: ControllerListener{Address: "127.0.0.1:1", CertificateFile: writer.CertificateFile, KeyFile: writer.KeyFile, ClientCAFile: caFile}}
	server, err := databaseProviderProbeListener(config)
	if err != nil {
		t.Fatal(err)
	}
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	var calls atomic.Int32
	handler := databaseProviderProbeHandler(config, scope, func(_ context.Context, asked dborderowner.Scope, class string) (time.Time, error) {
		calls.Add(1)
		if asked != scope {
			t.Error("unexpected scope passed to native probe")
		}
		if class != spec.DatabaseClassPostgresSmall {
			return time.Time{}, nil
		}
		return time.Now().Add(time.Second).UTC(), nil
	})
	endpoint := httptest.NewUnstartedServer(handler)
	endpoint.TLS = server.TLSConfig
	endpoint.Config.ErrorLog = server.ErrorLog
	endpoint.StartTLS()
	defer endpoint.Close()
	profile := ownerhttp.Config{Origin: endpoint.URL, PeerURI: writerURI, ClientCertificate: metadataPair, RootCAs: roots}
	probe, err := NewDatabaseProviderProbeClient(scope, profile)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := probe(t.Context(), scope, spec.DatabaseClassPostgresSmall); err != nil || !time.Now().Before(until) {
		t.Fatalf("enrolled metadata owner could not query provider: %v, %v", until, err)
	}
	if until, err := probe(t.Context(), scope, "foreign-class"); err != nil || !until.IsZero() {
		t.Fatalf("unenrolled class was treated as an available offer: %v, %v", until, err)
	}
	foreignScope := scope
	foreignScope.Address.EnvironmentID = "ien-00000000000000002"
	foreignClient, err := NewDatabaseProviderProbeClient(foreignScope, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreignClient(t.Context(), foreignScope, spec.DatabaseClassPostgresSmall); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("exact mTLS peer received another scope's readiness: %v", err)
	}
	for _, untrusted := range []ownerhttp.Config{
		{Origin: endpoint.URL, PeerURI: writerURI, ClientCertificate: foreignPair, RootCAs: roots},
		{Origin: endpoint.URL, PeerURI: metadataURI, ClientCertificate: metadataPair, RootCAs: roots},
	} {
		wrongPeer, err := NewDatabaseProviderProbeClient(scope, untrusted)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := wrongPeer(t.Context(), scope, spec.DatabaseClassPostgresSmall); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("wrong peer identity accepted: %v", err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("forbidden probe reached provider code: %d calls", calls.Load())
	}
}
