//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestOpenBaoBindingLeaseServesTLSBeforeRegistryAdmission(t *testing.T) {
	a := newDatabaseReferenceTestAuthority(t)
	reader := effectTestCertificate(t, a.dir, a.ca, a.caKey, "lease-reader", leaseReaderURI, x509.ExtKeyUsageClientAuth, 4)
	var dbDials, walRequests atomic.Int32
	database, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := database.Accept()
			if err != nil {
				return
			}
			dbDials.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = database.Close()
		<-done
	})
	const walPeerURI = "spiffe://database.example/wal-authority"
	walServerCert := effectTestCertificate(t, a.dir, a.ca, a.caKey, "wal-authority", walPeerURI, x509.ExtKeyUsageServerAuth, 5)
	wal := a.serve(t, walServerCert, func(w http.ResponseWriter, _ *http.Request) {
		walRequests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	dbClient := effectTestCertificate(t, a.dir, a.ca, a.caKey, "lease-postgres", "spiffe://database.example/lease-sql", x509.ExtKeyUsageClientAuth, 6)
	dsn := fmt.Sprintf("postgresql://iori_db_order_lease@%s/iori?sslmode=verify-full&pool_min_conns=1&pool_min_idle_conns=1&sslcert=%s&sslkey=%s",
		database.Addr(), dbClient.CertificateFile, dbClient.KeyFile)
	seed := a.signing.Seed()
	defer clear(seed)
	public := base64.RawURLEncoding.EncodeToString(a.signing.Public().(ed25519.PublicKey))
	seedFile := writeFile(t, a.dir, "lease.seed", seed, 0o400)
	publicFile := writeFile(t, a.dir, "lease.pub", []byte(public), 0o400)
	writeProfile := func(t *testing.T, name, db string) string {
		t.Helper()
		cfg := map[string]any{
			"version": 1, "installationId": a.request.Enrollment.Enrollment.Read.Scope.InstallationID,
			"listen": ControllerListener{Address: "127.0.0.1:8443", CertificateFile: a.serving.CertificateFile,
				KeyFile: a.serving.KeyFile, ClientCAFile: a.ca},
			"caller": openBaoLeaseCallerConfiguration{URI: leaseReaderURI, SPKISHA256: scopedOwnerTestPin(scopedOwnerTestLeaf(t, reader))},
			"wal": map[string]any{"owner": ReadOwner{Origin: wal.URL, PeerURI: walPeerURI, TLS: a.client},
				"timeout": "1s", "profile": walauthority.ProfileKindSingleNode},
			"timeout": "1s", "database": Database{DSNFile: writeFile(t, a.dir, name+".dsn", []byte(db), 0o400), CAFile: a.ca},
			"signingSeedFile": seedFile, "signingPublicKeyFile": publicFile,
		}
		return writeFile(t, a.dir, name+".json", dataLeaseTestJSON(t, cfg), 0o400)
	}
	for name, wrong := range map[string]string{
		"manager":  strings.Replace(dsn, "iori_db_order_lease@", "iori_db_order_lease_manager@", 1),
		"other-db": strings.Replace(dsn, "/iori?", "/postgres?", 1),
		"no-cert":  strings.SplitN(dsn, "&sslcert=", 2)[0],
	} {
		t.Run(name, func(t *testing.T) {
			path := writeProfile(t, name, wrong)
			opened, closeSigner, err := OpenOpenBaoBindingLeaseOwner(t.Context(), path)
			if closeSigner != nil {
				closeSigner()
			}
			if err == nil || !strings.Contains(err.Error(), "installed PostgreSQL mTLS login") || opened != nil || dbDials.Load() != 0 || walRequests.Load() != 0 {
				t.Fatalf("invalid local database identity was accepted or caused network traffic: %v", err)
			}
		})
	}
	path := writeProfile(t, "lease", dsn)
	startup, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	opened, closeSigner, err := OpenOpenBaoBindingLeaseOwner(startup, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeSigner)
	server := httptest.NewUnstartedServer(opened.Handler)
	server.TLS = opened.TLSConfig
	server.Config.ErrorLog = opened.ErrorLog
	server.StartTLS()
	t.Cleanup(server.Close)
	client := dataLeaseTestTransport(t, a, reader, server.URL, DatabaseReferenceLeasePath)
	_, status, err := client.PostStatus(t.Context(), []byte(`{}`))
	if err != nil || status != http.StatusBadRequest || dbDials.Load() != 0 || walRequests.Load() != 0 {
		t.Fatalf("starting the mTLS listener touched infrastructure: HTTP %d, %v", status, err)
	}
	_, status, err = client.PostStatus(t.Context(), dataLeaseTestJSON(t, a.request))
	if err != nil || status != http.StatusServiceUnavailable || dbDials.Load() == 0 || walRequests.Load() != 0 {
		t.Fatalf("valid signing request did not fail closed: HTTP %d, %v", status, err)
	}
}
