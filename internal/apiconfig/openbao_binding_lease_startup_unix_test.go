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
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestOpenBaoBindingLeaseServesTLSBeforeRegistryAdmission(t *testing.T) {
	a := newDatabaseReferenceTestAuthority(t)
	binding := effectTestCertificate(t, a.dir, a.ca, a.caKey, "lease-binding", leaseBindingURI, x509.ExtKeyUsageClientAuth, 4)
	broker := effectTestCertificate(t, a.dir, a.ca, a.caKey, "lease-data", leaseDataURI, x509.ExtKeyUsageClientAuth, 7)
	legacy := effectTestCertificate(t, a.dir, a.ca, a.caKey, "lease-reader", "spiffe://iori-kind.local/database-reference/lease", x509.ExtKeyUsageClientAuth, 8)
	rotated := effectTestCertificate(t, a.dir, a.ca, a.caKey, "lease-binding-rotated", leaseBindingURI, x509.ExtKeyUsageClientAuth, 9)
	pinMount := protectedFixtureDir(t)
	writeGeneration := func(name string, cert MTLS) {
		t.Helper()
		dir := filepath.Join(pinMount, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, leaseBindingPin, []byte(scopedOwnerTestPin(scopedOwnerTestLeaf(t, cert))), 0o444)
		writeFile(t, dir, leaseDataPin, []byte(scopedOwnerTestPin(scopedOwnerTestLeaf(t, broker))), 0o444)
	}
	writeGeneration(testGeneration, binding)
	link(t, testGeneration, filepath.Join(pinMount, "..data"))
	for _, pin := range []string{leaseBindingPin, leaseDataPin} {
		link(t, "..data/"+pin, filepath.Join(pinMount, pin))
	}
	readPin := func(path string) (string, error) {
		return readProjectedLeasePin(filepath.Join(pinMount, filepath.Base(path)))
	}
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
		cfg := openBaoBindingLeaseTestConfig()
		cfg["installationId"] = a.request.Enrollment.Enrollment.Read.Scope.InstallationID
		cfg["listen"] = ControllerListener{Address: "127.0.0.1:8443", CertificateFile: a.serving.CertificateFile,
			KeyFile: a.serving.KeyFile, ClientCAFile: a.ca}
		cfg["wal"] = map[string]any{"owner": ReadOwner{Origin: wal.URL, PeerURI: walPeerURI, TLS: a.client},
			"timeout": "1s", "profile": walauthority.ProfileKindSingleNode}
		cfg["database"] = Database{DSNFile: writeFile(t, a.dir, name+".dsn", []byte(db), 0o400), CAFile: a.ca}
		cfg["signingSeedFile"], cfg["signingPublicKeyFile"] = seedFile, publicFile
		return writeFile(t, a.dir, name+".json", dataLeaseTestJSON(t, cfg), 0o400)
	}
	for name, wrong := range map[string]string{
		"manager":  strings.Replace(dsn, "iori_db_order_lease@", "iori_db_order_lease_manager@", 1),
		"other-db": strings.Replace(dsn, "/iori?", "/postgres?", 1),
		"no-cert":  strings.SplitN(dsn, "&sslcert=", 2)[0],
	} {
		t.Run(name, func(t *testing.T) {
			path := writeProfile(t, name, wrong)
			opened, closeSigner, err := openOpenBaoBindingLeaseOwner(t.Context(), path, readPin)
			if closeSigner != nil {
				closeSigner()
			}
			if err == nil || !strings.Contains(err.Error(), "installed PostgreSQL mTLS login") || opened != nil || dbDials.Load() != 0 || walRequests.Load() != 0 {
				t.Fatalf("invalid local database identity was accepted or caused network traffic: %v", err)
			}
		})
	}
	path := writeProfile(t, "lease", dsn)
	start := func() *httptest.Server {
		t.Helper()
		startup, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		opened, closeSigner, err := openOpenBaoBindingLeaseOwner(startup, path, readPin)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closeSigner)
		server := httptest.NewUnstartedServer(opened.Handler)
		server.TLS = opened.TLSConfig
		server.Config.ErrorLog = opened.ErrorLog
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	server := start()
	for _, test := range []struct {
		name   string
		caller MTLS
		path   string
		status int
	}{
		{"binding can reach metadata", binding, DatabaseReferenceLeasePath, http.StatusBadRequest},
		{"data can reach enrollment", broker, DatabaseDataEnrollmentPath, http.StatusBadRequest},
		{"binding cannot reach data", binding, DatabaseDataLeasePath, http.StatusForbidden},
		{"data cannot reach metadata", broker, DatabaseReferenceLeasePath, http.StatusForbidden},
		{"legacy certificate", legacy, DatabaseReferenceLeasePath, 0},
		{"different SPKI with the binding URI", rotated, DatabaseReferenceLeasePath, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := dataLeaseTestTransport(t, a, test.caller, server.URL, test.path)
			_, status, err := client.PostStatus(t.Context(), []byte(`{}`))
			if test.status == 0 {
				if err == nil || status != 0 {
					t.Fatalf("unexpected TLS admission: HTTP %d, %v", status, err)
				}
			} else if err != nil || status != test.status {
				t.Fatalf("HTTP %d, expected %d, error %v", status, test.status, err)
			}
		})
	}
	server.Close()
	const nextGeneration = "..2026_12_04_04_05_07.139125793"
	writeGeneration(nextGeneration, rotated)
	next := filepath.Join(pinMount, "..data_tmp")
	link(t, nextGeneration, next)
	if err := os.Rename(next, filepath.Join(pinMount, "..data")); err != nil {
		t.Fatal(err)
	}
	server = start()
	previous := dataLeaseTestTransport(t, a, binding, server.URL, DatabaseReferenceLeasePath)
	if _, status, err := previous.PostStatus(t.Context(), []byte(`{}`)); err == nil || status != 0 {
		t.Fatalf("previous certificate admitted after restart: HTTP %d, %v", status, err)
	}
	client := dataLeaseTestTransport(t, a, rotated, server.URL, DatabaseReferenceLeasePath)
	if _, status, err := client.PostStatus(t.Context(), []byte(`{}`)); err != nil || status != http.StatusBadRequest || dbDials.Load() != 0 || walRequests.Load() != 0 {
		t.Fatalf("rotated mTLS listener did not serve before registry admission: HTTP %d, %v", status, err)
	}
	_, status, err := client.PostStatus(t.Context(), dataLeaseTestJSON(t, a.request))
	if err != nil || status != http.StatusServiceUnavailable || dbDials.Load() == 0 || walRequests.Load() != 0 {
		t.Fatalf("valid signing request did not fail closed: HTTP %d, %v", status, err)
	}
}
