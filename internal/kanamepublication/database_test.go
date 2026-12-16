// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestDatabaseInputs(t *testing.T) {
	for _, args := range [][]string{nil, {"write"}, {"inspect", "--host"}, {"../prepare"}} {
		if err := RunDatabase(t.Context(), args); err == nil || !strings.Contains(err.Error(), "expected one Kaname database phase") {
			t.Fatalf("unexpected argument validation: %v", err)
		}
	}

	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, mode := range []string{"unpublished", "published", "sealed"} {
		if err := root.WriteFile("mode", []byte(mode+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := databaseReadMode(root); got != mode || err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
	for _, mode := range []string{"sealed\nextra\n", " sealed", "sealed\r\n", "\n"} {
		if err := root.WriteFile("mode", []byte(mode), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := databaseReadMode(root); err == nil {
			t.Fatal("accepted invalid publication mode")
		}
	}
	for _, version := range []string{"20261215124000\n", "+20261215124000\n", "20261215124000::bigint\n", "0\n"} {
		if err := root.WriteFile("migration-version", []byte(version), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := databaseReadVersion(root)
		if version == "20261215124000\n" {
			if err != nil || got != 20261215124000 {
				t.Fatalf("fixture migration version: %d, %v", got, err)
			}
		} else if err == nil {
			t.Fatal("accepted an invalid migration version")
		}
	}
}

func TestDatabaseWitnessContract(t *testing.T) {
	fresh := databaseWitness{SystemID: "-9223372036854775808", DatabaseOID: "4294967295", Phase: "uninitialized"}
	active := fresh
	active.Head, active.Phase = 1, "active"
	active.Origin = &receiptOrigin{Revision: "1", Digest: "sha256:" + strings.Repeat("a", 64), Catalog: strings.Repeat("b", 64)}
	for _, tc := range []struct {
		name    string
		rows    []databaseWitness
		confirm bool
		expect  error
	}{
		{"fresh inspection", []databaseWitness{fresh}, false, nil},
		{"active confirmation", []databaseWitness{active}, true, nil},
		{"no matching role or version", nil, false, pgx.ErrNoRows},
		{"duplicate witness", []databaseWitness{fresh, fresh}, false, databaseInvalidWitness},
		{"not active", []databaseWitness{fresh}, true, databaseInvalidWitness},
		{"missing origin", []databaseWitness{{SystemID: "7", DatabaseOID: "42", Phase: "active", Head: 1}}, true, databaseInvalidWitness},
		{"out of range", []databaseWitness{{SystemID: "7", DatabaseOID: "4294967296", Phase: "uninitialized"}}, false, databaseInvalidWitness},
		{"noncanonical identity", []databaseWitness{{SystemID: "007", DatabaseOID: "21", Phase: "uninitialized"}}, false, databaseInvalidWitness},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &databaseTestSession{witnesses: tc.rows}
			got, err := databaseProbe(t.Context(), db, 20261215124000, tc.confirm)
			if !errors.Is(err, tc.expect) {
				t.Fatalf("got %v, want %v", err, tc.expect)
			}
			if tc.expect == nil && !reflect.DeepEqual(got, tc.rows[0]) {
				t.Fatalf("wrong database witness: %+v", got)
			}
			if len(db.transactions) != 1 || db.transactions[0].AccessMode != pgx.ReadOnly ||
				!reflect.DeepEqual(db.queryArgs, []any{int64(20261215124000), tc.confirm}) {
				t.Fatal("witness must run with a bound version and phase in a read-only transaction")
			}
		})
	}

	work, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer work.Close()
	for name, witness := range map[string]databaseWitness{"inspect.json": fresh, "confirm.json": active} {
		if err := databaseWriteWitness(work, name, witness); err != nil {
			t.Fatal(err)
		}
		var loaded receiptDatabase
		err := receiptReadJSON(work, name, &loaded, "systemIdentifier", "databaseOID", "phase", "head", "origin")
		if err != nil || loaded.Head == nil || *loaded.Head != witness.Head || loaded.SystemID != witness.SystemID {
			t.Fatalf("invalid receipt input: %v", err)
		}
		if witness.Origin != nil {
			origin, err := loaded.origin()
			if err != nil || origin != *witness.Origin {
				t.Fatalf("invalid publication origin: %v", err)
			}
		} else if string(loaded.Origin) != "null" {
			t.Fatal("fresh database must expose a null publication origin")
		}
		info, err := work.Stat(name)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatal("public database witness must be readable by the stages sharing the work volume")
		}
	}
}

func TestDatabaseWriteBoundaries(t *testing.T) {
	for _, tc := range []struct {
		phase string
		fail  string
		want  []string
	}{
		{"prepare", "", []string{"begin", databaseSetOwner, databaseGrant, databaseSearchPath, databaseGooseGrant, "commit"}},
		{"seats", "", []string{"begin", databaseDrain, databaseInstallGroup, databaseInstallAcct, "commit", databaseInstallUser}},
		{"seats", databaseInstallAcct, []string{"begin", databaseDrain, databaseInstallGroup, databaseInstallAcct, "rollback"}},
		{"seats", "commit", []string{"begin", databaseDrain, databaseInstallGroup, databaseInstallAcct, "commit"}},
		{"seats", databaseInstallUser, []string{"begin", databaseDrain, databaseInstallGroup, databaseInstallAcct, "commit", databaseInstallUser}},
		{"prepare", databaseGrant, []string{"begin", databaseSetOwner, databaseGrant, "rollback"}},
	} {
		t.Run(tc.phase+"/"+tc.fail, func(t *testing.T) {
			db := &databaseTestSession{fail: tc.fail}
			err := databaseExecPhase(t.Context(), db, tc.phase)
			if (err != nil) != (tc.fail != "") || (err != nil && strings.Contains(err.Error(), "private fixture detail")) {
				t.Fatalf("unexpected publication error: %v", err)
			}
			if !slices.Equal(db.events, tc.want) {
				t.Fatalf("statement order %q, want %q", db.events, tc.want)
			}
			if len(db.transactions) != 1 || db.transactions[0].IsoLevel != pgx.ReadCommitted {
				t.Fatal("authority drain requires a read committed transaction")
			}
		})
	}
}

type databaseTestSession struct {
	events       []string
	fail         string
	transactions []pgx.TxOptions
	witnesses    []databaseWitness
	queryArgs    []any
}

func (s *databaseTestSession) BeginTx(_ context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	s.events = append(s.events, "begin")
	s.transactions = append(s.transactions, opts)
	return &databaseTestTransaction{session: s}, nil
}

func (s *databaseTestSession) Exec(_ context.Context, statement string, _ ...any) (pgconn.CommandTag, error) {
	s.events = append(s.events, statement)
	if s.fail == statement {
		return pgconn.CommandTag{}, &pgconn.PgError{Code: "42501", Message: "private fixture detail"}
	}
	return pgconn.CommandTag{}, nil
}

type databaseTestTransaction struct {
	pgx.Tx
	session *databaseTestSession
	closed  bool
}

func (tx *databaseTestTransaction) Exec(ctx context.Context, statement string, args ...any) (pgconn.CommandTag, error) {
	return tx.session.Exec(ctx, statement, args...)
}

func (tx *databaseTestTransaction) Query(_ context.Context, statement string, args ...any) (pgx.Rows, error) {
	if statement != databaseWitnessSQL {
		return nil, errors.New("unexpected SQL")
	}
	tx.session.queryArgs = args
	return &databaseTestRows{witnesses: tx.session.witnesses}, nil
}

func (tx *databaseTestTransaction) Commit(ctx context.Context) error {
	tx.closed = true
	_, err := tx.session.Exec(ctx, "commit")
	return err
}

func (tx *databaseTestTransaction) Rollback(ctx context.Context) error {
	if tx.closed {
		return pgx.ErrTxClosed
	}
	tx.closed = true
	_, err := tx.session.Exec(ctx, "rollback")
	return err
}

type databaseTestRows struct {
	pgx.Rows
	index     int
	witnesses []databaseWitness
}

func (*databaseTestRows) Close()     {}
func (*databaseTestRows) Err() error { return nil }
func (r *databaseTestRows) Next() bool {
	r.index++
	return r.index <= len(r.witnesses)
}

func (r *databaseTestRows) Scan(dest ...any) error {
	witness := r.witnesses[r.index-1]
	*dest[0].(*string), *dest[1].(*string), *dest[2].(*string) = witness.SystemID, witness.DatabaseOID, witness.Phase
	*dest[3].(*int64) = witness.Head
	if witness.Origin != nil {
		*dest[4].(**string), *dest[5].(**string), *dest[6].(**string) = &witness.Origin.Revision, &witness.Origin.Digest, &witness.Origin.Catalog
	}
	return nil
}

func TestDatabaseFixedMutualTLS(t *testing.T) {
	now := time.Now()
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "fixture CNPG CA"}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign}
	caPEM, caKey := databaseTestCertificate(t, ca, ca, nil)
	client := &x509.Certificate{Subject: pkix.Name{CommonName: databaseUser}, SerialNumber: big.NewInt(2),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	server := &x509.Certificate{DNSNames: []string{databaseHost}, SerialNumber: big.NewInt(3),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	clientPEM, clientKey := databaseTestCertificate(t, client, ca, caKey)
	serverPEM, serverKey := databaseTestCertificate(t, server, ca, caKey)

	caDir, clientDir := t.TempDir(), t.TempDir()
	caPath, certPath, keyPath := filepath.Join(caDir, "ca.crt"), filepath.Join(clientDir, "tls.crt"), filepath.Join(clientDir, "tls.key")
	for path, raw := range map[string][]byte{caPath: caPEM, certPath: clientPEM, keyPath: databaseTestKey(t, clientKey)} {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Kubernetes rotates the leaf through an in-volume symlink. Its chmod
	// policy follows the target file and never trusts an escaped symlink.
	if err := os.Rename(keyPath, filepath.Join(clientDir, "..fixture-key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..fixture-key", keyPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGSERVICEFILE", "")
	cfg, err := databaseOpenConfig(caDir, clientDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != databaseHost || cfg.Port != 5432 || cfg.Database != "kaname" || cfg.User != databaseUser ||
		cfg.Password != "" || len(cfg.Fallbacks) != 0 || cfg.RequireAuth != "none" ||
		cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != databaseHost {
		t.Fatal("unsafe PostgreSQL client profile")
	}
	serverPair, err := tls.X509KeyPair(serverPEM, databaseTestKey(t, serverKey))
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{serverPair}, ClientCAs: cfg.TLSConfig.RootCAs,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	if err := databaseTestHandshake(t, cfg.TLSConfig, serverTLS); err != nil {
		t.Fatalf("pinned mutual TLS handshake: %v", err)
	}
	wrongName := cfg.TLSConfig.Clone()
	wrongName.ServerName = "different.prt-kaname.svc"
	if err := databaseTestHandshake(t, wrongName, serverTLS); err == nil {
		t.Fatal("accepted a different server name")
	}

	t.Run("ambient service settings", func(t *testing.T) {
		t.Setenv("PGSERVICEFILE", filepath.Join(t.TempDir(), "unauthorized"))
		t.Setenv("PGSERVICE", "fixture")
		if _, err := databaseOpenConfig(caDir, clientDir); err == nil || !strings.Contains(err.Error(), "environment overrides") {
			t.Fatalf("unexpected environment result: %v", err)
		}
	})
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := databaseTLS(caDir, clientDir); err == nil {
		t.Fatal("accepted a world-readable key")
	}
	if err := os.Chmod(keyPath, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, append([]byte("unexpected prefix\n"), caPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := databaseTLS(caDir, clientDir); err == nil {
		t.Fatal("accepted an unexpected CA bundle")
	}
}

func databaseTestCertificate(t *testing.T, template, parent *x509.Certificate, issuer ed25519.PrivateKey) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if issuer == nil {
		issuer = private
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), private
}

func databaseTestKey(t *testing.T, private ed25519.PrivateKey) []byte {
	t.Helper()
	raw, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}

func databaseTestHandshake(t *testing.T, client, server *tls.Config) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	done := make(chan error, 1)
	go func() {
		done <- tls.Server(right, server).HandshakeContext(ctx)
	}()
	if err := tls.Client(left, client).HandshakeContext(ctx); err != nil {
		return err
	}
	return <-done
}
