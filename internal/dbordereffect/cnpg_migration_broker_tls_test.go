// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMigrationBrokerPostgresCertOnlyAndScopedDML(t *testing.T) {
	bin := os.Getenv("IORI_CNPG_MIGRATION_TEST_PG_BIN")
	if bin == "" {
		t.Skip("set IORI_CNPG_MIGRATION_TEST_PG_BIN to PostgreSQL 18 binaries for a scratch instance")
	}
	f := newCNPGMigrationFixture(t)
	db := f.approval.Target.Database
	cfg, _, _, _ := cnpgOrderRuntimeHBAFixture(t)
	profile := cfg.Profile
	expiry := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	ca, root, signer := testMaterialRoot(t, expiry)
	profile.AccountCA.RootDERSHA256 = cnpgCertificateDigest(root)
	targets, err := CNPGMigrationOrderTargets(profile, db.Order)
	if err != nil {
		t.Fatal(err)
	}
	server, serverPEM, serverLeaf := testMaterialLeaf(t, root, signer, targets.ServerTrust.ServerDNS, expiry)
	client := migrationTestClientCertificate(t, root, signer, targets.Broker.CommonName, expiry)
	f.current.ServerLeafDERSHA256 = cnpgCertificateDigest(serverLeaf)
	observation := CNPGMigrationClientObservation{Target: targets.Broker,
		Certificate: CNPGMaterialItem{Name: targets.Broker.Name, UID: uid(61)},
		Request:     CNPGMaterialItem{Name: targets.Broker.Name + "-1", UID: uid(62)},
		Secret:      CNPGMaterialItem{Name: targets.Broker.Name, UID: uid(63)}, IssuerUID: uid(64),
		SecretWriter: profile.AccountCA.TLSSecretWriter, RootDERSHA256: profile.AccountCA.RootDERSHA256,
		LeafDERSHA256: cnpgCertificateDigest(client.Leaf), NotAfter: expiry}
	materials := CNPGMigrationMachineTLS{Profile: profile, Client: observation, ClientPair: client,
		PublicCA: ca, ServerLeafDERSHA256: f.current.ServerLeafDERSHA256}
	materials.Frozen.Broker = observation
	materials.Frozen.ServerTLSSecret = CNPGMaterialItem{Name: targets.ServerTrust.TLSSecret.Name, UID: uid(65)}
	materials.Frozen.Replication.Secret = CNPGMaterialItem{Name: targets.Replication.Name, UID: uid(66)}
	cnf, leaf, err := materials.brokerConfig(db, f.current.ServerLeafDERSHA256)
	if err != nil {
		t.Fatal(err)
	}
	changed := materials
	changed.Client.Secret.UID = uid(67)
	if _, _, err := changed.brokerConfig(db, f.current.ServerLeafDERSHA256); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("replaced machine Secret was accepted: %v", err)
	}
	other := migrationTestClientCertificate(t, root, signer, targets.Replication.CommonName, expiry)
	changed = materials
	changed.ClientPair, changed.Client.LeafDERSHA256 = other, cnpgCertificateDigest(other.Leaf)
	if _, _, err := changed.brokerConfig(db, f.current.ServerLeafDERSHA256); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("replication identity was accepted by the broker: %v", err)
	}

	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	key, err := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, program string, args ...string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, filepath.Join(bin, program), args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", program, err, out)
		}
	}
	run(t.Context(), "initdb", "-D", data, "-U", "postgres", "--locale=C", "--encoding=UTF8", "--auth-local=trust", "--auth-host=reject", "--no-instructions")
	for name, body := range map[string][]byte{
		"root.crt": ca, "server.crt": serverPEM, "server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		"data/pg_hba.conf": []byte("local all postgres trust\nhostssl application iori_migration_broker all cert map=iori_migration_broker\n" +
			"hostssl application +iori_schema_migrator,iori_example_app all scram-sha-256\nhost all all all reject\n"),
		"data/pg_ident.conf": []byte("iori_migration_broker " + targets.Broker.CommonName + " iori_migration_broker\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	t.Cleanup(func() {
		if _, err := os.Stat(filepath.Join(data, "postmaster.pid")); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			run(ctx, "pg_ctl", "-D", data, "-m", "immediate", "-w", "stop")
		}
	})
	options := "-h 127.0.0.1 -p " + fmt.Sprint(port) + " -k " + dir + " -c ssl=on -c ssl_ca_file=" + filepath.Join(dir, "root.crt") +
		" -c ssl_cert_file=" + filepath.Join(dir, "server.crt") + " -c ssl_key_file=" + filepath.Join(dir, "server.key")
	run(t.Context(), "pg_ctl", "-D", data, "-l", filepath.Join(dir, "postgres.log"), "-w", "-t", "20", "-o", options, "start")

	socket, err := pgx.ParseConfig("sslmode=disable target_session_attrs=any")
	if err != nil {
		t.Fatal(err)
	}
	socket.Host, socket.Port, socket.User, socket.Database = dir, uint16(port), "postgres", "postgres"
	connect := func(config *pgx.ConnConfig) *pgx.Conn {
		t.Helper()
		conn, err := pgx.ConnectConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeCNPGMigrationBroker(context.Background(), conn) })
		return conn
	}
	admin := connect(socket)
	sql := func(conn *pgx.Conn, query string) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	// CNPG applies this native initdb restriction before application SQL.
	sql(admin, "REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC")
	sql(admin, "CREATE ROLE bootstrap_owner LOGIN")
	sql(admin, "CREATE DATABASE application OWNER bootstrap_owner")
	socket.Database = "application"
	admin = connect(socket)
	sql(admin, CNPGMigrationBootstrapSQL())
	sql(admin, "CREATE ROLE iori_example_app LOGIN PASSWORD 'fixture-runtime-password'")
	sql(admin, "GRANT CONNECT ON DATABASE application TO iori_example_app")
	sql(admin, "GRANT USAGE ON SCHEMA iori_example TO iori_example_app")
	localRoute := func(c *pgx.ConnConfig) {
		c.Port = uint16(port)
		c.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
	}
	localRoute(cnf)
	broker := connect(cnf)
	if err := verifyCNPGMigrationBrokerSession(t.Context(), broker, leaf); err != nil {
		t.Fatalf("machine connection did not confirm the exact certificate and guards: %v", err)
	}
	without := cnf.Copy()
	without.TLSConfig.Certificates = nil
	foreign := cnf.Copy()
	foreign.TLSConfig.Certificates = []tls.Certificate{other}
	otherDB := cnf.Copy()
	otherDB.Database = "postgres"
	for _, denied := range []*pgx.ConnConfig{without, foreign, otherDB} {
		if conn, err := pgx.ConnectConfig(t.Context(), denied); err == nil {
			conn.Close(t.Context())
			t.Fatal("broker accepted without the order-specific certificate and database")
		}
	}

	plan, err := f.verifier.Verify(t.Context(), f.approval, f.sign(t, f.approval))
	if err != nil {
		t.Fatal(err)
	}
	password := strings.Repeat("A", 43)
	var oid uint32
	err = broker.QueryRow(t.Context(), "SELECT iori_migration.issue($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid,$6,$7)",
		plan.Approval().DecisionID, plan.Login(), plan.Digest(), uid(68), uid(69), plan.Approval().ExpiresAt, password).Scan(&oid)
	if err != nil || oid == 0 {
		t.Fatalf("cert-authenticated broker could not issue the exact role: %v", err)
	}
	endpoint := url.URL{Scheme: "postgresql", Host: net.JoinHostPort(cnf.Host, "5432"), User: url.UserPassword(plan.Login(), password),
		Path: "/application", RawQuery: "connect_timeout=5&sslmode=verify-full"}
	migrator, err := plan.postgresConfig(CNPGMigrationSQLProbe{DSN: endpoint.String(), TLS: cnf.TLSConfig})
	if err != nil {
		t.Fatal(err)
	}
	localRoute(migrator)
	worker := connect(migrator)
	if got, err := plan.readSQLContract(t.Context(), worker); err != nil || got.LoginOID != oid {
		t.Fatalf("migration login contract was not installed: %+v, %v", got, err)
	}
	sql(worker, "BEGIN; SET LOCAL ROLE iori_schema_migrator; CREATE TABLE iori_example.fixture (id integer PRIMARY KEY); GRANT SELECT, INSERT ON iori_example.fixture TO iori_example_app; COMMIT")
	runtime := migrator.Copy()
	runtime.User, runtime.Password = "iori_example_app", "fixture-runtime-password"
	reader := connect(runtime)
	var runtimeIdentity CNPGMaterialSQLIdentity
	if err := readCNPGPostgresIdentity(t.Context(), reader, cnpgApplicationDB, cnpgRuntimeUser,
		cnpgMigrationDatabaseOwner, &runtimeIdentity); err != nil {
		t.Fatalf("runtime on the V3 database did not confirm the native ACL: %v", err)
	}
	if err := readCNPGPostgresIdentity(t.Context(), reader, cnpgApplicationDB, cnpgRuntimeUser,
		cnpgMigrationUser, &runtimeIdentity); !errors.Is(err, ErrUnresolvedCNPGMaterial) {
		t.Fatalf("V3 database was accepted by a legacy runtime profile: %v", err)
	}
	sql(reader, "INSERT INTO iori_example.fixture VALUES (17)")
	var value int
	if err := reader.QueryRow(t.Context(), "SELECT id FROM iori_example.fixture").Scan(&value); err != nil || value != 17 {
		t.Fatalf("runtime could not read its own DML: %d, %v", value, err)
	}
	if _, err := reader.Exec(t.Context(), "CREATE TABLE iori_example.outside_runtime (id integer)"); err == nil {
		t.Fatal("runtime obtained schema CREATE after the migration")
	}
	sql(admin, "ALTER EVENT TRIGGER iori_migration_role_ceiling DISABLE")
	if err := verifyCNPGMigrationBrokerSession(t.Context(), broker, leaf); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("disabled PostgreSQL guard was accepted: %v", err)
	}
}

func migrationTestClientCertificate(t *testing.T, root *x509.Certificate, signer *ecdsa.PrivateKey, name string, expiry time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: name},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: expiry}
	der, err := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}
