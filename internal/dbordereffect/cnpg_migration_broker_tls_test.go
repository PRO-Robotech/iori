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
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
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
	profile.MigrationBootstrap = true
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
	other := migrationTestClientCertificate(t, root, signer, targets.Replication.CommonName, expiry)
	materials.Frozen = testCNPGMigrationNativeObservation(t, profile, db.Order,
		CNPGMaterialItem{Name: targets.ServerTrust.TLSSecret.Name, UID: uid(65)}, expiry)
	materials.Frozen.Broker = observation
	materials.Frozen.Replication.LeafDERSHA256 = cnpgCertificateDigest(other.Leaf)
	cnf, leaf, err := materials.brokerConfig(db, f.current.ServerLeafDERSHA256)
	if err != nil {
		t.Fatal(err)
	}
	changed := materials
	changed.Client.Secret.UID = uid(67)
	if _, _, err := changed.brokerConfig(db, f.current.ServerLeafDERSHA256); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("replaced machine Secret was accepted: %v", err)
	}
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
	objects, err := DraftCNPGMigrationNativeObjects(profile, db.Order, materials.Frozen)
	if err != nil {
		t.Fatal(err)
	}
	spec := jsonObject(objects[cnpgClusterIndex].Object)["spec"].(map[string]any)
	postgres := spec["postgresql"].(map[string]any)
	hba := "local all postgres trust\n" +
		"hostssl postgres streaming_replica all cert map=cnpg_streaming_replica\n" +
		"hostssl replication streaming_replica all cert map=cnpg_streaming_replica\n" +
		"hostssl all cnpg_pooler_pgbouncer all cert map=cnpg_pooler_pgbouncer\n"
	for _, line := range postgres["pg_hba"].([]any) {
		hba += line.(string) + "\n"
	}
	hba += "host all all all scram-sha-256\n"
	ident := "cnpg_streaming_replica streaming_replica streaming_replica\n"
	for _, line := range postgres["pg_ident"].([]any) {
		ident += line.(string) + "\n"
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
		"data/pg_hba.conf": []byte(hba), "data/pg_ident.conf": []byte(ident),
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

	job := &f.approval.Target.Job
	job.Key.Address.EnvironmentID = "ien-00000000000000002"
	job.Gate.Scope.Address = job.Key.Address
	f.current.Target = f.approval.Target
	now := time.Now().UTC().Truncate(time.Second)
	f.approval.IssuedAt, f.approval.ExpiresAt = now.Add(-time.Second), now.Add(6*time.Second)
	pod := CNPGMigrationPod{Name: "migration-pod", UID: uid(69)}
	witness := CNPGMigrationJobWitness{Pod: pod, ServiceAccountUID: uid(51), PodAuditID: uid(52),
		ImageDigest: job.ImageDigest, AdmittedTemplateDigest: domainDigest("fixture", []byte("template")), ValidUntil: f.approval.ExpiresAt,
		Run: jobledger.ActiveRunQuery{Key: job.Key, Gate: job.Gate, DefinitionDigest: job.DefinitionDigest,
			ChangeDigest: domainDigest("fixture", []byte("change")), JobUID: uid(68),
			Slot: jobledger.Slot{ClusterID: db.Namespace.ClusterID, Namespace: job.Key.Address.AccountID,
				NamespaceUID: uid(53), Name: jobledger.JobName(job.Key)}}}
	var jobReads int
	migrationBroker, err := NewCNPGMigrationBroker(f.verifier,
		func(context.Context, jobledger.Key, CNPGMigrationPod) (CNPGMigrationJobWitness, error) {
			jobReads++
			return witness, nil
		},
		func(_ context.Context, requested CNPGMigrationDatabase) (CNPGMigrationMachineTLS, error) {
			if requested != db {
				return CNPGMigrationMachineTLS{}, dborderowner.ErrDenied
			}
			return materials, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	var duringConnect func()
	migrationBroker.connect = func(ctx context.Context, config *pgx.ConnConfig) (*pgx.Conn, error) {
		if config.Host != targets.ServerTrust.ServerDNS || config.Port != 5432 {
			return nil, dborderowner.ErrDenied
		}
		if duringConnect != nil {
			duringConnect()
		}
		local := config.Copy()
		localRoute(local)
		return pgx.ConnectConfig(ctx, local)
	}
	signature := f.sign(t, f.approval)
	lease, err := migrationBroker.Prepare(t.Context(), f.approval, signature, pod)
	if err != nil {
		t.Fatal(err)
	}
	password := []byte(strings.Repeat("A", 43))
	defer clear(password)
	reserved := CNPGMigrationLeaseRecord{Phase: CNPGMigrationReserved, Version: 1, Request: CNPGMigrationLeaseRequest{
		Key: lease, Job: job.Key, ExpiresAt: f.approval.ExpiresAt,
	}}
	current := reserved
	walAvailable := true
	var stagedReads int
	authority, err := NewCNPGMigrationBrokerExecution(migrationBroker, func(_ context.Context, request CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
		if !walAvailable {
			return CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
		}
		if request != current.Request {
			return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
		}
		return current, nil
	}, func(_ context.Context, record CNPGMigrationLeaseRecord) ([]byte, error) {
		if record != current || record.Request != reserved.Request {
			t.Fatal("broker requested another staged password")
		}
		stagedReads++
		return append([]byte(nil), password...), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt := CNPGMigrationApprovalReceipt{Approval: f.approval, Signature: signature}
	walAvailable = false
	if result, err := authority.Issue(t.Context(), reserved, receipt, pod); !errors.Is(err, dborderowner.ErrUnavailable) || result.LoginOID != 0 {
		t.Fatalf("broker used an uncertain WAL lease: %v", err)
	}
	walAvailable = true
	if result, err := authority.Issue(t.Context(), reserved, receipt, CNPGMigrationPod{Name: pod.Name, UID: uid(71)}); !errors.Is(err, dborderowner.ErrDenied) || result.LoginOID != 0 {
		t.Fatalf("broker used a replaced Pod: %v", err)
	}
	if stagedReads != 0 {
		t.Fatal("unconfirmed lease reached OpenBao")
	}
	duringConnect = func() { current.Phase, current.Version = CNPGMigrationClosing, reserved.Version+1 }
	if result, err := authority.Issue(t.Context(), reserved, receipt, pod); !errors.Is(err, dborderowner.ErrDenied) || result.LoginOID != 0 {
		t.Fatalf("broker authorized SQL after close during connection: %v", err)
	}
	var exists bool
	if err := admin.QueryRow(t.Context(), "SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1)", lease.Login).Scan(&exists); err != nil || exists {
		t.Fatal("a fenced broker created an SQL login")
	}
	duringConnect, current = nil, reserved
	identity, err := authority.Issue(t.Context(), reserved, receipt, pod)
	if err != nil || identity.LoginOID == 0 || !identity.ValidUntil.Equal(f.approval.ExpiresAt) {
		t.Fatalf("certificate-authenticated holder could not issue the exact role: %v", err)
	}
	current.Phase, current.Version, current.LoginOID = CNPGMigrationIssued, reserved.Version+1, identity.LoginOID
	if retry, err := authority.Issue(t.Context(), current, receipt, pod); err != nil || retry != identity {
		t.Fatalf("already applied tenant issue did not read back the same SQL identity: %v", err)
	}
	endpoint := url.URL{Scheme: "postgresql", User: url.UserPassword(lease.Login, string(password)),
		Host: net.JoinHostPort(targets.ServerTrust.ServerDNS, "5432"), Path: "/" + cnpgApplicationDB,
		RawQuery: "connect_timeout=5&sslmode=verify-full"}
	plan, err := f.verifier.Verify(t.Context(), f.approval, signature)
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := plan.postgresConfig(CNPGMigrationSQLProbe{DSN: endpoint.String(), TLS: cnf.TLSConfig})
	if err != nil {
		t.Fatal(err)
	}
	localRoute(migrator)
	worker := connect(migrator)
	ddl, err := os.ReadFile("../../examples/config-secret-postgres/migrations/001_notes.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql(worker, "BEGIN; SET LOCAL ROLE iori_schema_migrator;\n"+string(ddl)+"\nCOMMIT;")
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
	sql(reader, "INSERT INTO iori_example.notes (id,body) VALUES (repeat('A',26),'first note')")
	var value string
	if err := reader.QueryRow(t.Context(), "SELECT body FROM iori_example.notes").Scan(&value); err != nil || value != "first note" {
		t.Fatalf("runtime could not read its own DML: %v", err)
	}
	for _, denied := range []string{"CREATE TABLE iori_example.outside_runtime (id integer)", "SET ROLE iori_schema_migrator",
		"UPDATE iori_example.notes SET body = 'unexpected'", "DELETE FROM iori_example.notes"} {
		var detail *pgconn.PgError
		if _, err := reader.Exec(t.Context(), denied); !errors.As(err, &detail) || detail.Code != "42501" {
			t.Fatalf("runtime lacked an exact privilege denial for %q", denied)
		}
	}
	sql(worker, "SET ROLE iori_schema_migrator")
	timer := time.NewTimer(time.Until(identity.ValidUntil) + 20*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal("timed out waiting for the broker's PostgreSQL password expiry")
	}
	if expired, err := pgx.ConnectConfig(t.Context(), migrator); err == nil {
		expired.Close(t.Context())
		t.Fatal("expired migration login authenticated again")
	} else {
		var detail *pgconn.PgError
		if !errors.As(err, &detail) || detail.Code != "28P01" {
			t.Fatalf("expected PostgreSQL to reject the expired password: %v", err)
		}
	}
	current.Phase, current.Version = CNPGMigrationClosing, current.Version+1
	previousStage, previousJob := stagedReads, jobReads
	for range 2 {
		if err := authority.Drain(t.Context(), current); err != nil {
			t.Fatalf("broker could not retire the expired login: %v", err)
		}
	}
	if stagedReads != previousStage || jobReads != previousJob {
		t.Fatal("retirement of a confirmed Closing lease required the password or active Job")
	}
	if _, err := worker.Exec(t.Context(), "SELECT 1"); err == nil {
		t.Fatal("an existing session retained SET ROLE after the broker drained it")
	}
	var owner string
	if err := admin.QueryRow(t.Context(), "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='iori_example.notes'::regclass").Scan(&owner); err != nil || owner != cnpgMigrationDDLRole {
		t.Fatal("retirement lost the Notes table's stable NOLOGIN owner")
	}
	sql(reader, "INSERT INTO iori_example.notes (id,body) VALUES (repeat('B',26),'after retirement')")
	var count int
	if err := connect(runtime).QueryRow(t.Context(), "SELECT count(*) FROM iori_example.notes").Scan(&count); err != nil || count != 2 {
		t.Fatal("runtime access did not survive migration retirement and reconnection")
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
