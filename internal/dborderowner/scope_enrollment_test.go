// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

//go:embed scope_enrollment_grants.sql
var scopeEnrollmentGrantsSQL string

func TestDatabaseOrderScopeEnrollmentPostgres(t *testing.T) {
	ctx := t.Context()
	fixture := newEnrollmentFixture(t)
	first := fixture.pair(enrollmentTestScope(1), 1, "first")
	other := fixture.pair(enrollmentTestScope(2), 1, "other")
	next := fixture.pair(first.Scope, 2, "next")
	proof := fixtureProof("enroll", first)
	check := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("want %v, got %v", want, err)
		}
	}
	checkSQL := func(conn *pgx.Conn, code, sql string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, sql, args...)
		var postgresError *pgconn.PgError
		if !errors.As(err, &postgresError) || postgresError.Code != code {
			t.Fatalf("expected SQLSTATE %s for %s, got %v", code, sql, err)
		}
	}
	var confirmed, drained bool
	verifiers := ScopeEnrollmentVerifiers{
		ConfirmEnvironment: func(_ context.Context, scope Scope) (time.Time, error) {
			if !confirmed || (scope != first.Scope && scope != other.Scope) {
				return time.Time{}, nil
			}
			return time.Now().Add(15 * time.Second), nil
		},
		Enroll: func(_ context.Context, pair ScopeEnrollment, evidence []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(evidence, fixtureProof("enroll", pair)) || bytes.Equal(evidence, fixtureProof("replay", pair)))
		},
		Retire: func(_ context.Context, pair ScopeEnrollment, evidence []byte) (ProofVerification, error) {
			return fixtureProofVerification(drained && bytes.Equal(evidence, fixtureProof("retire", pair)))
		},
	}
	wal := new(fixtureWAL)
	registrar, err := OpenScopeRegistrar(ctx, fixture.pool(scopeRegistrarLogin), first.Scope.InstallationID, wal, verifiers)
	check(err, nil)
	t.Cleanup(registrar.Close)
	registrarConn := fixture.connect(scopeRegistrarLogin, fixture.database)
	checkSQL(registrarConn, "42501", `SELECT * FROM iori_db_order.orders`)
	checkSQL(registrarConn, "42501", `SELECT * FROM iori_db_order.runtime_scopes`)
	checkSQL(registrarConn, "42501", `CREATE ROLE iori_enrollment_attack LOGIN`)
	unenrolled := fixture.connect(first.Writer.Name, fixture.database)
	checkSQL(unenrolled, "42501", `SELECT iori_db_order.change_scope_enrollment(false,'i','a','p','x','e',1,1,'writer',2,'reader','forged')`)
	assertEnrollmentScope(t, unenrolled, first.Scope, false)
	check(registrar.Enroll(ctx, first, proof), ErrDenied)
	confirmed = true
	check(registrar.Enroll(ctx, first, []byte("unverified native identities")), ErrDenied)
	foreignInstall := first
	foreignInstall.Scope.InstallationID = "foreign"
	check(registrar.Enroll(ctx, foreignInstall, fixtureProof("enroll", foreignInstall)), ErrDenied)
	wrongLogin := first
	wrongLogin.Reader.OID = other.Reader.OID
	check(registrar.Enroll(ctx, wrongLogin, fixtureProof("enroll", wrongLogin)), ErrDenied)
	fixture.exec(fixture.dba, `GRANT iori_db_order_metadata TO `+pgx.Identifier{first.Writer.Name}.Sanitize())
	check(registrar.Enroll(ctx, first, proof), ErrDenied)
	fixture.exec(fixture.dba, `REVOKE iori_db_order_metadata FROM `+pgx.Identifier{first.Writer.Name}.Sanitize())
	if got := fixture.rows("runtime_scopes"); got != 0 {
		t.Fatalf("denied requests left %d scope rows", got)
	}

	wal.unavailable.Store(true)
	check(registrar.Enroll(ctx, first, proof), ErrUnavailable)
	if got := fixture.rows("runtime_scopes"); got != 2 {
		t.Fatalf("lost WAL confirmation left %d rows, expected the atomic pair", got)
	}
	wal.unavailable.Store(false)
	// A provisioner restart must reread and confirm the original enrollment.
	resumed, err := OpenScopeRegistrar(ctx, fixture.pool(scopeRegistrarLogin), first.Scope.InstallationID, wal, verifiers)
	check(err, nil)
	t.Cleanup(resumed.Close)
	check(resumed.Enroll(ctx, first, fixtureProof("replay", first)), nil)
	var savedProof string
	check(fixture.dba.QueryRow(ctx, `SELECT enrollment_proof_digest FROM iori_db_order.runtime_scopes WHERE login_oid=$1`, first.Writer.OID).Scan(&savedProof), nil)
	if savedProof != digest(proof) {
		t.Fatal("replay replaced the durable enrollment proof")
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- resumed.Enroll(ctx, other, fixtureProof("enroll", other)) }()
	}
	for range 2 {
		check(<-results, nil)
	}
	if got := fixture.rows("runtime_scopes"); got != 4 {
		t.Fatalf("concurrent replay left %d rows, expected exactly two pairs", got)
	}
	conflictingPair := other
	conflictingPair.Writer = first.Writer
	check(resumed.Enroll(ctx, conflictingPair, fixtureProof("enroll", conflictingPair)), ErrConflict)
	assertEnrollmentScope(t, unenrolled, first.Scope, true)
	assertEnrollmentScope(t, unenrolled, other.Scope, false)
	check(unenrolled.Close(ctx), nil)

	writer := fixture.writer(first, wal)
	peer := fixture.writer(other, wal)
	reader, err := OpenMetadataReader(ctx, fixture.pool(first.Reader.Name), writer.config, wal)
	check(err, nil)
	t.Cleanup(reader.Close)
	if wrong, err := OpenMetadataReader(ctx, fixture.pool(first.Writer.Name), writer.config, wal); wrong != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("writer opened the metadata listener: %v", err)
	}
	if wrong, err := Open(ctx, fixture.pool(first.Reader.Name), writer.config, wal); wrong != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("reader opened the writer: %v", err)
	}
	if wrong, err := Open(ctx, fixture.pool(other.Writer.Name), writer.config, wal); wrong != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("foreign login opened the writer: %v", err)
	}
	if certificateDir := os.Getenv("IORI_SCOPE_ENROLLMENT_TLS_DIR"); certificateDir != "" {
		t.Run("CNPG group certificate authentication", func(t *testing.T) {
			wal := new(enrollmentTLSWAL)
			registrarConfig := fixture.tlsPool(scopeRegistrarLogin, scopeRegistrarLogin, certificateDir)
			secured, err := OpenScopeRegistrar(t.Context(), registrarConfig, first.Scope.InstallationID, wal, verifiers)
			if err != nil {
				t.Fatal(err)
			}
			defer secured.Close()
			if err := secured.Enroll(t.Context(), first, proof); err != nil {
				t.Fatal(err)
			}
			if tlsWriter, err := Open(t.Context(), fixture.tlsPool(first.Writer.Name, first.Writer.Name, certificateDir), writer.config, wal); err != nil {
				t.Fatal(err)
			} else {
				tlsWriter.Close()
			}
			if tlsReader, err := OpenMetadataReader(t.Context(), fixture.tlsPool(first.Reader.Name, first.Reader.Name, certificateDir), writer.config, wal); err != nil {
				t.Fatal(err)
			} else {
				tlsReader.Close()
			}
			wrong := fixture.tlsPool(first.Reader.Name, first.Writer.Name, certificateDir)
			if reader, err := OpenMetadataReader(t.Context(), wrong, writer.config, wal); reader != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("metadata role accepted a certificate for the writer: %v", err)
			}
		})
	}
	order := acceptEffectOrder(t, writer, first.Scope, "primary", 201)
	foreignOrder := acceptEffectOrder(t, peer, other.Scope, "primary", 203)
	gate, err := OpenEffectFence(ctx, writer, EffectVerifiers{
		MaxPermitLifetime: time.Minute,
		CurrentPlan:       func(_ context.Context, order EffectOrder) (EffectPlan, error) { return effectTestPlan(order), nil },
		VerifyPermit:      func(context.Context, EffectPermit, []byte) (bool, error) { return false, nil },
		VerifyOutcome: func(context.Context, EffectOutcome, []byte) (ProofVerification, error) {
			return ProofVerification{}, nil
		},
		VerifyClose: func(context.Context, EffectOrder, []byte) (ProofVerification, error) { return ProofVerification{}, nil },
	})
	check(err, nil)
	_, err = gate.FreezePlan(ctx, order)
	check(err, nil)
	_, err = gate.FindFrozenPlan(ctx, foreignOrder)
	check(err, ErrDenied)
	oldWriter := fixture.connect(first.Writer.Name, fixture.database)
	oldReader := fixture.connect(first.Reader.Name, fixture.database)
	for _, login := range []*pgx.Conn{oldWriter, oldReader} {
		var visible string
		check(login.QueryRow(ctx, `SELECT account_id FROM iori_db_order.orders`).Scan(&visible), nil)
		if visible != first.Scope.Address.AccountID {
			t.Fatal("scoped login read a foreign account")
		}
		check(login.QueryRow(ctx, `SELECT account_id FROM iori_db_order.orders WHERE account_id=$1`, other.Scope.Address.AccountID).Scan(&visible), pgx.ErrNoRows)
	}
	checkSQL(oldReader, "42501", `SELECT * FROM iori_db_order.effect_plans`)
	foreignWrite := `INSERT INTO iori_db_order.orders (` + scopeColumns + `, request_id, class, attempt_id, decision_id,
		controller_subject_id, assignment_generation, spec_revision, spec_digest, targets_digest, evidence_digest)
		SELECT $1,$2,$3,$4,$5,'foreign-write',class,$6::text::uuid,$7::text::uuid,controller_subject_id,assignment_generation,
		       spec_revision,spec_digest,targets_digest,evidence_digest FROM iori_db_order.orders`
	checkSQL(oldWriter, "42501", foreignWrite, append(scopeArgs(other.Scope), effectTestUID(205), effectTestUID(206))...)
	checkSQL(oldReader, "42501", foreignWrite, append(scopeArgs(first.Scope), effectTestUID(205), effectTestUID(206))...)
	fixture.exec(fixture.dba, `GRANT iori_db_order_runtime TO `+pgx.Identifier{first.Reader.Name}.Sanitize())
	assertEnrollmentScope(t, oldReader, first.Scope, false)
	checkSQL(oldReader, "42501", `INSERT INTO iori_db_order.orders (`+scopeColumns+`,request_id,class,attempt_id,decision_id,
		controller_subject_id,assignment_generation,spec_revision,spec_digest,targets_digest,evidence_digest)
		VALUES ($1,$2,$3,$4,$5,'wrong-privilege','postgres-small',$6::text::uuid,$7::text::uuid,'service_account:controller',1,1,$8,$8,$8)`,
		append(scopeArgs(first.Scope), effectTestUID(207), effectTestUID(208), digest([]byte("wrong privilege")))...)
	fixture.exec(fixture.dba, `REVOKE iori_db_order_runtime FROM `+pgx.Identifier{first.Reader.Name}.Sanitize())
	assertEnrollmentScope(t, oldReader, first.Scope, true)

	check(resumed.Enroll(ctx, next, fixtureProof("enroll", next)), nil)
	check(resumed.Enroll(ctx, first, proof), ErrConflict)
	rotated := fixture.writer(next, wal)
	if found, err := rotated.Find(ctx, order.Key); err != nil || found.Accepted.AttemptID != order.AttemptID {
		t.Fatalf("replacement login lost the existing order: %v", err)
	}
	check(resumed.Retire(ctx, first, fixtureProof("retire", first)), ErrDenied)
	drained = true
	check(resumed.Retire(ctx, first, fixtureProof("retire", first)), ErrUnavailable)
	for _, login := range []ScopeLogin{first.Writer, first.Reader} {
		fixture.exec(fixture.dba, `ALTER ROLE `+pgx.Identifier{login.Name}.Sanitize()+` NOLOGIN`)
	}
	check(resumed.Retire(ctx, first, fixtureProof("retire", first)), ErrUnavailable)
	check(oldWriter.Close(ctx), nil)
	check(oldReader.Close(ctx), nil)
	writer.Close()
	reader.Close()
	fixture.awaitScopeSessionsClosed(t, first)
	check(resumed.Retire(ctx, first, fixtureProof("retire", first)), nil)
	check(resumed.Retire(ctx, first, fixtureProof("retire", first)), nil)
	fixture.exec(fixture.dba, `ALTER ROLE `+pgx.Identifier{first.Writer.Name}.Sanitize()+` LOGIN`)
	assertEnrollmentScope(t, fixture.connect(first.Writer.Name, fixture.database), first.Scope, false)
	if got := fixture.rows("runtime_scope_retirements"); got != 2 {
		t.Fatalf("retirement must record the exact pair: got %d rows", got)
	}
	checkSQL(fixture.dba, "23514", `TRUNCATE iori_db_order.runtime_scope_retirements`)
	checkSQL(fixture.dba, "23514", `TRUNCATE iori_db_order.runtime_scopes, iori_db_order.runtime_scope_retirements`)

	t.Run("native role replacement cannot adopt an enrollment", func(t *testing.T) {
		name := pgx.Identifier{other.Writer.Name}.Sanitize()
		backup := pgx.Identifier{other.Writer.Name + "_previous"}.Sanitize()
		fixture.exec(fixture.dba, `ALTER ROLE `+name+` RENAME TO `+backup)
		t.Cleanup(func() { fixture.exec(fixture.dba, `ALTER ROLE `+backup+` RENAME TO `+name) })
		renamed := fixture.connect(other.Writer.Name+"_previous", fixture.database)
		assertEnrollmentScope(t, renamed, other.Scope, false)
		fixture.exec(fixture.dba, `CREATE ROLE `+name+` LOGIN IN ROLE iori_db_order_runtime,iori_db_order_effect_runtime`)
		t.Cleanup(func() { fixture.exec(fixture.dba, `DROP ROLE `+name) })
		recreated := fixture.connect(other.Writer.Name, fixture.database)
		assertEnrollmentScope(t, recreated, other.Scope, false)
		check(recreated.Close(t.Context()), nil)
		check(renamed.Close(t.Context()), nil)
	})
}

type enrollmentTLSWAL struct{ fixtureWAL }

func (*enrollmentTLSWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "127.0.0.1" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, ErrUnavailable
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "database-order-test-standby"}, nil
}

func assertEnrollmentScope(t *testing.T, conn *pgx.Conn, scope Scope, expected bool) {
	t.Helper()
	var matched bool
	if err := conn.QueryRow(t.Context(), `SELECT iori_db_order.scope_matches($1,$2,$3,$4,$5)`, scopeArgs(scope)...).Scan(&matched); err != nil || matched != expected {
		t.Fatalf("scope match for %s: got %t, want %t (%v)", conn.Config().User, matched, expected, err)
	}
}

func enrollmentTestScope(id int) Scope {
	return Scope{InstallationID: "scope-installation", Address: store.Address{
		AccountID: fmt.Sprintf("account-%d", id), ProjectID: fmt.Sprintf("project-%d", id),
		ApplicationID: fmt.Sprintf("iap-%017d", id), EnvironmentID: fmt.Sprintf("ien-%017d", id),
	}}
}

type enrollmentFixture struct {
	t        *testing.T
	socket   string
	port     string
	database string
	dba      *pgx.Conn
	logins   []string
}

func newEnrollmentFixture(t *testing.T) *enrollmentFixture {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const admin, installer = "iori_dl01_admin", "iori_scope_fixture_installer"
	port := os.Getenv("IORI_SCOPE_ENROLLMENT_PORT")
	if port == "" {
		port = "5432"
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		t.Fatal("invalid PostgreSQL fixture port")
	}
	f := &enrollmentFixture{t: t, socket: socket, port: port, database: "iori_scope_enrollment_test"}
	cluster := f.connect(admin, "postgres")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	f.exec(cluster, `CREATE DATABASE iori_scope_enrollment_test`)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(ctx, `DROP DATABASE iori_scope_enrollment_test WITH (FORCE)`); err != nil {
			t.Error(err)
		}
		for _, login := range f.logins {
			if _, err := cluster.Exec(ctx, `DROP ROLE `+pgx.Identifier{login}.Sanitize()); err != nil {
				t.Error(err)
			}
		}
	})
	f.dba = f.connect(admin, f.database)
	for _, group := range []string{"iori_db_order_runtime", "iori_db_order_metadata", "iori_db_order_effect_runtime"} {
		var exists bool
		if err := f.dba.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname=$1)`, group).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			f.exec(f.dba, `CREATE ROLE `+pgx.Identifier{group}.Sanitize()+` NOLOGIN NOINHERIT`)
		}
	}
	f.login(installer, "")
	f.login(scopeRegistrarLogin, "")
	f.exec(f.dba, `REVOKE ALL ON DATABASE iori_scope_enrollment_test FROM PUBLIC`)
	f.exec(f.dba, `GRANT CONNECT ON DATABASE iori_scope_enrollment_test TO iori_scope_fixture_installer,
		iori_db_order_scope_registrar, iori_db_order_runtime, iori_db_order_metadata`)
	f.exec(f.dba, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_scope_fixture_installer WITH GRANT OPTION`)
	f.exec(f.dba, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_runtime, iori_db_order_metadata`)
	f.exec(f.dba, `CREATE SCHEMA iori_db_order AUTHORIZATION iori_scope_fixture_installer`)
	sqlInstaller := f.connect(installer, f.database)
	for _, sql := range []string{schemaSQL, effectsSQL, scopeEnrollmentGrantsSQL} {
		f.exec(sqlInstaller, sql)
	}
	return f
}

func (f *enrollmentFixture) connect(user, database string) *pgx.Conn {
	f.t.Helper()
	conn, err := pgx.Connect(f.t.Context(), fmt.Sprintf("host=%s port=%s user=%s dbname=%s sslmode=disable", f.socket, f.port, user, database))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func (f *enrollmentFixture) exec(conn *pgx.Conn, sql string) {
	f.t.Helper()
	if _, err := conn.Exec(f.t.Context(), sql, pgx.QueryExecModeSimpleProtocol); err != nil {
		f.t.Fatal(err)
	}
}

func (f *enrollmentFixture) login(name, membership string) ScopeLogin {
	f.t.Helper()
	f.exec(f.dba, `CREATE ROLE `+pgx.Identifier{name}.Sanitize()+` LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL `+membership)
	f.logins = append(f.logins, name)
	login := ScopeLogin{Name: name}
	if err := f.dba.QueryRow(f.t.Context(), `SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1`, name).Scan(&login.OID); err != nil {
		f.t.Fatal(err)
	}
	return login
}

func (f *enrollmentFixture) pair(scope Scope, generation int64, label string) ScopeEnrollment {
	f.t.Helper()
	return ScopeEnrollment{Scope: scope, Generation: generation,
		Writer: f.login("iori_scope_writer_"+label, "IN ROLE iori_db_order_runtime,iori_db_order_effect_runtime"),
		Reader: f.login("iori_scope_reader_"+label, "IN ROLE iori_db_order_metadata")}
}

func (f *enrollmentFixture) awaitScopeSessionsClosed(t *testing.T, pair ScopeEnrollment) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var active int
		const query = `SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE usesysid IN ($1,$2)`
		if err := f.dba.QueryRow(ctx, query, pair.Writer.OID, pair.Reader.OID).Scan(&active); err != nil {
			t.Fatal(err)
		}
		if active == 0 {
			return
		}
		t.Logf("PostgreSQL still reports %d closing scope session(s)", active)
		select {
		case <-ctx.Done():
			t.Fatalf("%d scope session(s) still active after closing the clients", active)
		case <-ticker.C:
		}
	}
}

func (f *enrollmentFixture) rows(relation string) int {
	f.t.Helper()
	var count int
	if err := f.dba.QueryRow(f.t.Context(), `SELECT count(*) FROM `+pgx.Identifier{"iori_db_order", relation}.Sanitize()).Scan(&count); err != nil {
		f.t.Fatal(err)
	}
	return count
}

func (f *enrollmentFixture) pool(user string) *pgxpool.Config {
	f.t.Helper()
	config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=%s user=%s dbname=%s sslmode=disable", f.socket, f.port, user, f.database))
	if err != nil {
		f.t.Fatal(err)
	}
	return config
}

func (f *enrollmentFixture) tlsPool(user, certificate, directory string) *pgxpool.Config {
	f.t.Helper()
	config, err := pgxpool.ParseConfig(fmt.Sprintf("host=127.0.0.1 port=%s user=%s dbname=%s sslmode=verify-full sslrootcert=%s sslcert=%s sslkey=%s",
		f.port, user, f.database, filepath.Join(directory, "ca.crt"), filepath.Join(directory, certificate+".crt"), filepath.Join(directory, certificate+".key")))
	if err != nil {
		f.t.Fatal(err)
	}
	return config
}

func (f *enrollmentFixture) writer(enrollment ScopeEnrollment, wal store.WALAuthority) *Store {
	f.t.Helper()
	cfg := Config{Scope: enrollment.Scope, ClusterID: "database-infra", NamespaceUID: effectTestUID(1),
		Vault:           vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
		VaultPathPrefix: "database/data/test",
		VerifyAdmission: func(_ context.Context, admission Admission, evidence []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(evidence, fixtureProof("order", admission)))
		},
		VerifyResources: func(context.Context, ResourceAttestation, []byte) (ProofVerification, error) {
			return ProofVerification{}, nil
		},
		VerifyPublication: func(context.Context, PublicationAttestation, []byte) (ProofVerification, error) {
			return ProofVerification{}, nil
		},
	}
	owner, err := Open(f.t.Context(), f.pool(enrollment.Writer.Name), cfg, wal)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(owner.Close)
	return owner
}
