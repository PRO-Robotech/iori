// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func metadataProductConfig(scope Scope) Config {
	return Config{
		Scope: scope, ClusterID: "database", NamespaceUID: "00000000-0000-4000-8000-000000000001",
		Vault:           vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
		VaultPathPrefix: "database/data/account/staging",
	}
}

func TestNewMetadataReaderConnectsOnlyOnAuthorizedRead(t *testing.T) {
	db, err := pgxpool.ParseConfig("host=localhost user=metadata sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	db.MinConns, db.MinIdleConns = 1, 1
	var attempts atomic.Int64
	db.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		attempts.Add(1)
		return errors.New("PostgreSQL is unavailable")
	}

	cfg := metadataProductConfig(enrollmentTestScope(1))
	reader, err := NewMetadataReader(t.Context(), db, cfg, new(fixtureWAL))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	pool := reader.store.pool.Config()
	if pool.MinConns != 0 || pool.MinIdleConns != 0 || attempts.Load() != 0 {
		t.Fatal("constructing the product reader opened a connection")
	}
	foreign := enrollmentTestScope(2)
	if _, err := reader.store.FindBinding(t.Context(), foreign, "missing", "initial"); !errors.Is(err, ErrDenied) || attempts.Load() != 0 {
		t.Fatalf("foreign selector reached PostgreSQL: %v", err)
	}
	if _, err := reader.store.FindBinding(t.Context(), cfg.Scope, "missing", "initial"); !errors.Is(err, ErrUnavailable) || attempts.Load() != 1 {
		t.Fatalf("first authorized read did not detect PostgreSQL failure: %v (attempts %d)", err, attempts.Load())
	}
}

func TestProductMetadataReaderChecksLiveScopeAndRLSPostgres(t *testing.T) {
	ctx := t.Context()
	fixture := newEnrollmentFixture(t)
	cfg := metadataProductConfig(enrollmentTestScope(1))
	pair := fixture.pair(cfg.Scope, 1, "product")
	proof := digest([]byte("reader enrollment"))
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := fixture.dba.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const enroll = `INSERT INTO iori_db_order.runtime_scopes
		(login_oid, login_name, ` + scopeColumns + `, enrollment_generation, login_kind, enrollment_proof_digest)
		VALUES ($6,$7,$1,$2,$3,$4,$5,1,$8,$9)`
	exec(enroll, append(scopeArgs(cfg.Scope), pair.Reader.OID, pair.Reader.Name, "reader", proof)...)
	exec(enroll, append(scopeArgs(cfg.Scope), pair.Writer.OID, pair.Writer.Name, "writer", proof)...)
	wal := new(fixtureWAL)
	open := func(db *pgxpool.Config, cfg Config) *MetadataReader {
		t.Helper()
		db.MaxConns = 1
		reader, err := NewMetadataReader(ctx, db, cfg, wal)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(reader.Close)
		return reader
	}
	read := func(reader *MetadataReader, want error) {
		t.Helper()
		_, err := reader.store.FindBinding(ctx, reader.store.config.Scope, "missing", "initial")
		if !errors.Is(err, want) {
			t.Fatalf("read returned %v, want %v", err, want)
		}
	}

	// The automated reader never executes the controller's catalog audit,
	// even on its first connection.
	exec(`REVOKE EXECUTE ON FUNCTION iori_db_order.authorize_scope(text,text,text,text,text,boolean) FROM iori_db_order_metadata`)
	reader := open(fixture.pool(pair.Reader.Name), cfg)
	read(reader, ErrNotFound)

	wal.unavailable.Store(true)
	read(reader, ErrUnavailable)
	wal.unavailable.Store(false)

	writer := pgx.Identifier{pair.Writer.Name}.Sanitize()
	exec(`GRANT iori_db_order_metadata TO ` + writer)
	read(open(fixture.pool(pair.Writer.Name), cfg), ErrUnavailable)
	exec(`REVOKE iori_db_order_metadata FROM ` + writer)

	foreign := cfg
	foreign.Scope = enrollmentTestScope(2)
	read(open(fixture.pool(pair.Reader.Name), foreign), ErrUnavailable)
	substitute := fixture.pool(pair.Reader.Name)
	substitute.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET ROLE iori_db_order_metadata`)
		return err
	}
	read(open(substitute, cfg), ErrUnavailable)

	exec(`ALTER TABLE iori_db_order.resources NO FORCE ROW LEVEL SECURITY`)
	read(reader, ErrUnavailable)
	exec(`ALTER TABLE iori_db_order.resources FORCE ROW LEVEL SECURITY`)
	for _, table := range []string{"orders", "resources", "publications"} {
		exec(`REVOKE SELECT ON iori_db_order.` + table + ` FROM iori_db_order_metadata`)
		read(reader, ErrUnavailable)
		if err := reader.ConfirmReadiness(ctx); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("an offer could use a reader without SELECT on %s: %v", table, err)
		}
		exec(`GRANT SELECT ON iori_db_order.` + table + ` TO iori_db_order_metadata`)
		if err := reader.ConfirmReadiness(ctx); err != nil {
			t.Fatalf("reader grant on %s did not recover: %v", table, err)
		}
	}

	login := pgx.Identifier{pair.Reader.Name}.Sanitize()
	exec(`GRANT SELECT (proof_digest) ON iori_db_order.effect_closures TO ` + login)
	read(reader, ErrUnavailable)
	exec(`REVOKE SELECT (proof_digest) ON iori_db_order.effect_closures FROM ` + login)
	read(reader, ErrNotFound)
	exec(`GRANT UPDATE (class) ON iori_db_order.orders TO ` + login)
	read(reader, ErrUnavailable)
	exec(`REVOKE UPDATE (class) ON iori_db_order.orders FROM ` + login)
	exec(`GRANT DELETE ON iori_db_order.publications TO ` + login)
	read(reader, ErrUnavailable)
	exec(`REVOKE DELETE ON iori_db_order.publications FROM ` + login)
	exec(`REVOKE iori_db_order_metadata FROM ` + login)
	read(reader, ErrUnavailable)
	exec(`GRANT iori_db_order_metadata TO ` + login)
	read(reader, ErrNotFound)

	reader.Close()
	exec(`DROP ROLE ` + login)
	exec(`CREATE ROLE ` + login + ` LOGIN IN ROLE iori_db_order_metadata`)
	read(open(fixture.pool(pair.Reader.Name), cfg), ErrUnavailable)
}

func TestProductMetadataReaderKeepsLegacyAuthorizationPostgres(t *testing.T) {
	ctx := t.Context()
	fixture := newEnrollmentFixture(t)
	cfg := metadataProductConfig(enrollmentTestScope(1))
	login := fixture.login("iori_scope_legacy_metadata", "IN ROLE iori_db_order_metadata")
	if _, err := fixture.dba.Exec(ctx, `INSERT INTO iori_db_order.runtime_scopes
		(login_oid, login_name, `+scopeColumns+`) VALUES ($6,$7,$1,$2,$3,$4,$5)`,
		append(scopeArgs(cfg.Scope), login.OID, login.Name)...); err != nil {
		t.Fatal(err)
	}
	fixture.exec(fixture.dba, `REVOKE EXECUTE ON FUNCTION iori_db_order.authorize_scope(text,text,text,text,text,boolean) FROM iori_db_order_metadata`)
	reader, err := NewMetadataReader(ctx, fixture.pool(login.Name), cfg, new(fixtureWAL))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	if _, err := reader.store.FindBinding(ctx, cfg.Scope, "missing", "initial"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy reader cannot read its enrolled scope: %v", err)
	}
	fixture.exec(fixture.dba, `GRANT iori_db_order_runtime TO `+pgx.Identifier{login.Name}.Sanitize())
	if _, err := reader.store.FindBinding(ctx, cfg.Scope, "missing", "initial"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("legacy reader retained access after receiving writer membership: %v", err)
	}
}
