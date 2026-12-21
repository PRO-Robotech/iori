// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"net/url"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/001_notes.sql
var notesDDL string

var migrationLogin = regexp.MustCompile(`^iori_migrate_[0-9a-f]{32}$`)

func migrationConfig() (*pgx.ConnConfig, error) {
	if bindingProvided("DATABASE_URL") || bindingProvided("APP_WRITE_TOKEN") {
		return nil, errors.New("the migration must not receive HTTP service credentials")
	}
	dsn, err := readBinding("MIGRATION_DATABASE_URL", 8<<10, true)
	if err != nil {
		return nil, err
	}
	ca, err := readBinding("MIGRATION_DATABASE_CA", 64<<10, true)
	if err != nil {
		return nil, err
	}
	invalid := errors.New("the migration needs a dedicated PostgreSQL login, the application database and a trusted TLS CA")
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil || !migrationLogin.MatchString(u.User.Username()) || u.Path != "/application" ||
		(u.RawQuery != "sslmode=verify-full" && u.RawQuery != "connect_timeout=5&sslmode=verify-full") {
		return nil, invalid
	}
	pool, err := postgresConfig(dsn, ca)
	if err != nil || pool.ConnConfig.User != u.User.Username() || pool.ConnConfig.Database != "application" || pool.ConnConfig.TLSConfig == nil {
		return nil, invalid
	}
	pool.ConnConfig.RequireAuth = "scram-sha-256"
	return pool.ConnConfig, nil
}

func runMigration(ctx context.Context) error {
	cfg, err := migrationConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return errors.New("cannot connect to the migration database over verified TLS")
	}
	defer conn.Close(ctx)
	return migrateNotes(ctx, conn)
}

func migrateNotes(ctx context.Context, conn *pgx.Conn) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return errors.New("cannot start the migration transaction")
	}
	defer tx.Rollback(ctx)
	// The platform owns the schema. SET LOCAL lasts only for this transaction.
	// Parallel or resumed Jobs must see the receipt from the previous commit.
	if _, err := tx.Exec(ctx, `
		SET LOCAL ROLE iori_schema_migrator;
		SET LOCAL search_path = pg_catalog;
		SET LOCAL lock_timeout = '10s';
		SELECT pg_catalog.pg_advisory_xact_lock(1852798053,1);
		CREATE TABLE IF NOT EXISTS iori_example.notes_migrations (
			version integer PRIMARY KEY,
			checksum bytea NOT NULL CHECK (octet_length(checksum)=32)
		)`); err != nil {
		return errors.New("cannot lock the notes schema using the migration role")
	}

	hash := sha256.Sum256([]byte(notesDDL))
	var recorded []byte
	err = tx.QueryRow(ctx, "SELECT checksum FROM iori_example.notes_migrations WHERE version = 1").Scan(&recorded)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if _, err := tx.Exec(ctx, notesDDL); err != nil {
			return errors.New("cannot apply notes migration 001")
		}
		if _, err := tx.Exec(ctx, "INSERT INTO iori_example.notes_migrations (version,checksum) VALUES (1,$1)", hash[:]); err != nil {
			return errors.New("cannot record notes migration 001")
		}
	case err != nil:
		return errors.New("cannot read the notes migration history")
	case !bytes.Equal(recorded, hash[:]):
		return errors.New("notes migration 001 differs from the recorded version")
	}

	// Check the objects and direct grants made by this migration. The platform
	// verifies the effective privileges of the runtime login.
	var valid bool
	err = tx.QueryRow(ctx, `
		SELECT current_database()='application'
		   AND current_user='iori_schema_migrator'
		   AND session_user=$1
		   AND EXISTS (
		       SELECT FROM pg_class AS notes
		       JOIN pg_index AS idx ON idx.indrelid=notes.oid
		       WHERE notes.oid='iori_example.notes'::regclass
		         AND notes.relkind='r' AND notes.relowner=current_user::regrole
		         AND idx.indexrelid='iori_example.notes_by_creation'::regclass AND idx.indisvalid
		         AND (
		             SELECT array_agg(acl.privilege_type ORDER BY acl.privilege_type)=ARRAY['INSERT','SELECT']
		                AND NOT bool_or(acl.is_grantable OR acl.grantee=0::oid)
		             FROM aclexplode(notes.relacl) AS acl
		             WHERE acl.grantor=notes.relowner AND acl.grantee IN (0::oid,'iori_example_app'::regrole::oid)
		         )
		   )
		   AND EXISTS (
		       SELECT FROM pg_class AS history
		       WHERE history.oid='iori_example.notes_migrations'::regclass
		         AND history.relkind='r' AND history.relowner=current_user::regrole
		         AND NOT EXISTS (
		             SELECT FROM aclexplode(history.relacl) AS acl
		             WHERE acl.grantor=history.relowner AND acl.grantee IN (0::oid,'iori_example_app'::regrole::oid)
		         )
		   )
	`, conn.Config().User).Scan(&valid)
	if err != nil || !valid || !migrationLogin.MatchString(conn.Config().User) {
		return errors.New("notes objects or grants do not match migration 001")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("notes migration commit was not confirmed, retry the same version")
	}
	return nil
}
