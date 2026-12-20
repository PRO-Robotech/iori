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

	var valid bool
	err = tx.QueryRow(ctx, `
		SELECT current_database()='application'
		   AND current_user='iori_schema_migrator'
		   AND session_user=$1
		   AND NOT pg_is_in_recovery()
		   AND has_schema_privilege('iori_example_app','iori_example','USAGE')
		   AND NOT has_schema_privilege('iori_example_app','iori_example','CREATE')
		   AND has_table_privilege('iori_example_app','iori_example.notes','SELECT')
		   AND has_table_privilege('iori_example_app','iori_example.notes','INSERT')
		   AND NOT has_table_privilege('iori_example_app','iori_example.notes','UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		   AND NOT has_table_privilege('iori_example_app','iori_example.notes_migrations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		   AND EXISTS (SELECT FROM pg_class WHERE oid='iori_example.notes'::regclass
		       AND relkind='r' AND relowner=current_user::regrole)
		   AND EXISTS (SELECT FROM pg_index WHERE indexrelid='iori_example.notes_by_creation'::regclass
		       AND indrelid='iori_example.notes'::regclass AND indisvalid)
	`, conn.Config().User).Scan(&valid)
	if err != nil || !valid || !migrationLogin.MatchString(conn.Config().User) {
		return errors.New("notes schema or application permissions do not match migration 001")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("notes migration commit was not confirmed, retry the same version")
	}
	return nil
}
