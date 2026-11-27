package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/20261128010000_dl01.sql
var dl01SQL string

const (
	dl01Version   int64 = 20261128010000
	migrationLock int64 = 0x694f52494d494752
)

// Migrate applies the embedded DL01 schema atomically with an administrative connection.
func Migrate(ctx context.Context, db *pgxpool.Pool) error {
	return runMigration(ctx, db, false)
}

// Rollback removes the DL01 schema and its data. Shared NOLOGIN group roles are
// retained because they can be in use by another database in the same cluster.
func Rollback(ctx context.Context, db *pgxpool.Pool) error {
	return runMigration(ctx, db, true)
}

func runMigration(ctx context.Context, db *pgxpool.Pool, rollback bool) error {
	up, down, ok := strings.Cut(dl01SQL, "-- +goose Down\n")
	if !ok {
		return errors.New("DL01 migration has no down section")
	}
	checksum := sha256.Sum256([]byte(dl01SQL))
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1)`, migrationLock); err != nil {
		return fmt.Errorf("lock schema migration: %w", err)
	}
	applied, err := migrationApplied(ctx, tx, checksum[:])
	if err != nil {
		return err
	}
	switch {
	case !applied && !rollback:
		if _, err := tx.Exec(ctx, up); err != nil {
			return fmt.Errorf("apply DL01 migration: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO iori.schema_migrations (version, checksum) VALUES ($1, $2)`, dl01Version, checksum[:]); err != nil {
			return fmt.Errorf("record DL01 migration: %w", err)
		}
	case applied && rollback:
		if _, err := tx.Exec(ctx, down); err != nil {
			return fmt.Errorf("roll back DL01 migration: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit schema migration: %w", err)
	}
	return nil
}

func migrationApplied(ctx context.Context, tx pgx.Tx, checksum []byte) (bool, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('iori.schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return false, fmt.Errorf("inspect schema version: %w", err)
	}
	if !exists {
		return false, nil
	}
	var stored []byte
	if err := tx.QueryRow(ctx, `SELECT checksum FROM iori.schema_migrations WHERE version = $1`, dl01Version).Scan(&stored); err != nil {
		return false, fmt.Errorf("read applied DL01 migration: %w", err)
	}
	if !bytes.Equal(stored, checksum) {
		return false, errors.New("applied DL01 migration checksum differs")
	}
	return true, nil
}
