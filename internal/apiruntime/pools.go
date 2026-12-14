// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const maxRuntimeConnections = 12

type runtimePools struct {
	ordinary *pgxpool.Pool
	heavy    *pgxpool.Pool
	reports  *pgxpool.Pool
	probes   *pgxpool.Pool
}

type runtimePool struct {
	name string
	pool **pgxpool.Pool
}

// startupSchemaError keeps the database cause available without printing it
// in the API process's startup diagnostic.
type startupSchemaError struct {
	pool  string
	cause error
}

func (e *startupSchemaError) Error() string {
	return fmt.Sprintf("verify PostgreSQL startup schema (%s pool)", e.pool)
}

func (e *startupSchemaError) Unwrap() error { return e.cause }

func (p *runtimePools) entries() [4]runtimePool {
	return [4]runtimePool{
		{"ordinary", &p.ordinary}, {"heavy", &p.heavy},
		{"reports", &p.reports}, {"probes", &p.probes},
	}
}

func openRuntimePools(ctx context.Context, config *pgxpool.Config, transition *TrustedBuildTransitionConfig, wal store.WALAuthority) (_ *runtimePools, err error) {
	total := min(config.MaxConns, maxRuntimeConnections)
	if total < 4 {
		return nil, errors.New("PostgreSQL runtime requires at least four connections for ordinary, heavy, report and probe pools")
	}
	// Reserve one diagnostic connection even when all request pools are full.
	reserved := (total - 1) / 3
	limits := [4]int32{total - 1 - 2*reserved, reserved, reserved, 1}
	pools := new(runtimePools)
	defer func() {
		if err != nil {
			pools.close()
		}
	}()
	var database runtimeDatabaseIdentity
	for i, entry := range pools.entries() {
		profile := config
		verifier := transition != nil && entry.name == "reports"
		if verifier {
			profile = transition.ReportDatabase
		}
		lane := profile.Copy()
		previous := lane.AfterConnect
		expected := database
		lane.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			if previous != nil {
				if err := previous(ctx, conn); err != nil {
					return err
				}
			}
			if err := store.CheckBarrierVerifierRole(ctx, conn, verifier); err != nil {
				return err
			}
			if verifier {
				actual, err := readRuntimeDatabaseIdentity(ctx, conn)
				if err != nil {
					return err
				}
				if actual != expected {
					return errors.New("trusted-build report login uses another PostgreSQL database")
				}
			}
			return nil
		}
		lane.MaxConns = limits[i]
		lane.MinConns = min(config.MinConns, total) * lane.MaxConns / total
		lane.MinIdleConns = min(config.MinIdleConns, total) * lane.MaxConns / total
		*entry.pool, err = store.OpenRuntimePool(ctx, lane)
		if err != nil {
			return nil, fmt.Errorf("open PostgreSQL %s pool: %w", entry.name, err)
		}
		repo, err := store.New(*entry.pool, wal)
		if err != nil {
			return nil, fmt.Errorf("configure PostgreSQL %s pool: %w", entry.name, err)
		}
		if err := repo.CheckSchema(ctx); err != nil {
			return nil, &startupSchemaError{pool: entry.name, cause: err}
		}
		if transition != nil && entry.name == "ordinary" {
			database, err = readRuntimeDatabaseIdentity(ctx, *entry.pool)
			if err != nil {
				return nil, fmt.Errorf("verify PostgreSQL database for trusted-build reports: %w", err)
			}
		}
	}
	return pools, nil
}

type runtimeDatabaseIdentity struct {
	SystemID    string
	Database    string
	DatabaseOID string
}

func readRuntimeDatabaseIdentity(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (runtimeDatabaseIdentity, error) {
	const query = `SELECT c.system_identifier::text, d.datname, d.oid::text
        FROM pg_catalog.pg_control_system() AS c
        JOIN pg_catalog.pg_database AS d ON d.datname = pg_catalog.current_database()`
	var identity runtimeDatabaseIdentity
	if err := db.QueryRow(ctx, query).Scan(&identity.SystemID, &identity.Database, &identity.DatabaseOID); err != nil {
		return runtimeDatabaseIdentity{}, errors.New("could not identify the PostgreSQL runtime database")
	}
	return identity, nil
}

func (p *runtimePools) close() {
	for _, entry := range p.entries() {
		if *entry.pool != nil {
			(*entry.pool).Close()
		}
	}
}
