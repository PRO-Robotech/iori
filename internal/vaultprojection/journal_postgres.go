// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const errOpenPostgresJournal projectionUnavailableError = "open Vault projection SQL journal: unavailable"

// OpenPostgresJournal verifies each connection to the dedicated journal schema.
// The deployment installs the schema and grants before startup.
func OpenPostgresJournal(ctx context.Context, configuration *pgxpool.Config, authority store.WALAuthority) (*PostgresJournal, error) {
	var writer writerIdentity
	var once sync.Once
	reader, err := openJournal(ctx, configuration, authority, func(ctx context.Context, conn store.QueryRower) error {
		db, login, err := store.ObserveProjectionWriterGrants(ctx, conn)
		if err != nil {
			return err
		}
		current := writerIdentity{DatabaseOID: db, LoginOID: login}
		once.Do(func() { writer = current })
		if writer != current {
			return ErrProjectionUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, errOpenPostgresJournal
	}
	return &PostgresJournal{postgresJournalReader: reader, writer: writer}, nil
}

// OpenPostgresReader connects as the independent read-only proof service.
func OpenPostgresReader(ctx context.Context, configuration *pgxpool.Config, authority store.WALAuthority) (*PostgresReader, error) {
	if configuration == nil || configuration.ConnConfig == nil || configuration.ConnConfig.User != store.ContractProjectionReader.Login() {
		return nil, ErrProjectionUnavailable
	}
	scoped, err := store.RequireDatabaseContract(authority, store.ContractProjectionReader)
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	reader, err := openJournal(ctx, configuration, scoped, func(ctx context.Context, conn store.QueryRower) error {
		if store.AuthenticateJournalSession(ctx, conn, store.ContractProjectionReader) != nil {
			return ErrProjectionUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &PostgresReader{reader}, nil
}

// WatchHumanWakeups uses an admitted writer connection only for scheduling.
// It never trusts a notification as evidence about a candidate or policy.
func (j *PostgresJournal) WatchHumanWakeups(ctx context.Context, wakeups chan<- struct{}) error {
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pooled, err := j.pool.Acquire(startup)
	if err != nil {
		return err
	}
	conn := pooled.Hijack()
	defer func() {
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		_ = conn.Close(closeCtx)
	}()
	if _, err := conn.Exec(startup, "LISTEN "+store.VaultHumanProjectionWakeupChannel); err != nil {
		return err
	}
	cancel()
	wake := func() {
		select {
		case wakeups <- struct{}{}:
		default:
		}
	}
	// A reconciliation after LISTEN covers commits missed during startup or reconnect.
	wake()
	for ctx.Err() == nil {
		notice, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		if notice.Channel == store.VaultHumanProjectionWakeupChannel && notice.Payload == "" {
			wake()
		}
	}
	return ctx.Err()
}

func openJournal(ctx context.Context, configuration *pgxpool.Config, authority store.WALAuthority,
	admit func(context.Context, store.QueryRower) error) (postgresJournalReader, error) {
	if configuration == nil || authority == nil {
		return postgresJournalReader{}, ErrProjectionUnavailable
	}
	config := configuration.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validateConnect := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return err
		}
		if validateConnect != nil {
			return validateConnect(ctx, conn)
		}
		return nil
	}
	afterConnect := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if afterConnect != nil {
			if err := afterConnect(ctx, conn); err != nil {
				return err
			}
		}
		return admit(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return postgresJournalReader{}, ErrProjectionUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return postgresJournalReader{}, ErrProjectionUnavailable
	}
	return postgresJournalReader{pool: pool, authority: authority}, nil
}
