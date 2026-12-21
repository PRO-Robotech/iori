// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// WALReadiness only reads the WAL controller's published observation. It
// cannot authorize a transaction or trigger a fresh infrastructure probe.
type WALReadiness interface {
	ReadWALReadiness(context.Context, WALBoundary) (primary, durability error)
}

// CheckReadiness releases its reserved SQL connection before reading the
// controller publication. A grant for another database, login or migration
// prefix cannot make the API ready. No transaction is opened or approved.
func (s *Store) CheckReadiness(ctx context.Context, reportProbe *pgxpool.Pool) (database, durability error) {
	if ctx == nil || s == nil || s.pool == nil || ctx.Err() != nil {
		return ErrWALSampleIneligible, nil
	}
	scoped, ok := s.authority.(databaseContractAuthority)
	if !ok || scoped.contract != ContractAPIRuntime || (scoped.reports == nil) != (reportProbe == nil) {
		return ErrWALAuthorityUnavailable, nil
	}
	session, err := sampleReadSession(ctx, s.pool, scoped.contract)
	if err != nil {
		return fmt.Errorf("sample PostgreSQL readiness: %w", err), nil
	}
	if reportProbe != nil {
		report, err := sampleReadSession(ctx, reportProbe, ContractAPIReport)
		if err != nil {
			return fmt.Errorf("sample PostgreSQL report readiness: %w", err), nil
		}
		if report.Primary != session.Primary || report.databaseOID != session.databaseOID || report.loginOID == session.loginOID {
			return ErrWALSampleIneligible, nil
		}
		verifier := databaseContractAuthority{source: scoped.source, contract: ContractAPIReport}
		if err := verifier.readGrant(WithReadinessProbe(ctx), report); err != nil {
			return err, nil
		}
	}
	bound, err := scoped.bind(session)
	if err != nil {
		return err, nil
	}
	return publishedWALReadiness(ctx, bound, session.WALBoundary)
}

// CheckWALReadiness samples the directory's own connection without opening a
// synthetic protected transaction. It never returns a reusable approval.
func CheckWALReadiness(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority) (database, durability error) {
	if ctx == nil || pool == nil || ctx.Err() != nil {
		return ErrWALSampleIneligible, nil
	}
	session, err := sampleReadSession(ctx, pool, "")
	if err != nil {
		return err, nil
	}
	return publishedWALReadiness(ctx, authority, session.WALBoundary)
}

// sampleReadSession identifies the serving connection and its WAL position.
// The WAL controller supplies the durability configuration for read checks.
func sampleReadSession(ctx context.Context, db QueryRower, contract DatabaseContract) (databaseSession, error) {
	if contract != "" && contract != ContractAPIRuntime && contract != ContractAPIReport {
		return databaseSession{}, ErrWALSampleIneligible
	}
	const projection = `WITH sample AS MATERIALIZED (
		SELECT pg_catalog.pg_current_wal_insert_lsn() AS lsn
	)
	SELECT pg_catalog.current_setting('cluster_name'), c.system_identifier::pg_catalog.text,
		pg_catalog.left(pg_catalog.pg_walfile_name(s.lsn), 8),
		COALESCE(pg_catalog.host(pg_catalog.inet_server_addr()), ''), s.lsn::pg_catalog.text`
	const identity = `, COALESCE((SELECT d.oid FROM pg_catalog.pg_database AS d
		WHERE d.datname OPERATOR(pg_catalog.=) pg_catalog.current_database()), 0::pg_catalog.oid),
		COALESCE(CASE WHEN current_user OPERATOR(pg_catalog.=) session_user
			THEN pg_catalog.to_regrole(pg_catalog.quote_ident(session_user))::pg_catalog.oid END, 0::pg_catalog.oid)`
	const source = ` FROM sample AS s CROSS JOIN pg_catalog.pg_control_system() AS c`
	var session databaseSession
	p := &session.Primary
	columns := []any{&p.NodeName, &p.SystemIdentifier, &p.Timeline, &p.ServerAddress, &session.InsertLSN}
	query := projection
	if contract != "" {
		query += identity
		columns = append(columns, &session.databaseOID, &session.loginOID)
	}
	if err := db.QueryRow(ctx, query+source).Scan(columns...); err != nil {
		var pgError *pgconn.PgError
		if errors.As(err, &pgError) && pgError.Code == "55000" {
			// PostgreSQL refuses the WAL insert position in recovery.
			return databaseSession{}, fmt.Errorf("%w: sample serving session: %w", ErrWALSampleIneligible, err)
		}
		return databaseSession{}, fmt.Errorf("%w: sample serving session: %w", ErrWALUnavailable, err)
	}
	if session.InsertLSN == "" || (contract != "" && (session.databaseOID == 0 || session.loginOID == 0)) {
		return databaseSession{}, ErrWALSampleIneligible
	}
	return session, nil
}

func publishedWALReadiness(ctx context.Context, authority WALAuthority, boundary WALBoundary) (database, durability error) {
	reader, ok := authority.(WALReadiness)
	if !ok || ctx.Err() != nil {
		return ErrWALAuthorityUnavailable, nil
	}
	primary, flush := reader.ReadWALReadiness(WithReadinessProbe(ctx), boundary)
	if primary != nil {
		return walAuthorityFailure("read admitted primary", primary), nil
	}
	if flush != nil {
		return nil, walAuthorityFailure("read standby flush", flush)
	}
	return nil, ctx.Err()
}
