// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"fmt"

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
	session, err := sampleBoundSession(ctx, s.pool, false, scoped.contract)
	if err != nil {
		return fmt.Errorf("sample PostgreSQL readiness: %w", err), nil
	}
	if reportProbe != nil {
		report, err := sampleBoundSession(ctx, reportProbe, false, ContractAPIReport)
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
	session, err := sampleSession(ctx, pool, false)
	if err != nil {
		return err, nil
	}
	return publishedWALReadiness(ctx, authority, session.WALBoundary)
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
