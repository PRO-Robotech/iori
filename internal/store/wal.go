package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Primary is the identity and durability configuration observed on the serving database connection.
type Primary struct {
	NodeName, SystemIdentifier, Timeline, ServerAddress string
	Recovery                                            bool
	SynchronousStandbyNames                             string
	FSYNC, FullPageWrites                               bool
}

type WALApproval struct {
	Generation uint64
	Primary    Primary
	Standby    string
}

type WALBoundary struct {
	Primary   Primary
	InsertLSN string
}

// WALAuthority binds the database session to an independently authorized primary.
// Open must verify its identity, configuration, and designated standby. Confirm
// must verify that the same approval is still current and that the designated
// remote standby durably flushed through the boundary on the same WAL line.
type WALAuthority interface {
	Open(context.Context, Primary) (WALApproval, error)
	Confirm(context.Context, WALApproval, WALBoundary) error
}

var (
	// ErrWALAuthorityUnavailable identifies failure at the external WAL owner.
	ErrWALAuthorityUnavailable = fmt.Errorf("%w: external WAL authority", ErrWALUnavailable)
	// ErrWALSampleIneligible identifies a local sample rejected before a WAL call.
	ErrWALSampleIneligible = fmt.Errorf("%w: serving primary or WAL boundary is outside the durability requirements", ErrWALUnavailable)
)

type databaseSession struct {
	WALBoundary
	backendPID int32
}

type dbQueryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func sampleSession(ctx context.Context, db dbQueryRower) (databaseSession, error) {
	const query = `WITH sample AS MATERIALIZED (
		SELECT CASE WHEN NOT pg_catalog.pg_is_in_recovery() THEN pg_catalog.pg_current_wal_insert_lsn() END AS lsn
	)
	SELECT pg_catalog.current_setting('cluster_name'), c.system_identifier::text,
		COALESCE(left(pg_catalog.pg_walfile_name(s.lsn), 8), ''),
		COALESCE(pg_catalog.host(pg_catalog.inet_server_addr()), ''), pg_catalog.pg_is_in_recovery(),
		pg_catalog.current_setting('synchronous_standby_names'), pg_catalog.current_setting('fsync')::boolean,
		pg_catalog.current_setting('full_page_writes')::boolean, COALESCE(s.lsn::text, ''), pg_catalog.pg_backend_pid()
	FROM sample AS s CROSS JOIN pg_catalog.pg_control_system() AS c`
	var session databaseSession
	p := &session.Primary
	err := db.QueryRow(ctx, query).Scan(&p.NodeName, &p.SystemIdentifier, &p.Timeline, &p.ServerAddress,
		&p.Recovery, &p.SynchronousStandbyNames, &p.FSYNC, &p.FullPageWrites, &session.InsertLSN, &session.backendPID)
	if err != nil {
		return databaseSession{}, fmt.Errorf("%w: sample serving session: %w", ErrWALUnavailable, err)
	}
	if p.Recovery || !p.FSYNC || !p.FullPageWrites || session.InsertLSN == "" {
		return databaseSession{}, ErrWALSampleIneligible
	}
	return session, nil
}

func openWAL(ctx context.Context, authority WALAuthority, primary Primary) (WALApproval, error) {
	approval, err := authority.Open(ctx, primary)
	if err != nil {
		return WALApproval{}, walAuthorityFailure("open", err)
	}
	if approval.Generation == 0 || approval.Primary != primary || approval.Standby == "" {
		return WALApproval{}, fmt.Errorf("%w: authorization did not match serving primary", ErrWALAuthorityUnavailable)
	}
	return approval, nil
}

func walAuthorityFailure(phase string, err error) error {
	if errors.Is(err, ErrWALSampleIneligible) {
		return fmt.Errorf("%s: %w", phase, err)
	}
	return fmt.Errorf("%w: %s: %w", ErrWALAuthorityUnavailable, phase, err)
}

func (s *Store) protected(ctx context.Context, address Address, isolation pgx.TxIsoLevel, access pgx.TxAccessMode, apply func(pgx.Tx) (bool, error)) error {
	return WithWAL(ctx, s.requestPool(ctx), s.authority, isolation, access, func(tx pgx.Tx) (bool, error) {
		if err := scopeTransaction(ctx, tx, address); err != nil {
			return false, err
		}
		return apply(tx)
	})
}

func scopeTransaction(ctx context.Context, tx pgx.Tx, address Address) error {
	const scope = `SELECT pg_catalog.set_config('iori.account_id', $1, true),
			pg_catalog.set_config('iori.project_id', $2, true),
			pg_catalog.set_config('iori.application_id', $3, true),
			pg_catalog.set_config('iori.environment_id', $4, true)`
	if _, err := tx.Exec(ctx, scope, address.args()...); err != nil {
		return fmt.Errorf("scope PostgreSQL transaction: %w", err)
	}
	return nil
}

// WithWAL binds a transaction to an approved primary. All committed write
// transactions, including exact replays, require remote WAL confirmation.
// A read-only transaction requires confirmation when apply returns true.
func WithWAL(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority, isolation pgx.TxIsoLevel, access pgx.TxAccessMode, apply func(pgx.Tx) (bool, error)) error {
	return withWALApproval(ctx, pool, authority, isolation, access, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		return apply(tx)
	}, nil)
}

// WithWALApproval also exposes the approval used by the transaction. An
// observation spanning separate transactions can require the same approval.
func WithWALApproval(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority, isolation pgx.TxIsoLevel, access pgx.TxAccessMode, apply func(pgx.Tx, WALApproval) (bool, error)) error {
	return withWALApproval(ctx, pool, authority, isolation, access, apply, nil)
}

// checkSnapshot, when supplied for a read-only snapshot, runs after the same
// session has sampled the WAL boundary and returned to the pool.
func withWALApproval(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority, isolation pgx.TxIsoLevel, access pgx.TxAccessMode,
	apply func(pgx.Tx, WALApproval) (bool, error), checkSnapshot func() error) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire PostgreSQL session: %w", err)
	}
	defer conn.Release()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation, AccessMode: access})
	if err != nil {
		return fmt.Errorf("begin PostgreSQL transaction: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	initial, err := sampleSession(ctx, tx)
	if err != nil {
		return err
	}
	approval, err := openWAL(ctx, authority, initial.Primary)
	if err != nil {
		return err
	}

	if access == pgx.ReadWrite {
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = 'on'`); err != nil {
			return fmt.Errorf("enable synchronous PostgreSQL commit: %w", err)
		}
	}
	confirm, err := apply(tx, approval)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: attempt expired before commit: %w", ErrWALUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: finish PostgreSQL transaction: %w", ErrWALUnavailable, err)
	}

	if !confirm && access == pgx.ReadOnly {
		return nil
	}

	final, err := sampleSession(ctx, conn)
	if err != nil {
		return err
	}
	if final.backendPID != initial.backendPID || final.Primary != initial.Primary {
		return fmt.Errorf("%w: database session or primary changed", ErrWALUnavailable)
	}
	if checkSnapshot != nil {
		// The transaction is closed and this session's boundary is known.
		// Release is idempotent, including the deferred error-path cleanup.
		conn.Release()
		if err := checkSnapshot(); err != nil {
			return err
		}
	}
	if err := authority.Confirm(ctx, approval, final.WALBoundary); err != nil {
		return walAuthorityFailure("confirm", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: attempt expired before response: %w", ErrWALUnavailable, err)
	}
	return nil
}
