package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Primary is the identity and durability configuration observed on the serving database connection.
type Primary struct {
	NodeName, SystemIdentifier, Timeline, ServerAddress string
	Recovery                                            bool
	SynchronousStandbyNames                             string
	FSYNC, FullPageWrites                               bool
}

// WALScope is empty for ordinary WAL. For journal and session operations
// the approval cannot be confirmed under any other contract or login.
type WALScope struct {
	Contract              DatabaseContract
	DatabaseOID, LoginOID uint32
}

type WALApproval struct {
	Scope      WALScope `json:"-"`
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
	databaseOID, loginOID uint32
	WALBoundary
	backendPID       int32
	localFlushBehind bool
}

type walOperationKey struct{}

type walOperation struct {
	name    string
	started time.Time
}

func withWALOperation(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, walOperationKey{}, walOperation{name: name, started: time.Now()})
}

// WALOperationFromContext identifies the local operation for operator diagnostics.
func WALOperationFromContext(ctx context.Context) (name string, started time.Time) {
	operation, _ := ctx.Value(walOperationKey{}).(walOperation)
	return operation.name, operation.started
}

// QueryRower is the read-only query surface shared by a pool and a WAL transaction.
type QueryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func sampleSession(ctx context.Context, db QueryRower, checkLocalFlush bool) (databaseSession, error) {
	return sampleBoundSession(ctx, db, checkLocalFlush, "")
}

func sampleBoundSession(ctx context.Context, db QueryRower, checkLocalFlush bool, contract DatabaseContract) (databaseSession, error) {
	const projection = `WITH sample AS MATERIALIZED (
		SELECT CASE WHEN NOT pg_catalog.pg_is_in_recovery() THEN pg_catalog.pg_current_wal_insert_lsn() END AS lsn
	)
	SELECT pg_catalog.current_setting('cluster_name'), c.system_identifier::text,
		COALESCE(left(pg_catalog.pg_walfile_name(s.lsn), 8), ''),
		COALESCE(pg_catalog.host(pg_catalog.inet_server_addr()), ''), pg_catalog.pg_is_in_recovery(),
		pg_catalog.current_setting('synchronous_standby_names'), pg_catalog.current_setting('fsync')::boolean,
		pg_catalog.current_setting('full_page_writes')::boolean, COALESCE(s.lsn::text, ''), pg_catalog.pg_backend_pid()`
	const localFlush = `, CASE WHEN s.lsn IS NOT NULL AND pg_catalog.current_setting('wal_level') = 'replica'
		THEN pg_catalog.pg_current_wal_flush_lsn() < s.lsn ELSE false END`
	const source = ` FROM sample AS s CROSS JOIN pg_catalog.pg_control_system() AS c`
	var session databaseSession
	p := &session.Primary
	columns := []any{&p.NodeName, &p.SystemIdentifier, &p.Timeline, &p.ServerAddress, &p.Recovery,
		&p.SynchronousStandbyNames, &p.FSYNC, &p.FullPageWrites, &session.InsertLSN, &session.backendPID}
	query := projection
	var args []any
	if contract != "" {
		if !contract.Valid() {
			return databaseSession{}, ErrWALSampleIneligible
		}
		identity := "current_user = session_user"
		if contract.journal() {
			identity = journalIdentity
			args = append(args, contract.Login())
		}
		// Identify the actual connection in the same SQL statement as the
		// primary and backend. Policy and schema are observed by the controller.
		query += `, (SELECT d.oid FROM pg_catalog.pg_database AS d WHERE d.datname = pg_catalog.current_database()),
			CASE WHEN ` + identity + ` THEN session_user::pg_catalog.regrole::oid ELSE 0::oid END`
		columns = append(columns, &session.databaseOID, &session.loginOID)
	}
	if checkLocalFlush {
		query += localFlush
		columns = append(columns, &session.localFlushBehind)
	}
	err := db.QueryRow(ctx, query+source, args...).Scan(columns...)
	if err != nil {
		if checkLocalFlush && localFlushUnavailable(err) {
			return sampleBoundSession(ctx, db, false, contract)
		}
		return databaseSession{}, fmt.Errorf("%w: sample serving session: %w", ErrWALUnavailable, err)
	}
	if p.Recovery || !p.FSYNC || !p.FullPageWrites || session.InsertLSN == "" ||
		(contract != "" && (session.databaseOID == 0 || session.loginOID == 0)) {
		return databaseSession{}, ErrWALSampleIneligible
	}
	return session, nil
}

// flushLocalWAL advances an unflushed prefix on the same primary and backend.
// The empty marker can wake the physical sender. Confirmation still requires
// independent proof of the original boundary on the remote standby.
func flushLocalWAL(ctx context.Context, db QueryRower, session databaseSession) error {
	const query = `SELECT CASE
		WHEN pg_catalog.pg_is_in_recovery() THEN false
		WHEN pg_catalog.pg_backend_pid() <> $2
			OR pg_catalog.current_setting('cluster_name') <> $3
			OR c.system_identifier::text <> $4
			OR pg_catalog.left(pg_catalog.pg_walfile_name($1::text::pg_catalog.pg_lsn), 8) <> $5
			OR COALESCE(pg_catalog.host(pg_catalog.inet_server_addr()), '') <> $6
			OR pg_catalog.current_setting('synchronous_standby_names') <> $7
			OR NOT pg_catalog.current_setting('fsync')::boolean
			OR NOT pg_catalog.current_setting('full_page_writes')::boolean THEN false
		WHEN pg_catalog.current_setting('wal_level') <> 'replica' OR pg_catalog.pg_current_wal_flush_lsn() >= $1::text::pg_catalog.pg_lsn THEN true
		ELSE pg_catalog.pg_logical_emit_message(false, 'iori.wal_confirm', ''::pg_catalog.bytea, true) >= $1::text::pg_catalog.pg_lsn
	END FROM pg_catalog.pg_control_system() AS c`
	p := session.Primary
	var valid bool
	err := db.QueryRow(ctx, query, session.InsertLSN, session.backendPID, p.NodeName, p.SystemIdentifier,
		p.Timeline, p.ServerAddress, p.SynchronousStandbyNames).Scan(&valid)
	if err != nil {
		if localFlushUnavailable(err) {
			return nil
		}
		return fmt.Errorf("%w: advance local WAL flush: %w", ErrWALUnavailable, err)
	}
	if !valid {
		return fmt.Errorf("%w: local WAL flush session or primary changed", ErrWALUnavailable)
	}
	return nil
}

// Restricted installations retain the original path to remote confirmation.
func localFlushUnavailable(err error) bool {
	var de *pgconn.PgError
	return errors.As(err, &de) && (de.Code == "42501" || de.Code == "42883")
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
	return s.scopedWithWAL(ctx, address, isolation, access, apply, walConfirmation{flushLocal: true})
}

func (s *Store) scopedWithWAL(ctx context.Context, address Address, isolation pgx.TxIsoLevel, access pgx.TxAccessMode,
	apply func(pgx.Tx) (bool, error), confirmation walConfirmation) error {
	return withWALApproval(ctx, s.requestPool(ctx), s.authority, isolation, access, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		if err := scopeTransaction(ctx, tx, address); err != nil {
			return false, err
		}
		return apply(tx)
	}, confirmation)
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
	}, walConfirmation{})
}

// WithWALLocalFlush attempts to flush the captured prefix on the serving backend
// before independently confirming the original boundary with the WAL authority.
func WithWALLocalFlush(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority, isolation pgx.TxIsoLevel, access pgx.TxAccessMode, apply func(pgx.Tx) (bool, error)) error {
	return withWALApproval(ctx, pool, authority, isolation, access, func(tx pgx.Tx, _ WALApproval) (bool, error) {
		return apply(tx)
	}, walConfirmation{flushLocal: true})
}

// WithWALApproval also exposes the approval used by the transaction. An
// observation spanning separate transactions can require the same approval.
func WithWALApproval(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority, isolation pgx.TxIsoLevel, access pgx.TxAccessMode, apply func(pgx.Tx, WALApproval) (bool, error)) error {
	return withWALApproval(ctx, pool, authority, isolation, access, apply, walConfirmation{})
}

type walConfirmation struct {
	flushLocal bool
	// A successful read must confirm its captured WAL boundary when the
	// transaction was opened after approving a separate preliminary sample.
	openBeforeAcquire bool
	// checkSnapshot runs after the session has sampled its WAL boundary
	// and returned to the pool.
	checkSnapshot func() error
}

func withWALApproval(ctx context.Context, pool *pgxpool.Pool, authority WALAuthority, isolation pgx.TxIsoLevel, access pgx.TxAccessMode,
	apply func(pgx.Tx, WALApproval) (bool, error), confirmation walConfirmation) error {
	var approval WALApproval
	var preliminary databaseSession
	scoped, requiresContract := authority.(databaseContractAuthority)
	acquireCtx := ctx
	if requiresContract && (scoped.contract == ContractAPIRuntime || scoped.contract == ContractCLILogin) {
		if scoped.reports != nil && pool == scoped.reports {
			scoped.contract = ContractAPIReport
		}
		acquireCtx = context.WithValue(ctx, runtimeTransactionKey{}, scoped.contract)
	}
	if confirmation.openBeforeAcquire {
		if access != pgx.ReadOnly {
			return fmt.Errorf("%w: preliminary primary approval requires a read-only transaction", ErrWALSampleIneligible)
		}
		// pgxpool.QueryRow releases the preliminary session on Scan. Waiting
		// for the external WAL owner must not occupy a serving SQL connection.
		var err error
		preliminary, err = sampleBoundSession(acquireCtx, pool, false, scoped.contract)
		if err != nil {
			return err
		}
		if requiresContract {
			authority, err = scoped.bind(preliminary)
			if err != nil {
				return err
			}
		}
		approval, err = openWAL(ctx, authority, preliminary.Primary)
		if err != nil {
			return err
		}
	}

	conn, err := pool.Acquire(acquireCtx)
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

	initial, err := sampleBoundSession(ctx, tx, false, scoped.contract)
	if err != nil {
		return err
	}
	if confirmation.openBeforeAcquire {
		// The pool can select a different backend while we wait for approval.
		// Both sessions must belong to the same admitted primary and login.
		if initial.Primary != approval.Primary || initial.databaseOID != preliminary.databaseOID || initial.loginOID != preliminary.loginOID {
			return fmt.Errorf("%w: primary, database or login changed after preliminary approval", ErrWALSampleIneligible)
		}
	} else {
		if requiresContract {
			authority, err = scoped.bind(initial)
			if err != nil {
				return err
			}
		}
		approval, err = openWAL(ctx, authority, initial.Primary)
		if err != nil {
			return err
		}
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

	if !confirm && access == pgx.ReadOnly && !confirmation.openBeforeAcquire {
		return nil
	}

	final, err := sampleBoundSession(ctx, conn, confirmation.flushLocal, scoped.contract)
	if err != nil {
		return err
	}
	if final.backendPID != initial.backendPID || final.Primary != initial.Primary ||
		final.databaseOID != initial.databaseOID || final.loginOID != initial.loginOID {
		return fmt.Errorf("%w: database session or primary changed", ErrWALUnavailable)
	}
	if final.localFlushBehind {
		if err := flushLocalWAL(ctx, conn, final); err != nil {
			return err
		}
	}
	// Confirmation uses the captured boundary independently of this connection.
	conn.Release()
	if confirmation.checkSnapshot != nil {
		if err := confirmation.checkSnapshot(); err != nil {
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
