// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	nativeIssuanceLogin    = "iori_job_issuance"
	nativeIssuanceRole     = "iori_job_issuance_native_runtime"
	nativeIssuanceFunction = "iori_job_issuance_native.record_native_receipt(bytea)"
	nativeIssuanceBody     = "a6ab727f02eabc742ceaaab979aaff9fd97e9b314c65a7cef6fb3249194314a0"
)

type nativeReceiptAccess struct {
	login, role, function, bodyDigest, volatility string
}

var nativeReceiptWriteAccess = nativeReceiptAccess{
	login: nativeIssuanceLogin, role: nativeIssuanceRole, function: nativeIssuanceFunction, bodyDigest: nativeIssuanceBody, volatility: "v",
}

// NativePostgres records Job Prepare receipts after the installed SQL
// authority joins the exact currently open run, sealed plan, and admitted Pod.
// Its database login has no direct receipt, plan or Job ledger data privileges.
type NativePostgres struct {
	pool *pgxpool.Pool
	wal  store.WALAuthority
}

var _ Recorder = (*NativePostgres)(nil)

func OpenNativePostgres(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (*NativePostgres, error) {
	pool, err := openNativeReceiptPool(ctx, config, wal, nativeReceiptWriteAccess)
	if err != nil {
		return nil, err
	}
	return &NativePostgres{pool: pool, wal: wal}, nil
}

func openNativeReceiptPool(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority, access nativeReceiptAccess) (*pgxpool.Pool, error) {
	if ctx == nil || config == nil || config.ConnConfig == nil || config.ConnConfig.User != access.login ||
		config.ConnConfig.Database != "iori" || wal == nil || !allowedNativeStartup(config) {
		return nil, ErrUnavailable
	}
	config = config.Copy()
	validate := config.ConnConfig.ValidateConnect
	config.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := confirmPrimaryLogin(ctx, conn, access.login); err != nil {
			return err
		}
		if err := conn.Exec(ctx, "SET search_path TO "+receiptSearchPath).Close(); err != nil {
			return ErrUnavailable
		}
		if validate != nil {
			return validate(ctx, conn)
		}
		return nil
	}
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		return admitNativeReceiptAccess(ctx, conn, access)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrUnavailable
	}
	return pool, nil
}

func allowedNativeStartup(config *pgxpool.Config) bool {
	return config.BeforeConnect == nil && config.AfterConnect == nil && config.ConnConfig.AfterConnect == nil &&
		config.PrepareConn == nil && config.BeforeAcquire == nil && config.AfterRelease == nil && config.BeforeClose == nil &&
		installedTargetValidator(config.ConnConfig.ValidateConnect)
}

func (s *NativePostgres) Close() { s.pool.Close() }

func (s *NativePostgres) Record(ctx context.Context, attempt Attempt) (Receipt, error) {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil || !attempt.slot.valid() || attempt.slot.InstallationID != "iori-mvp" ||
		len(attempt.canonical) > 16<<10 || attempt.canonical == "" || !jwsv1.ValidJTI(attempt.attemptID) {
		return Receipt{}, ErrUnavailable
	}
	var receipt Receipt
	err := store.WithWALLocalFlush(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := admitNativeReceiptAccess(ctx, tx, nativeReceiptWriteAccess); err != nil {
			return false, err
		}
		const write = `SELECT receipt_digest, recorded_at FROM iori_job_issuance_native.record_native_receipt($1::bytea)`
		if err := tx.QueryRow(ctx, write, []byte(attempt.canonical)).Scan(&receipt.Digest, &receipt.RecordedAt); err != nil {
			return false, err
		}
		if !receipt.Matches(attempt) {
			return false, ErrUnavailable
		}
		return true, admitNativeReceiptAccess(ctx, tx, nativeReceiptWriteAccess)
	})
	if pgfault.Classify(err).Is(pgfault.Unique) {
		return Receipt{}, ErrConflict
	}
	if err != nil || ctx.Err() != nil {
		return Receipt{}, ErrUnavailable
	}
	receipt.RecordedAt = receipt.RecordedAt.UTC()
	return receipt, nil
}

type nativePostgresQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func admitNativeReceiptAccess(ctx context.Context, conn nativePostgresQueryer, access nativeReceiptAccess) error {
	const query = `WITH members AS (
		SELECT oid, rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication
		FROM pg_catalog.pg_roles WHERE pg_catalog.pg_has_role(session_user, oid, 'MEMBER')
	)
	SELECT current_user = session_user AND session_user = $1::name AND login.rolcanlogin AND NOT role.rolcanlogin
	AND NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.pg_has_role(session_user, role.oid, 'USAGE')
	AND pg_catalog.current_setting('search_path') = 'pg_catalog, pg_temp'
	AND pg_catalog.current_setting('session_replication_role') = 'origin'
	AND NOT EXISTS (SELECT FROM members m WHERE m.rolname NOT IN ($1::name, $2::name)
		OR m.rolsuper OR m.rolbypassrls OR m.rolcreaterole OR m.rolcreatedb OR m.rolreplication)
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.member IN (SELECT oid FROM members) AND m.admin_option)
	AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE')
	AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
	AND NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'CREATE')
	AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
	AND pg_catalog.has_function_privilege(session_user, authority.oid, 'EXECUTE')
	AND authority.proowner = schema.nspowner AND authority.prosecdef AND authority.prokind = 'f' AND authority.proretset
	AND authority.provolatile::text = $6 AND authority.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
	AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(authority.prosrc, 'UTF8')), 'hex') = $4
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS other JOIN pg_catalog.pg_namespace AS ns ON ns.oid = other.pronamespace
		WHERE ns.nspname IN ('iori_job_ledger', 'iori_job_plan', 'iori_job_issuance', 'iori_job_issuance_native')
		AND other.oid <> authority.oid AND pg_catalog.has_function_privilege(session_user, other.oid, 'EXECUTE'))
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
		WHERE ns.nspname IN ('iori_job_ledger', 'iori_job_plan', 'iori_job_issuance', 'iori_job_issuance_native')
		AND rel.relkind IN ('r','p','v','m','f') AND (pg_catalog.has_table_privilege(session_user, rel.oid,
			'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
			OR pg_catalog.has_any_column_privilege(session_user, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
	AND receipts.relkind = 'r' AND receipts.relpersistence = 'p' AND receipts.relowner = schema.nspowner
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_rewrite r WHERE r.ev_class = receipts.oid)
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits part WHERE receipts.oid IN (part.inhrelid, part.inhparent))
	AND (SELECT count(*) FROM pg_catalog.pg_trigger AS t WHERE t.tgrelid = receipts.oid) = 1
	AND EXISTS (SELECT FROM pg_catalog.pg_trigger AS t JOIN pg_catalog.pg_proc AS guard ON guard.oid = t.tgfoid
		JOIN pg_catalog.pg_namespace AS guard_schema ON guard_schema.oid = guard.pronamespace
		WHERE t.tgrelid = receipts.oid AND t.tgname = 'guard_receipt' AND t.tgenabled = 'A' AND t.tgtype = 31
		AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs = 0 AND t.tgattr = ''::int2vector
		AND guard_schema.nspname = 'iori_job_issuance' AND guard.proname = 'guard_receipt' AND guard.pronargs = 0
		AND guard.prorettype = 'trigger'::regtype AND NOT guard.prosecdef
		AND guard.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(guard.prosrc, 'UTF8')), 'hex') = $5)
	FROM pg_catalog.pg_namespace AS schema, pg_catalog.pg_proc AS authority, pg_catalog.pg_class AS receipts,
		pg_catalog.pg_roles AS login, pg_catalog.pg_roles AS role
	WHERE schema.nspname = 'iori_job_issuance_native' AND receipts.relnamespace = schema.oid AND receipts.relname = 'receipts'
	AND authority.pronamespace = schema.oid AND authority.oid = pg_catalog.to_regprocedure($3)
	AND login.rolname = session_user AND role.rolname = $2::name`
	var admitted bool
	if err := conn.QueryRow(ctx, query, access.login, access.role, access.function, access.bodyDigest, receiptGuardSHA256, access.volatility).Scan(&admitted); err != nil || !admitted {
		return ErrUnavailable
	}
	return ctx.Err()
}
