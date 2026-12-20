// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	activationLogin         = "iori_job_activation"
	activationProcedure     = "iori_job_ledger.activate_job_pod_admission(text,text,text,uuid,text,text,uuid)"
	activationRoutineDigest = "fe939d78bb5f82289c3ff49a2600ddeb452ea23348a1822060b4ccc73162f3ea"
)

// JobActivationPostgres publishes only observed namespace coverage using the
// installed EXECUTE-only activation login and WAL owner.
type JobActivationPostgres struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
	coverage  *kubeobserve.NativeJobAdmissionCoverage
	timeout   time.Duration
}

type JobActivationReceipt struct {
	ID        string
	Admission kubeobserve.JobAdmissionActivation
}

func OpenJobActivationPostgres(ctx context.Context, cfg *pgxpool.Config, wal store.WALAuthority,
	coverage *kubeobserve.NativeJobAdmissionCoverage, timeout time.Duration,
) (*JobActivationPostgres, error) {
	if ctx == nil || cfg == nil || cfg.ConnConfig == nil || cfg.ConnConfig.User != activationLogin ||
		cfg.ConnConfig.Database != "iori" || wal == nil || coverage == nil || timeout <= 0 || timeout > 15*time.Second ||
		cfg.BeforeConnect != nil || cfg.AfterConnect != nil || cfg.ConnConfig.AfterConnect != nil || cfg.PrepareConn != nil {
		return nil, ErrInvalid
	}
	cfg = cfg.Copy()
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	cfg.ConnConfig.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsPrimary
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error { return checkJobActivationPostgres(ctx, conn) }
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrUnavailable
	}
	return &JobActivationPostgres{pool: pool, authority: wal, coverage: coverage, timeout: timeout}, nil
}

func (p *JobActivationPostgres) Close() { p.pool.Close() }

// Activate brackets the PostgreSQL receipt with exact Kubernetes readback and
// current authorized placement. The caller provides its independent scope
// check in-process. No authority comes from the namespace name alone.
func (p *JobActivationPostgres) Activate(ctx context.Context, namespace string, namespaceUID kubeobserve.UID,
	authorize func(context.Context, kubeobserve.JobAdmissionActivation) error,
) (JobActivationReceipt, error) {
	var empty JobActivationReceipt
	if p == nil || ctx == nil || ctx.Err() != nil || authorize == nil {
		return empty, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	before, err := p.coverage.Confirm(ctx, namespace, namespaceUID)
	if err != nil || before.InstallationID != "iori-mvp" || before.ClusterID != "iori-kind" || ctx.Err() != nil {
		return empty, ErrDenied
	}
	if err := authorize(ctx, before); err != nil || ctx.Err() != nil {
		return empty, ErrDenied
	}
	var activation string
	err = store.WithWAL(ctx, p.pool, p.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := checkJobActivationPostgres(ctx, tx); err != nil {
			return false, err
		}
		const query = `SELECT iori_job_ledger.activate_job_pod_admission($1,$2,$3,$4::text::uuid,$5,$6,$7::text::uuid)::text`
		err := tx.QueryRow(ctx, query, before.InstallationID, before.ClusterID, before.Namespace,
			before.NamespaceUID, before.ProfileDigest, before.CreatorName, before.CreatorUID).Scan(&activation)
		if err != nil || !jwsv1.ValidJTI(activation) {
			return false, ErrUnavailable
		}
		return true, checkJobActivationPostgres(ctx, tx)
	})
	if err != nil {
		return empty, ErrUnavailable
	}
	after, err := p.coverage.Confirm(ctx, namespace, namespaceUID)
	if err != nil || before != after || ctx.Err() != nil || authorize(ctx, after) != nil || ctx.Err() != nil {
		return empty, ErrDenied
	}
	return JobActivationReceipt{ID: activation, Admission: after}, nil
}

type jobActivationQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func checkJobActivationPostgres(ctx context.Context, conn jobActivationQueryer) error {
	const query = `WITH reachable AS (
		SELECT oid, rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication
		FROM pg_catalog.pg_roles WHERE pg_catalog.pg_has_role(session_user, oid, 'MEMBER')
	)
	SELECT current_user = session_user AND session_user = 'iori_job_activation'
	AND NOT pg_catalog.pg_is_in_recovery()
	AND pg_catalog.current_setting('search_path') = 'pg_catalog, pg_temp'
	AND pg_catalog.pg_has_role(session_user, role.oid, 'USAGE') AND NOT role.rolcanlogin
	AND NOT EXISTS (SELECT FROM reachable r WHERE r.rolname NOT IN ('iori_job_activation', 'iori_job_activation_runtime')
		OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members m
		WHERE m.member IN (SELECT oid FROM reachable) AND m.admin_option)
	AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE')
	AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
	AND NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'CREATE')
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_class rel WHERE rel.relnamespace = schema.oid AND rel.relkind IN ('r','p','v','m','f')
		AND (pg_catalog.has_table_privilege(session_user, rel.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
			OR pg_catalog.has_any_column_privilege(session_user, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
	AND pg_catalog.has_function_privilege(session_user, fn.oid, 'EXECUTE')
	AND fn.proowner = schema.nspowner AND fn.prokind = 'f' AND fn.prosecdef AND NOT fn.proretset
	AND fn.prorettype = 'uuid'::regtype AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
	AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')), 'hex') = $2
	FROM pg_catalog.pg_namespace schema, pg_catalog.pg_proc fn, pg_catalog.pg_roles role
	WHERE schema.nspname = 'iori_job_ledger' AND fn.pronamespace = schema.oid AND fn.oid = pg_catalog.to_regprocedure($1)
	AND role.rolname = 'iori_job_activation_runtime'`
	var admitted bool
	if err := conn.QueryRow(ctx, query, activationProcedure, activationRoutineDigest).Scan(&admitted); err != nil || !admitted {
		return ErrDenied
	}
	return ctx.Err()
}
