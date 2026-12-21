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
	activationBaseProcedure = "iori_job_ledger.activate_job_pod_admission(text,text,text,uuid,text,text,uuid)"
	activationBaseDigest    = "fe939d78bb5f82289c3ff49a2600ddeb452ea23348a1822060b4ccc73162f3ea"
	activationProcedure     = "iori_job_ledger.activate_job_pod_admission_for_plan(text,text,text,uuid,text,text,uuid,text,text,text,text,bigint,bigint,text,text,text,text,text,text,timestamptz)"
	activationRoutineDigest = "fd5ec9cce32175b1c90b0a26afc22c23a3a7dc4be84f68be9e2954ad4c920f53"
)

// ObserveJobAdmission waits for a fresh result from the admission controller.
// The SQL owner never receives its Kubernetes client or credential.
type ObserveJobAdmission func(context.Context, string, kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error)

// JobActivationPostgres publishes only observed namespace coverage using the
// installed EXECUTE-only activation login and WAL owner.
type JobActivationPostgres struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
	coverage  ObserveJobAdmission
	timeout   time.Duration
}

type JobActivationReceipt struct {
	ID        string
	Admission kubeobserve.JobAdmissionActivation
}

// JobActivationPlan selects the exact frozen Job. The proxy supplies the
// migration decision and deadline from its WAL-confirmed receipt.
type JobActivationPlan struct {
	Gate             Gate
	Key              Key
	DefinitionDigest string
	DecisionID       string
	ApprovalDigest   string
	ExpiresAt        time.Time
}

type AdmitJobActivation func(context.Context) error

type AuthorizeJobActivation func(context.Context, kubeobserve.JobAdmissionActivation) (JobActivationPlan, error)

func (p JobActivationPlan) valid(namespace string) bool {
	gate := p.Gate
	if !gate.valid() || !gate.Open || gate.Scope.InstallationID != "iori-mvp" || gate.Scope.OwnerID != "native-jobs" ||
		gate.Scope.TargetID != "native-jobs" || gate.Pair.Generation != 1 || !p.Key.valid() || !p.Key.inside(gate.Scope) ||
		p.Key.Address.AccountID != namespace || !digestPattern.MatchString(p.DefinitionDigest) {
		return false
	}
	if p.DecisionID == "" && p.ApprovalDigest == "" && p.ExpiresAt.IsZero() {
		return true
	}
	return jwsv1.ValidJTI(p.DecisionID) && digestPattern.MatchString(p.ApprovalDigest) &&
		p.ExpiresAt.Unix() > 0 && p.ExpiresAt.Nanosecond() == 0
}

func OpenJobActivationPostgres(ctx context.Context, cfg *pgxpool.Config, wal store.WALAuthority,
	coverage ObserveJobAdmission, timeout time.Duration,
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

// Activate checks the placement before requesting each Kubernetes observation.
// The exact readback, placement and current approval bracket the WAL receipt.
func (p *JobActivationPostgres) Activate(ctx context.Context, namespace string, namespaceUID kubeobserve.UID,
	admit AdmitJobActivation, authorize AuthorizeJobActivation,
) (JobActivationReceipt, error) {
	var empty JobActivationReceipt
	if p == nil || ctx == nil || ctx.Err() != nil || admit == nil || authorize == nil {
		return empty, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	if err := admit(ctx); err != nil || ctx.Err() != nil {
		return empty, ErrDenied
	}
	before, err := p.coverage(ctx, namespace, namespaceUID)
	if err != nil || !before.Matches(namespace, namespaceUID) || before.InstallationID != "iori-mvp" || before.ClusterID != "iori-kind" || ctx.Err() != nil {
		return empty, ErrDenied
	}
	plan, err := authorize(ctx, before.JobAdmissionActivation)
	if err != nil || !plan.valid(namespace) || ctx.Err() != nil {
		return empty, ErrDenied
	}
	if !plan.ExpiresAt.IsZero() {
		var expire context.CancelFunc
		ctx, expire = context.WithDeadline(ctx, plan.ExpiresAt)
		defer expire()
	}
	var activation string
	err = store.WithWAL(ctx, p.pool, p.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := checkJobActivationPostgres(ctx, tx); err != nil {
			return false, err
		}
		var err error
		activation, err = writeJobPlanActivation(ctx, tx, before.JobAdmissionActivation, plan)
		if err != nil || !jwsv1.ValidJTI(activation) {
			return false, ErrUnavailable
		}
		return true, checkJobActivationPostgres(ctx, tx)
	})
	if err != nil {
		return empty, ErrUnavailable
	}
	if err := admit(ctx); err != nil || ctx.Err() != nil {
		return empty, ErrDenied
	}
	after, err := p.coverage(ctx, namespace, namespaceUID)
	if err != nil || before != after || ctx.Err() != nil {
		return empty, ErrDenied
	}
	confirmed, err := authorize(ctx, after.JobAdmissionActivation)
	if err != nil || confirmed != plan || ctx.Err() != nil {
		return empty, ErrDenied
	}
	return JobActivationReceipt{ID: activation, Admission: after.JobAdmissionActivation}, nil
}

type jobActivationQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func writeJobPlanActivation(ctx context.Context, conn jobActivationQueryer, coverage kubeobserve.JobAdmissionActivation,
	plan JobActivationPlan,
) (string, error) {
	const query = `SELECT iori_job_ledger.activate_job_pod_admission_for_plan($1,$2,$3,$4::text::uuid,$5,$6,$7::text::uuid,
		$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)::text`
	var decision, digest, expires any
	if !plan.ExpiresAt.IsZero() {
		decision, digest, expires = plan.DecisionID, plan.ApprovalDigest, plan.ExpiresAt
	}
	address, gate, key := plan.Key.Address, plan.Gate, plan.Key
	var activation string
	err := conn.QueryRow(ctx, query, coverage.InstallationID, coverage.ClusterID, coverage.Namespace,
		coverage.NamespaceUID, coverage.ProfileDigest, coverage.CreatorName, coverage.CreatorUID, address.ProjectID,
		address.ApplicationID, address.EnvironmentID, gate.ControllerID, gate.Pair.Generation, gate.Pair.Revision,
		gate.Pair.TargetsDigest, key.ComponentID, key.RunKey, plan.DefinitionDigest, decision, digest, expires).Scan(&activation)
	return activation, err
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
	AND NOT pg_catalog.has_function_privilege(session_user, base.oid, 'EXECUTE')
	AND base.proowner = schema.nspowner AND base.prokind = 'f' AND base.prosecdef AND NOT base.proretset
	AND base.prorettype = 'uuid'::regtype AND base.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
	AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(base.prosrc, 'UTF8')), 'hex') = $4
	FROM pg_catalog.pg_namespace schema, pg_catalog.pg_proc fn, pg_catalog.pg_proc base, pg_catalog.pg_roles role
	WHERE schema.nspname = 'iori_job_ledger' AND fn.pronamespace = schema.oid AND fn.oid = pg_catalog.to_regprocedure($1)
	AND base.pronamespace = schema.oid AND base.oid = pg_catalog.to_regprocedure($3)
	AND role.rolname = 'iori_job_activation_runtime'`
	var admitted bool
	if err := conn.QueryRow(ctx, query, activationProcedure, activationRoutineDigest, activationBaseProcedure, activationBaseDigest).
		Scan(&admitted); err != nil || !admitted {
		return ErrDenied
	}
	return ctx.Err()
}
