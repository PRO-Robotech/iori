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
	if ctx == nil || cfg == nil || cfg.ConnConfig == nil || cfg.ConnConfig.User != store.ContractJobActivation.Login() ||
		cfg.ConnConfig.Database != "iori" || wal == nil || coverage == nil || timeout <= 0 || timeout > 15*time.Second ||
		cfg.BeforeConnect != nil || cfg.AfterConnect != nil || cfg.ConnConfig.AfterConnect != nil || cfg.PrepareConn != nil {
		return nil, ErrInvalid
	}
	authority, err := store.RequireDatabaseContract(wal, store.ContractJobActivation)
	if err != nil {
		return nil, ErrUnavailable
	}
	cfg = cfg.Copy()
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	cfg.ConnConfig.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsPrimary
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		return store.AuthenticateJournalSession(ctx, conn, store.ContractJobActivation)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrUnavailable
	}
	return &JobActivationPostgres{pool: pool, authority: authority, coverage: coverage, timeout: timeout}, nil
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
	activation, err := p.activatePlan(ctx, before.JobAdmissionActivation, plan)
	if err != nil {
		return empty, err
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

func (p *JobActivationPostgres) activatePlan(ctx context.Context, coverage kubeobserve.JobAdmissionActivation,
	plan JobActivationPlan,
) (string, error) {
	var activation string
	err := store.WithWAL(ctx, p.pool, p.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var err error
		activation, err = writeJobPlanActivation(ctx, tx, coverage, plan)
		if err != nil || !jwsv1.ValidJTI(activation) {
			return false, ErrUnavailable
		}
		return true, nil
	})
	if err != nil {
		return "", ErrUnavailable
	}
	return activation, nil
}

func writeJobPlanActivation(ctx context.Context, conn store.QueryRower, coverage kubeobserve.JobAdmissionActivation,
	plan JobActivationPlan,
) (string, error) {
	const query = `SELECT iori_job_ledger.activate_job_pod_admission_for_plan(
		$1::pg_catalog.text, $2::pg_catalog.text, $3::pg_catalog.text, $4::pg_catalog.text::pg_catalog.uuid,
		$5::pg_catalog.text, $6::pg_catalog.text, $7::pg_catalog.text::pg_catalog.uuid, $8::pg_catalog.text,
		$9::pg_catalog.text, $10::pg_catalog.text, $11::pg_catalog.text, $12::pg_catalog.int8, $13::pg_catalog.int8,
		$14::pg_catalog.text, $15::pg_catalog.text, $16::pg_catalog.text, $17::pg_catalog.text,
		$18::pg_catalog.text, $19::pg_catalog.text, $20::pg_catalog.timestamptz)::pg_catalog.text`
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
