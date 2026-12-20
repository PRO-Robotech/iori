// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	deploymentPodAdmissionReaderLogin = "iori_workload_fence_reader"
	maxDeploymentPodAdmissionBytes    = 64 * 1024
)

const (
	deploymentPodAdmissionColumns = planKey + `, profile_id, cluster_id, pod_uid, data`
	deploymentCandidateAddress    = `account_id, project_id, application_id, environment_id`
	deploymentCandidateScope      = `installation_id = $1 AND cluster_id = $2 AND target_id = $3 AND component_id = $4 AND profile_id = $5`
	deploymentCandidateOrder      = `assignment_generation DESC, spec_revision DESC, pod_uid`
)

// DeploymentPodAdmission records one final Deployment Pod CREATE admission.
// Data is the controller's sealed proof. Callers must verify the proof and the
// live Pod before granting delivery. The journal treats the bytes as opaque.
type DeploymentPodAdmission struct {
	Selection         effectreadback.WorkloadProfileQuery
	ClusterID, PodUID string
	Data              []byte
}

// ErrDeploymentPodAdmissionConflict means an immutable receipt occupies the
// scoped Pod UID with a different plan or different sealed bytes.
var ErrDeploymentPodAdmissionConflict = errors.New("Deployment Pod admission conflicts with the saved receipt")

// RecordDeploymentPodAdmission appends a receipt for an exact approved plan.
// Allowing CREATE requires a successful return, including WAL confirmation on
// identical retries after an uncertain commit.
func (s *PostgresStore) RecordDeploymentPodAdmission(ctx context.Context, record DeploymentPodAdmission) error {
	if !validDeploymentPodAdmission(record) {
		return errPlanStore
	}
	var conflict bool
	err := store.WithWAL(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const insert = `WITH exact_plan AS (
				SELECT ` + planKey + `, profile_id FROM iori_workload_plan.approved_plans WHERE ` + planPredicate + `
				AND profile_id = $11 AND (pg_catalog.convert_from(data, 'UTF8')::jsonb ->> 'clusterId') = $12
			), inserted AS (
				INSERT INTO iori_workload_plan.deployment_pod_admissions (` + planKey + `, profile_id, cluster_id, pod_uid, data)
				SELECT ` + planKey + `, profile_id, $12::text, $13::text, $14::bytea FROM exact_plan
				ON CONFLICT (installation_id, cluster_id, pod_uid) DO NOTHING RETURNING 1
			)
			SELECT EXISTS (SELECT FROM exact_plan), EXISTS (SELECT FROM inserted)`
		args := append(selectionArgs(record.Selection), record.Selection.ProfileID, record.ClusterID, record.PodUID, record.Data)
		var approved, inserted bool
		if err := tx.QueryRow(ctx, insert, args...).Scan(&approved, &inserted); err != nil || !approved {
			return false, errPlanStore
		}
		if inserted {
			return true, nil
		}
		// READ COMMITTED sees the immutable winner after a concurrent insert.
		saved, err := findDeploymentPodAdmission(ctx, tx, record.Selection.InstallationID, record.ClusterID, record.PodUID)
		if err != nil || saved == nil {
			return false, errPlanStore
		}
		conflict = saved.Selection != record.Selection || !bytes.Equal(saved.Data, record.Data)
		return true, nil
	})
	if err != nil {
		return errPlanStore
	}
	if conflict {
		return ErrDeploymentPodAdmissionConflict
	}
	return nil
}

// PostgresDeploymentPodAdmissionReader reads admission receipts and their
// approved plans using the installation's existing read-only login.
type PostgresDeploymentPodAdmissionReader struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

var _ effectreadback.ApprovedWorkloadPlanReader = (*PostgresDeploymentPodAdmissionReader)(nil)

// OpenPostgresDeploymentPodAdmissionReader admits the existing fence reader
// login to the durable approvals and admission receipts.
func OpenPostgresDeploymentPodAdmissionReader(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*PostgresDeploymentPodAdmissionReader, error) {
	if config == nil || config.ConnConfig.User != deploymentPodAdmissionReaderLogin || authority == nil {
		return nil, errPlanStore
	}
	pool, err := openPlanPool(ctx, config, func(ctx context.Context, conn *pgx.Conn) error {
		return checkDeploymentPodAdmissionReader(ctx, conn, deploymentPodAdmissionReaderLogin)
	})
	if err != nil {
		return nil, err
	}
	return &PostgresDeploymentPodAdmissionReader{pool: pool, authority: authority}, nil
}

func (r *PostgresDeploymentPodAdmissionReader) Close() { r.pool.Close() }

func (r *PostgresDeploymentPodAdmissionReader) FindApprovedWorkloadPlan(ctx context.Context, selection effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	return readApprovedWorkloadPlan(ctx, r.pool, r.authority, selection)
}

// FindDeploymentPodAdmission confirms both a receipt and its absence against
// WAL using one scoped snapshot. Failed confirmation returns no evidence.
func (r *PostgresDeploymentPodAdmissionReader) FindDeploymentPodAdmission(ctx context.Context, installationID, clusterID, podUID string) (*DeploymentPodAdmission, error) {
	return readDeploymentPodAdmission(ctx, r.pool, r.authority, installationID, clusterID, podUID)
}

// FindDeploymentPodAdmission reads a receipt with the writer's existing
// database grant and the same read-only WAL confirmation as the observer.
func (s *PostgresStore) FindDeploymentPodAdmission(ctx context.Context, installationID, clusterID, podUID string) (*DeploymentPodAdmission, error) {
	return readDeploymentPodAdmission(ctx, s.pool, s.authority, installationID, clusterID, podUID)
}

func readDeploymentPodAdmission(ctx context.Context, pool *pgxpool.Pool, authority store.WALAuthority, installationID, clusterID, podUID string) (*DeploymentPodAdmission, error) {
	if !validDeploymentPodAdmissionKey(installationID, clusterID, podUID) {
		return nil, errPlanStore
	}
	var record *DeploymentPodAdmission
	err := store.WithWAL(ctx, pool, authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		record, err = findDeploymentPodAdmission(ctx, tx, installationID, clusterID, podUID)
		return true, err
	})
	if err != nil {
		return nil, errPlanStore
	}
	return record, nil
}

// ListAdmittedDeploymentCandidates returns up to 32 distinct addresses in
// account, project, application, environment order from one WAL-confirmed
// snapshot. Use a zero cursor to start or the last returned address to resume.
// Each address contributes its highest generation and revision, with the
// smallest Pod UID on a tie. Candidates require independent freshness and
// authorization checks before any action.
func (r *PostgresDeploymentPodAdmissionReader) ListAdmittedDeploymentCandidates(ctx context.Context, installationID, clusterID, targetID, componentID, profileID string, after store.Address) ([]DeploymentPodAdmission, error) {
	if r == nil || r.pool == nil || !validDeploymentCandidateScope(installationID, clusterID, targetID, componentID, profileID) ||
		(after != (store.Address{}) && !validDeploymentCandidateAddress(after)) {
		return nil, errPlanStore
	}
	// Select the page of keys first so that sorting need not carry witness bytes.
	const list = `WITH page AS MATERIALIZED (
			SELECT DISTINCT ON (` + deploymentCandidateAddress + `) installation_id, cluster_id, pod_uid
			FROM ONLY iori_workload_plan.deployment_pod_admissions WHERE ` + deploymentCandidateScope + `
			AND (` + deploymentCandidateAddress + `) > ($6, $7, $8, $9)
			ORDER BY ` + deploymentCandidateAddress + `, ` + deploymentCandidateOrder + ` LIMIT 32
		)
		SELECT ` + deploymentPodAdmissionColumns + ` FROM page
		JOIN ONLY iori_workload_plan.deployment_pod_admissions USING (installation_id, cluster_id, pod_uid)
		ORDER BY ` + deploymentCandidateAddress
	var candidates []DeploymentPodAdmission
	err := store.WithWAL(ctx, r.pool, r.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, list, installationID, clusterID, targetID, componentID, profileID,
			after.AccountID, after.ProjectID, after.ApplicationID, after.EnvironmentID)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			record, err := scanDeploymentPodAdmission(rows)
			if err != nil || record == nil {
				return false, errPlanStore
			}
			candidates = append(candidates, *record)
		}
		return true, rows.Err()
	})
	if err != nil {
		return nil, errPlanStore
	}
	return candidates, nil
}

// FindAdmittedDeploymentCandidate applies the same candidate selection at one
// exact address. A nil result confirms absence in the WAL-confirmed snapshot.
func (r *PostgresDeploymentPodAdmissionReader) FindAdmittedDeploymentCandidate(ctx context.Context, installationID, clusterID, targetID, componentID, profileID string, address store.Address) (*DeploymentPodAdmission, error) {
	if r == nil || r.pool == nil || !validDeploymentCandidateScope(installationID, clusterID, targetID, componentID, profileID) ||
		!validDeploymentCandidateAddress(address) {
		return nil, errPlanStore
	}
	const lookup = `SELECT ` + deploymentPodAdmissionColumns + `
		FROM ONLY iori_workload_plan.deployment_pod_admissions WHERE ` + deploymentCandidateScope + `
		AND (` + deploymentCandidateAddress + `) = ($6, $7, $8, $9)
		ORDER BY ` + deploymentCandidateOrder + ` LIMIT 1`
	var record *DeploymentPodAdmission
	err := store.WithWAL(ctx, r.pool, r.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		record, err = scanDeploymentPodAdmission(tx.QueryRow(ctx, lookup, installationID, clusterID, targetID, componentID, profileID,
			address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID))
		return true, err
	})
	if err != nil {
		return nil, errPlanStore
	}
	return record, nil
}

// ReadDeploymentPodWitness exposes only the sealed evidence to the Pod verifier.
func (r *PostgresDeploymentPodAdmissionReader) ReadDeploymentPodWitness(ctx context.Context, installationID, clusterID, podUID string) ([]byte, error) {
	record, err := r.FindDeploymentPodAdmission(ctx, installationID, clusterID, podUID)
	if record == nil || err != nil {
		return nil, err
	}
	return record.Data, nil
}

func validDeploymentPodAdmissionKey(installationID, clusterID, podUID string) bool {
	return validDeploymentPodAdmissionOrigin(installationID, clusterID) && jwsv1.ValidID(podUID)
}

func validDeploymentPodAdmissionOrigin(installationID, clusterID string) bool {
	return jwsv1.ValidID(installationID) && !strings.Contains(installationID, "~") && jwsv1.ValidID(clusterID)
}

func validDeploymentCandidateScope(installationID, clusterID, targetID, componentID, profileID string) bool {
	return validDeploymentPodAdmissionOrigin(installationID, clusterID) && jwsv1.ValidID(targetID) && spec.ValidComponentID(componentID) &&
		jwsv1.ValidID(profileID) && !strings.Contains(profileID, "~")
}

func validDeploymentCandidateAddress(address store.Address) bool {
	return jwsv1.ValidID(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID)
}

func validDeploymentPodAdmission(record DeploymentPodAdmission) bool {
	return validDeploymentPodAdmissionKey(record.Selection.InstallationID, record.ClusterID, record.PodUID) &&
		effectreadback.ValidateWorkloadPlanSelection(record.Selection) == nil && record.Selection.ProfileID != "" &&
		len(record.Data) > 0 && len(record.Data) <= maxDeploymentPodAdmissionBytes
}

func findDeploymentPodAdmission(ctx context.Context, tx pgx.Tx, installationID, clusterID, podUID string) (*DeploymentPodAdmission, error) {
	const lookup = `SELECT ` + deploymentPodAdmissionColumns + `
		FROM iori_workload_plan.deployment_pod_admissions
		WHERE installation_id = $1 AND cluster_id = $2 AND pod_uid = $3`
	return scanDeploymentPodAdmission(tx.QueryRow(ctx, lookup, installationID, clusterID, podUID))
}

func scanDeploymentPodAdmission(row pgx.Row) (*DeploymentPodAdmission, error) {
	var record DeploymentPodAdmission
	selection := &record.Selection
	selection.Target.Kind = "workloads"
	address := &selection.Scope.Address
	err := row.Scan(
		&selection.InstallationID, &address.AccountID, &address.ProjectID, &address.ApplicationID, &address.EnvironmentID,
		&selection.Scope.AssignmentGeneration, &selection.Scope.SpecRevision, &selection.Scope.ProtectedTargetsDigest,
		&selection.Target.TargetID, &selection.ComponentID, &selection.ProfileID, &record.ClusterID, &record.PodUID, &record.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || !validDeploymentPodAdmission(record) {
		return nil, errPlanStore
	}
	return &record, nil
}

func checkDeploymentPodAdmissionReader(ctx context.Context, conn *pgx.Conn, readerLogin string) error {
	const query = `SELECT current_user = session_user AND login.rolcanlogin
		AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS other
			WHERE other.oid <> login.oid AND pg_catalog.pg_has_role(session_user, other.oid, 'MEMBER'))
		AND login.oid NOT IN (database.datdba, schema.nspowner, receipts.relowner, plans.relowner)
		AND NOT pg_catalog.has_database_privilege(session_user, database.oid, 'CREATE')
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'CREATE')
		AND receipts.relkind = 'r' AND receipts.relpersistence = 'p' AND NOT receipts.relrowsecurity
		AND plans.relkind = 'r' AND plans.relpersistence = 'p' AND NOT plans.relrowsecurity
		AND pg_catalog.has_table_privilege(session_user, receipts.oid, 'SELECT')
		AND NOT pg_catalog.has_table_privilege(session_user, receipts.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
		AND NOT pg_catalog.has_any_column_privilege(session_user, receipts.oid, 'INSERT, UPDATE, REFERENCES')
		AND pg_catalog.has_table_privilege(session_user, plans.oid, 'SELECT')
		AND NOT pg_catalog.has_any_column_privilege(session_user, plans.oid, 'INSERT, UPDATE, REFERENCES')
		AND NOT pg_catalog.has_table_privilege(session_user, plans.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS code WHERE code.pronamespace = schema.oid
			AND (login.oid = code.proowner OR pg_catalog.has_function_privilege(session_user, code.oid, 'EXECUTE')))
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
	FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_database AS database
	CROSS JOIN pg_catalog.pg_namespace AS schema
	JOIN pg_catalog.pg_class AS receipts ON receipts.relnamespace = schema.oid
	JOIN pg_catalog.pg_class AS plans ON plans.relnamespace = schema.oid
	WHERE login.rolname = session_user AND login.rolname = $1 AND database.datname = pg_catalog.current_database()
	AND schema.nspname = 'iori_workload_plan' AND receipts.relname = 'deployment_pod_admissions' AND plans.relname = 'approved_plans'`
	var allowed bool
	if err := conn.QueryRow(ctx, query, readerLogin).Scan(&allowed); err != nil || !allowed {
		return errPlanStore
	}
	return nil
}
