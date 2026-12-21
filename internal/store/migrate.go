package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/20261128010000_dl01.sql
var dl01SQL string

//go:embed migrations/20261128020000_registration_reservations.sql
var reservationSQL string

//go:embed migrations/20261128030000_registration_confirmations.sql
var confirmationSQL string

//go:embed migrations/20261128040000_audit_reads.sql
var auditSQL string

//go:embed migrations/20261128050000_controller_assignments.sql
var assignmentSQL string

//go:embed migrations/20261128060000_assignment_barriers.sql
var barrierSQL string

//go:embed migrations/20261128070000_route_retirements.sql
var routeRetirementSQL string

//go:embed migrations/20261128080000_status_observations.sql
var statusObservationSQL string

//go:embed migrations/20261128090000_job_runs.sql
var jobRunsSQL string

//go:embed migrations/20261128100000_vault_intents.sql
var vaultIntentsSQL string

//go:embed migrations/20261128110000_runtime_readiness.sql
var runtimeReadinessSQL string

//go:embed migrations/20261128120000_trusted_build_policy.sql
var trustedBuildPolicySQL string

//go:embed migrations/20261205010000_request_quotas.sql
var requestQuotasSQL string

//go:embed migrations/20261205020000_operation_ids.sql
var operationIDsSQL string

//go:embed migrations/20261205030000_workload_retirements.sql
var workloadRetirementsSQL string

//go:embed migrations/20261205120000_workload_retirement_settlements.sql
var workloadRetirementSettlementsSQL string

//go:embed migrations/20261207130000_vault_published_inventory.sql
var vaultPublishedInventorySQL string

//go:embed migrations/20261208010000_trusted_build_transitions.sql
var trustedBuildTransitionsSQL string

//go:embed migrations/20261208020000_trusted_build_evidence_scope.sql
var trustedBuildEvidenceScopeSQL string

//go:embed migrations/20261208030000_trusted_build_owner_fences.sql
var trustedBuildOwnerFencesSQL string

//go:embed migrations/20261208040000_trusted_build_policy_digest.sql
var trustedBuildPolicyDigestSQL string

//go:embed migrations/20261211010000_database_requests.sql
var databaseRequestsSQL string

//go:embed migrations/20261215010000_vault_projection_project_index.sql
var vaultProjectionProjectIndexSQL string

//go:embed migrations/20261215020000_cli_login_sessions.sql
var cliLoginSessionsSQL string

//go:embed migrations/20261215030000_controller_project_discovery.sql
var controllerProjectDiscoverySQL string

//go:embed migrations/20261215040000_initial_workload_placements.sql
var initialWorkloadPlacementsSQL string

//go:embed migrations/20261215050000_installation_controller_projects.sql
var installationControllerProjectsSQL string

//go:embed migrations/20261215060000_native_registration_confirmations.sql
var nativeRegistrationConfirmationsSQL string

//go:embed migrations/20261216010000_workload_enrollments.sql
var workloadEnrollmentsSQL string

//go:embed migrations/20261216020000_workload_enrollment_history.sql
var workloadEnrollmentHistorySQL string

//go:embed migrations/20261216040000_vault_registration_receipts.sql
var vaultRegistrationReceiptsSQL string

//go:embed migrations/20261216050000_vault_human_projection.sql
var vaultHumanProjectionSQL string

//go:embed migrations/20261219010000_database_order_scope_provider.sql
var databaseOrderScopeProviderSQL string

//go:embed migrations/20261220010000_reservation_recovery.sql
var reservationRecoverySQL string

//go:embed migrations/20261220020000_environment_reservation_deletion.sql
var environmentReservationDeletionSQL string

//go:embed migrations/20261220030000_workload_usage_observations.sql
var workloadUsageObservationsSQL string

//go:embed migrations/20261220040000_environment_withdrawal.sql
var environmentWithdrawalSQL string

//go:embed migrations/20261220050000_installation_job_assignments.sql
var installationJobAssignmentsSQL string

//go:embed migrations/20261220160000_application_image_imports.sql
var applicationImageImportsSQL string

//go:embed migrations/20261220193000_application_image_import_cleanup.sql
var applicationImageImportCleanupSQL string

//go:embed migrations/20261220213000_managed_https_issuers.sql
var managedHTTPSIssuersSQL string

//go:embed migrations/20261220214500_cnpg_kind_writer_fence.sql
var cnpgKindWriterFenceSQL string

//go:embed migrations/20261220220000_cnpg_kind_writer_guard.sql
var cnpgKindWriterGuardSQL string

//go:embed migrations/20261220221000_database_enrollment_witnesses.sql
var databaseEnrollmentWitnessesSQL string

//go:embed migrations/20261220222000_cnpg_kind_create_audit.sql
var cnpgKindCreateAuditSQL string

//go:embed migrations/20261220224000_cnpg_kind_qualification_capture.sql
var cnpgKindQualificationCaptureSQL string

//go:embed migrations/20261220225000_database_publication_activations.sql
var databasePublicationActivationsSQL string

//go:embed migrations/20261220232000_database_publication_reads.sql
var databasePublicationReadsSQL string

//go:embed migrations/20261220233000_database_binding_control.sql
var databaseBindingControlSQL string

//go:embed migrations/20261221140000_runtime_readiness.sql
var runtimeObserverReadinessSQL string

const (
	migrationLock                    int64 = 0x694f52494d494752
	vaultPublishedInventoryVersion         = 20261207130000
	trustedBuildTransitionsVersion         = 20261208010000
	trustedBuildEvidenceScopeVersion       = 20261208020000
	trustedBuildOwnerFencesVersion         = 20261208030000
	trustedBuildPolicyDigestVersion        = 20261208040000
)

type migration struct {
	version int64
	sql     string
}

var migrations = []migration{
	{20261128010000, dl01SQL},
	{20261128020000, reservationSQL},
	{20261128030000, confirmationSQL},
	{20261128040000, auditSQL},
	{20261128050000, assignmentSQL},
	{20261128060000, barrierSQL},
	{20261128070000, routeRetirementSQL},
	{20261128080000, statusObservationSQL},
	{20261128090000, jobRunsSQL},
	{20261128100000, vaultIntentsSQL},
	{20261128110000, runtimeReadinessSQL},
	{20261128120000, trustedBuildPolicySQL},
	{20261205010000, requestQuotasSQL},
	{20261205020000, operationIDsSQL},
	{20261205030000, workloadRetirementsSQL},
	{20261205120000, workloadRetirementSettlementsSQL},
	{vaultPublishedInventoryVersion, vaultPublishedInventorySQL},
	{trustedBuildTransitionsVersion, trustedBuildTransitionsSQL},
	{trustedBuildEvidenceScopeVersion, trustedBuildEvidenceScopeSQL},
	{trustedBuildOwnerFencesVersion, trustedBuildOwnerFencesSQL},
	{trustedBuildPolicyDigestVersion, trustedBuildPolicyDigestSQL},
	{20261211010000, databaseRequestsSQL},
	{20261215010000, vaultProjectionProjectIndexSQL},
	{20261215020000, cliLoginSessionsSQL},
	{20261215030000, controllerProjectDiscoverySQL},
	{20261215040000, initialWorkloadPlacementsSQL},
	{20261215050000, installationControllerProjectsSQL},
	{20261215060000, nativeRegistrationConfirmationsSQL},
	{20261216010000, workloadEnrollmentsSQL},
	{20261216020000, workloadEnrollmentHistorySQL},
	{20261216040000, vaultRegistrationReceiptsSQL},
	{20261216050000, vaultHumanProjectionSQL},
	{20261219010000, databaseOrderScopeProviderSQL},
	{20261220010000, reservationRecoverySQL},
	{20261220020000, environmentReservationDeletionSQL},
	{20261220030000, workloadUsageObservationsSQL},
	{20261220040000, environmentWithdrawalSQL},
	{20261220050000, installationJobAssignmentsSQL},
	{20261220160000, applicationImageImportsSQL},
	{20261220193000, applicationImageImportCleanupSQL},
	{20261220213000, managedHTTPSIssuersSQL},
	{20261220214500, cnpgKindWriterFenceSQL},
	{20261220220000, cnpgKindWriterGuardSQL},
	{20261220221000, databaseEnrollmentWitnessesSQL},
	{20261220222000, cnpgKindCreateAuditSQL},
	{20261220224000, cnpgKindQualificationCaptureSQL},
	{20261220225000, databasePublicationActivationsSQL},
	{20261220232000, databasePublicationReadsSQL},
	{20261220233000, databaseBindingControlSQL},
	{20261221140000, runtimeObserverReadinessSQL},
}

func runtimeMigrationDigest() [sha256.Size]byte {
	digest := sha256.New()
	var version [8]byte
	for _, m := range migrations {
		binary.BigEndian.PutUint64(version[:], uint64(m.version))
		checksum := sha256.Sum256([]byte(m.sql))
		digest.Write(version[:])
		digest.Write(checksum[:])
	}
	return [sha256.Size]byte(digest.Sum(nil))
}

// Migrate applies pending embedded schema migrations using an administrative connection.
func Migrate(ctx context.Context, db *pgxpool.Pool) error {
	return runMigration(ctx, db, false)
}

// Rollback removes the Iori schema and its data. Shared NOLOGIN group roles are
// retained because they can be in use by another database in the same cluster.
func Rollback(ctx context.Context, db *pgxpool.Pool) error {
	return runMigration(ctx, db, true)
}

func runMigration(ctx context.Context, db *pgxpool.Pool, rollback bool) error {
	var options pgx.TxOptions
	if !rollback {
		// Backfills must see any writer that committed before the table locks
		// were acquired, even though the migration ledger is read first.
		options.IsoLevel = pgx.ReadCommitted
	}
	tx, err := db.BeginTx(ctx, options)
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1)`, migrationLock); err != nil {
		return fmt.Errorf("lock schema migration: %w", err)
	}
	applied, err := appliedMigrations(ctx, tx, nil)
	if err != nil {
		return err
	}
	if rollback {
		for i := applied - 1; i >= 0; i-- {
			m := migrations[i]
			if err := m.run(ctx, tx, true); err != nil {
				return err
			}
			if i > 0 {
				if _, err := tx.Exec(ctx, `DELETE FROM iori.schema_migrations WHERE version = $1`, m.version); err != nil {
					return fmt.Errorf("remove migration %d from ledger: %w", m.version, err)
				}
			}
		}
	} else {
		for _, m := range migrations[applied:] {
			if err := m.run(ctx, tx, false); err != nil {
				return err
			}
			checksum := sha256.Sum256([]byte(m.sql))
			if _, err := tx.Exec(ctx, `INSERT INTO iori.schema_migrations (version, checksum) VALUES ($1, $2)`,
				m.version, checksum[:]); err != nil {
				return fmt.Errorf("record migration %d: %w", m.version, err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit schema migration: %w", err)
	}
	return nil
}

func (m migration) run(ctx context.Context, tx pgx.Tx, rollback bool) error {
	up, down, ok := strings.Cut(m.sql, "-- +goose Down\n")
	if !ok {
		return fmt.Errorf("migration %d has no down section", m.version)
	}
	sql, action := up, "apply"
	if rollback {
		sql, action = down, "roll back"
	}
	if _, err := tx.Exec(ctx, sql); err != nil {
		return fmt.Errorf("%s migration %d: %w", action, m.version, err)
	}
	return nil
}

// The migrator checks the entire ledger, including unexpected newer versions.
// A cap is used by tests of historical upgrade boundaries.
func appliedMigrations(ctx context.Context, tx pgx.Tx, maxVersion *int64) (int, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('iori.schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return 0, fmt.Errorf("inspect schema version: %w", err)
	}
	if !exists {
		return 0, nil
	}
	rows, err := tx.Query(ctx, `SELECT version, checksum FROM iori.schema_migrations
		WHERE $1::bigint IS NULL OR version <= $1 ORDER BY version`, maxVersion)
	if err != nil {
		return 0, fmt.Errorf("query applied migrations: %w", err)
	}
	defer rows.Close()
	applied := 0
	for rows.Next() {
		var version int64
		var stored []byte
		if err := rows.Scan(&version, &stored); err != nil {
			return 0, fmt.Errorf("read applied migration: %w", err)
		}
		if applied >= len(migrations) || version != migrations[applied].version {
			return 0, fmt.Errorf("unexpected applied migration %d", version)
		}
		checksum := sha256.Sum256([]byte(migrations[applied].sql))
		if !bytes.Equal(stored, checksum[:]) {
			return 0, fmt.Errorf("applied migration %d checksum differs", version)
		}
		applied++
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read applied migrations: %w", err)
	}
	if applied == 0 {
		return 0, errors.New("Iori migration ledger is empty")
	}
	return applied, nil
}
