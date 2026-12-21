// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// InstalledDatabaseLogin checks the local DSN of a certificate-only Iori
// component. No server connection, password or alternate endpoint is needed.
func InstalledDatabaseLogin(config *pgxpool.Config, login string) bool {
	return DatabaseCertificateLogin(config, login) && config.ConnConfig.Database == "iori"
}

// DatabaseCertificateLogin checks a certificate-only login on one configured
// database endpoint. A separate journal may have its own database name.
func DatabaseCertificateLogin(config *pgxpool.Config, login string) bool {
	if config == nil || config.ConnConfig == nil || login == "" {
		return false
	}
	conn := config.ConnConfig
	tls := conn.TLSConfig
	return conn.Database != "" && conn.User == login && conn.Password == "" &&
		conn.Host != "" && len(conn.Fallbacks) == 0 && tls != nil && tls.RootCAs != nil &&
		!tls.InsecureSkipVerify && tls.ServerName == conn.Host && len(tls.Certificates) == 1 &&
		len(tls.Certificates[0].Certificate) > 0 && tls.Certificates[0].PrivateKey != nil
}

// DatabaseContract selects a fixed controller observation, never a database
// object or role supplied by the end user.
type DatabaseContract string

// Both sides name the complete embedded migration prefix. A different API
// binary cannot accidentally consume an observation of an older schema.
const (
	runtimeSchemaID                              = "c86e6f88fd6191c9fe2583486968760de9c78b3ad1e214068f8ce69fe7c758c5"
	ContractAPIRuntime          DatabaseContract = "api-runtime-" + runtimeSchemaID
	ContractAPIReport           DatabaseContract = "api-report-" + runtimeSchemaID
	ContractCLILogin            DatabaseContract = "cli-login"
	ContractFenceReader         DatabaseContract = "workload-fence-reader"
	ContractVaultRoute          DatabaseContract = "vault-route"
	ContractVaultWorkloadGuard  DatabaseContract = "vault-workload-guard"
	ContractProjectionReader    DatabaseContract = "vault-projection-reader"
	ContractWorkloadSnapshot    DatabaseContract = "workload-snapshot"
	ContractWorkloadPlan        DatabaseContract = "workload-plan"
	ContractDeploymentAdmission DatabaseContract = "deployment-admission"
	ContractJobReceiptWrite     DatabaseContract = "job-receipt-write"
	ContractJobReceiptRead      DatabaseContract = "job-receipt-read"
	ContractJobPlan             DatabaseContract = "job-plan"
	ContractBindingLease        DatabaseContract = "openbao-binding-lease"
	ContractJobPod              DatabaseContract = "job-pod"
	ContractJobActivation       DatabaseContract = "job-activation"
	ContractJobMigration        DatabaseContract = "job-migration"
	ContractJobOutcome          DatabaseContract = "job-outcome"
	ContractJobMigrationReader  DatabaseContract = "job-migration-reader"
)

func (c DatabaseContract) Valid() bool { return c.Login() != "" }

// Login returns the installed certificate login. Sharing a login does not
// grant access to the other contract using that login.
func (c DatabaseContract) Login() string {
	switch c {
	case ContractAPIReport:
		return "iori_api_report"
	case ContractAPIRuntime, ContractCLILogin:
		return "iori_api"
	case ContractFenceReader, ContractDeploymentAdmission:
		return "iori_workload_fence_reader"
	case ContractVaultRoute:
		return "iori_vault_route"
	case ContractVaultWorkloadGuard:
		return "iori_vault_workload_guard"
	case ContractProjectionReader:
		return "iori_vault_projection_proof"
	case ContractWorkloadSnapshot:
		return "iori_workload_readback"
	case ContractWorkloadPlan:
		return "iori_workload_plan"
	case ContractJobReceiptWrite:
		return "iori_job_issuance"
	case ContractJobReceiptRead:
		return "iori_job_issuance_reader"
	case ContractJobPlan:
		return "iori_job_plan"
	case ContractBindingLease:
		return "iori_db_order_lease"
	case ContractJobPod:
		return "iori_job_pod_reader"
	case ContractJobActivation:
		return "iori_job_activation"
	case ContractJobMigration:
		return "iori_job_migration"
	case ContractJobOutcome:
		return "iori_job_outcome_reader"
	case ContractJobMigrationReader:
		return "iori_job_migration_reader"
	default:
		return ""
	}
}

// Authentication is local to the connection. The controller owns ACLs,
// role attributes and schema checks. Use the same predicate for pool startup
// and in the WAL statement that binds a transaction to its actual backend.
const journalIdentity = `current_user = session_user AND session_user = $1
	AND pg_catalog.current_setting('search_path') = 'pg_catalog, pg_temp'
	AND pg_catalog.current_setting('server_encoding') = 'UTF8'
	AND pg_catalog.current_setting('session_replication_role') = 'origin'
	AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')`

func (c DatabaseContract) journal() bool {
	return c.Valid() && c != ContractCLILogin && c != ContractAPIRuntime && c != ContractAPIReport
}

// AuthenticateJournalSession authenticates one journal connection.
func AuthenticateJournalSession(ctx context.Context, conn QueryRower, contract DatabaseContract) error {
	if ctx == nil || conn == nil || !contract.journal() {
		return ErrWALSampleIneligible
	}
	const query = `SELECT ` + journalIdentity + `
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'`
	var ok bool
	if err := conn.QueryRow(ctx, query, contract.Login()).Scan(&ok); err != nil || !ok {
		return ErrWALSampleIneligible
	}
	return nil
}

type databaseContractSource interface {
	WALAuthority
	ForDatabaseContract(contract DatabaseContract, databaseOID, loginOID uint32) WALAuthority
}

// RequireDatabaseContract scopes every transaction on this handle. The
// database and login are resolved by the serving PostgreSQL connection,
// including on pooled sessions that predate the current publication.
func RequireDatabaseContract(authority WALAuthority, contract DatabaseContract) (WALAuthority, error) {
	source, ok := authority.(databaseContractSource)
	if !ok || source == nil || !contract.Valid() {
		return nil, ErrWALAuthorityUnavailable
	}
	return databaseContractAuthority{source: source, contract: contract}, nil
}

type databaseContractAuthority struct {
	source   databaseContractSource
	contract DatabaseContract
	reports  *pgxpool.Pool
}

// bind selects only the controller publication that matches this connection.
// No request may silently switch to an unrestricted WAL approval.
func (a databaseContractAuthority) bind(s databaseSession) (WALAuthority, error) {
	if s.databaseOID == 0 || s.loginOID == 0 {
		return nil, ErrWALSampleIneligible
	}
	bound := a.source.ForDatabaseContract(a.contract, s.databaseOID, s.loginOID)
	if bound == nil {
		return nil, ErrWALAuthorityUnavailable
	}
	return bound, nil
}

// A handle without a serving session must never yield an ordinary approval.
func (databaseContractAuthority) Open(context.Context, Primary) (WALApproval, error) {
	return WALApproval{}, ErrWALAuthorityUnavailable
}

func (databaseContractAuthority) Confirm(context.Context, WALApproval, WALBoundary) error {
	return ErrWALAuthorityUnavailable
}
