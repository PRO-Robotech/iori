// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import "context"

// DatabaseContract selects a fixed controller observation, never a database
// object or role supplied by the end user.
type DatabaseContract string

const (
	ContractCLILogin            DatabaseContract = "cli-login"
	ContractFenceReader         DatabaseContract = "workload-fence-reader"
	ContractVaultRoute          DatabaseContract = "vault-route"
	ContractVaultWorkloadGuard  DatabaseContract = "vault-workload-guard"
	ContractProjectionReader    DatabaseContract = "vault-projection-reader"
	ContractWorkloadSnapshot    DatabaseContract = "workload-snapshot"
	ContractDeploymentAdmission DatabaseContract = "deployment-admission"
)

func (c DatabaseContract) Valid() bool { return c.Login() != "" }

// Login returns the installed certificate login. Sharing a login does not
// grant access to the other contract using that login.
func (c DatabaseContract) Login() string {
	switch c {
	case ContractCLILogin:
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
	default:
		return ""
	}
}

// AuthenticateJournalSession checks this connection only. The WAL controller
// reconciles the installed grants independently of application requests.
func AuthenticateJournalSession(ctx context.Context, conn QueryRower, contract DatabaseContract) error {
	if conn == nil || !contract.Valid() || contract == ContractCLILogin {
		return ErrWALSampleIneligible
	}
	const query = `SELECT current_user = session_user AND login.rolcanlogin
		AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
		AND pg_catalog.current_setting('search_path') = 'pg_catalog, pg_temp'
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('session_replication_role') = 'origin'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
	FROM pg_catalog.pg_roles AS login
	WHERE login.rolname = session_user AND login.rolname = $1`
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
}

// A handle without a serving session must never yield an ordinary approval.
func (databaseContractAuthority) Open(context.Context, Primary) (WALApproval, error) {
	return WALApproval{}, ErrWALAuthorityUnavailable
}

func (databaseContractAuthority) Confirm(context.Context, WALApproval, WALBoundary) error {
	return ErrWALAuthorityUnavailable
}
