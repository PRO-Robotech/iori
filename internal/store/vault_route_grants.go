// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errVaultRouteGrants = errors.New("Vault attempt ledger schema or PostgreSQL permissions are unavailable")

// ObserveVaultRouteGrants returns the current database OID and the contract's
// PostgreSQL login OID when the installed ledger and the login's grants match
// the contract. The WAL observer resolves the objects by catalog OID without
// requiring access to the ledger schema.
func ObserveVaultRouteGrants(ctx context.Context, q QueryRower, contract DatabaseContract) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errVaultRouteGrants
	}
	if contract != ContractVaultRoute && contract != ContractVaultWorkloadGuard {
		return 0, 0, errVaultRouteGrants
	}

	const query = `WITH ledger_relations AS (
		SELECT relation.*
		FROM pg_catalog.pg_class AS relation
		JOIN pg_catalog.pg_namespace AS schema ON schema.oid = relation.relnamespace
		WHERE schema.nspname = 'iori_vault_route' AND relation.relname IN ('attempts', 'retention')
	)
	SELECT db.oid, login.oid
	FROM pg_catalog.pg_database AS db
	JOIN pg_catalog.pg_roles AS login ON login.rolname = $1
	JOIN pg_catalog.pg_roles AS runtime ON runtime.rolname = 'iori_vault_route_runtime'
	JOIN pg_catalog.pg_namespace AS schema ON schema.nspname = 'iori_vault_route'
	JOIN pg_catalog.pg_proc AS consume ON consume.pronamespace = schema.oid
		AND consume.proname = 'consume_attempt' AND consume.prokind = 'f' AND consume.pronargs = 3
		AND consume.proargtypes[0] = 'pg_catalog.text'::pg_catalog.regtype
		AND consume.proargtypes[1] = 'pg_catalog.uuid'::pg_catalog.regtype
		AND consume.proargtypes[2] = 'pg_catalog.timestamptz'::pg_catalog.regtype
	JOIN pg_catalog.pg_proc AS prune ON prune.pronamespace = schema.oid
		AND prune.proname = 'prune_attempts' AND prune.prokind = 'f' AND prune.pronargs = 1
		AND prune.proargtypes[0] = 'pg_catalog.int4'::pg_catalog.regtype
	JOIN pg_catalog.pg_namespace AS catalog ON catalog.nspname = 'pg_catalog'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = catalog.oid
		AND wal.proname = 'pg_control_system' AND wal.prokind = 'f' AND wal.pronargs = 0
	WHERE db.datname = pg_catalog.current_database()
		AND login.rolcanlogin AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS extra
			WHERE extra.oid NOT IN (login.oid,runtime.oid) AND pg_catalog.pg_has_role(login.oid,extra.oid,'MEMBER'))
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, schema.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(login.oid, consume.oid, 'EXECUTE')
		AND pg_catalog.has_function_privilege(login.oid, wal.oid, 'EXECUTE')
		AND (SELECT count(*) = 2 FROM ledger_relations
			WHERE relkind = 'r' AND relpersistence = 'p' AND NOT relrowsecurity)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(login.oid, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner', 'pg_read_all_data', 'pg_write_all_data',
					'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
				OR role.oid = db.datdba OR pg_catalog.has_database_privilege(role.oid, db.oid, 'CREATE')
				OR role.oid = schema.nspowner OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR role.oid IN (consume.proowner, prune.proowner)
				OR pg_catalog.has_function_privilege(role.oid, prune.oid, 'EXECUTE')
				OR EXISTS (
					SELECT FROM ledger_relations AS relation
					WHERE relation.relowner = role.oid
					OR pg_catalog.has_table_privilege(role.oid, relation.oid,
						'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
					OR pg_catalog.has_any_column_privilege(role.oid, relation.oid, 'SELECT, INSERT, UPDATE')
				)
			)
		)`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query, contract.Login()).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errVaultRouteGrants
	}
	return databaseOID, loginOID, nil
}
