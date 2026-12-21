// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
)

var errBindingLeaseGrants = errors.New("OpenBao binding lease schema or PostgreSQL permissions are unavailable")

// ObserveBindingLeaseGrants identifies the installed signer login when its
// registry access is limited to the three lease functions.
func ObserveBindingLeaseGrants(ctx context.Context, q QueryRower) (uint32, uint32, error) {
	if ctx == nil || q == nil {
		return 0, 0, errBindingLeaseGrants
	}
	// Look up exact signatures through pg_catalog so the controller does not
	// need USAGE in the lease schema.
	const query = `WITH login AS (
		SELECT oid, rolcanlogin FROM pg_catalog.pg_roles WHERE rolname = $1::pg_catalog.name
	), members AS (
		SELECT r.oid, r.rolname, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication
		FROM pg_catalog.pg_roles AS r CROSS JOIN login
		WHERE pg_catalog.pg_has_role(login.oid, r.oid, 'MEMBER')
	), lease_schema AS (
		SELECT oid, nspowner FROM pg_catalog.pg_namespace WHERE nspname = 'iori_openbao_lease'
	), lease_functions AS (
		SELECT p.* FROM pg_catalog.pg_proc AS p JOIN lease_schema AS s ON s.oid = p.pronamespace
	), argument_types AS (
		SELECT 'pg_catalog.uuid'::pg_catalog.regtype::pg_catalog.oid AS uuid,
			'pg_catalog.bytea'::pg_catalog.regtype::pg_catalog.oid AS bytes,
			'pg_catalog.int4'::pg_catalog.regtype::pg_catalog.oid AS seconds,
			'pg_catalog.timestamptz'::pg_catalog.regtype::pg_catalog.oid AS instant
	), signatures AS (
		SELECT f.* FROM argument_types AS a CROSS JOIN LATERAL (VALUES
			('reserve', ARRAY[a.uuid, a.bytes, a.seconds, a.instant], ARRAY[a.instant, a.instant], ARRAY['issued_at', 'valid_until']),
			('read_data', ARRAY[a.uuid, a.bytes], ARRAY[a.bytes, a.bytes], ARRAY['encoded_pin', 'pin_digest']),
			('reserve_data', ARRAY[a.uuid, a.bytes, a.bytes, a.seconds], ARRAY[a.instant, a.instant], ARRAY['issued_at', 'valid_until'])
		) AS f(name, arguments, output_types, output_names)
	), signer_functions AS (
		SELECT p.oid FROM lease_functions AS p
		JOIN signatures AS f ON p.proname = f.name::pg_catalog.name
			AND ARRAY(SELECT pg_catalog.unnest(p.proargtypes)) = f.arguments
		CROSS JOIN lease_schema AS s
		WHERE p.proowner = s.nspowner AND p.prokind = 'f' AND p.prosecdef
			AND p.proretset AND p.prorettype = 'pg_catalog.record'::pg_catalog.regtype
			AND p.proallargtypes = f.arguments || f.output_types
			AND p.proargnames[p.pronargs + 1:p.pronargs + 2] = f.output_names
			AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
	)
	SELECT db.oid, login.oid FROM pg_catalog.pg_database AS db
	CROSS JOIN login CROSS JOIN lease_schema AS s
	JOIN pg_catalog.pg_roles AS signer ON signer.rolname = 'iori_openbao_lease_signer'
	JOIN pg_catalog.pg_proc AS wal ON wal.pronamespace = 'pg_catalog'::pg_catalog.regnamespace
		AND wal.proname = 'pg_control_system' AND wal.prokind = 'f' AND wal.pronargs = 0
	WHERE db.datname = pg_catalog.current_database()
		AND login.rolcanlogin AND NOT signer.rolcanlogin AND pg_catalog.pg_has_role(login.oid, signer.oid, 'USAGE')
		AND pg_catalog.has_database_privilege(login.oid, db.oid, 'CONNECT')
		AND pg_catalog.has_schema_privilege(login.oid, s.oid, 'USAGE')
		AND pg_catalog.has_function_privilege(login.oid, wal.oid, 'EXECUTE')
		AND (SELECT count(*) FROM signer_functions AS f WHERE pg_catalog.has_function_privilege(login.oid, f.oid, 'EXECUTE')) = 3
		AND (SELECT count(*) FROM pg_catalog.pg_class AS r WHERE r.relnamespace = s.oid
			AND r.relname IN ('generations', 'bindings') AND r.relkind = 'r' AND r.relpersistence = 'p' AND r.relowner = s.nspowner) = 2
		AND NOT EXISTS (SELECT FROM members AS m WHERE m.rolname NOT IN ($1::pg_catalog.name, signer.rolname)
			OR m.rolsuper OR m.rolbypassrls OR m.rolcreaterole OR m.rolcreatedb OR m.rolreplication
			OR pg_catalog.has_database_privilege(m.oid, db.oid, 'CREATE') OR pg_catalog.has_schema_privilege(m.oid, s.oid, 'CREATE'))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS a JOIN members AS m ON a.member = m.oid WHERE a.admin_option)
		AND NOT EXISTS (SELECT FROM lease_functions AS p CROSS JOIN members AS m
			WHERE p.oid NOT IN (SELECT oid FROM signer_functions) AND pg_catalog.has_function_privilege(m.oid, p.oid, 'EXECUTE'))
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS r CROSS JOIN members AS m
			WHERE r.relnamespace = s.oid AND r.relkind IN ('r', 'p', 'v', 'm', 'f')
			AND (pg_catalog.has_table_privilege(m.oid, r.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN')
				OR pg_catalog.has_any_column_privilege(m.oid, r.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))`
	var databaseOID, loginOID uint32
	if err := q.QueryRow(ctx, query, ContractBindingLease.Login()).Scan(&databaseOID, &loginOID); err != nil || databaseOID == 0 || loginOID == 0 {
		return 0, 0, errBindingLeaseGrants
	}
	return databaseOID, loginOID, nil
}
