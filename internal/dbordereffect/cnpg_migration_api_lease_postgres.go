// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NewCNPGMigrationAPILeaseReader uses the API's existing pool. Its only access
// to the migration journal is one complete request read back through WAL.
func NewCNPGMigrationAPILeaseReader(ctx context.Context, pool *pgxpool.Pool, authority store.WALAuthority) (ReadCNPGMigrationLease, error) {
	if ctx == nil || ctx.Err() != nil || pool == nil || authority == nil || checkCNPGMigrationAPIReader(ctx, pool) != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return func(ctx context.Context, request CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
		return readCNPGMigrationLease(ctx, pool, authority, request,
			`SELECT lease_version, lease_phase, lease_oid FROM iori_job_migration_api.read_lease($1)`,
			func(ctx context.Context, tx pgx.Tx) error { return checkCNPGMigrationAPIReader(ctx, tx) })
	}, nil
}

func checkCNPGMigrationAPIReader(ctx context.Context, conn interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	const contract = `
SELECT current_user = session_user AND current_user = 'iori_api' AND current_database() = 'iori'
       AND NOT pg_is_in_recovery() AND login.rolcanlogin AND NOT owner.rolcanlogin AND NOT runtime.rolcanlogin
       AND pg_has_role(login.oid, runtime.oid, 'USAGE') AND NOT pg_has_role(login.oid, owner.oid, 'MEMBER')
       AND NOT EXISTS (
           SELECT FROM pg_roles AS r WHERE r.oid IN (login.oid, owner.oid, runtime.oid)
             AND (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
       AND api.nspowner = owner.oid AND source.nspowner = owner.oid AND journal.relowner = owner.oid
       AND journal.relkind = 'r' AND journal.relpersistence = 'p' AND NOT journal.relrowsecurity
       AND has_schema_privilege(login.oid, api.oid, 'USAGE')
       AND has_function_privilege(login.oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
       AND NOT has_schema_privilege(login.oid, api.oid, 'CREATE')
       AND NOT EXISTS (
           SELECT FROM aclexplode(coalesce(api.nspacl, acldefault('n', api.nspowner))) AS x
           WHERE x.grantee <> owner.oid AND (x.grantee <> runtime.oid OR x.privilege_type <> 'USAGE' OR x.is_grantable))
       AND NOT has_schema_privilege(login.oid, source.oid, 'USAGE')
       AND NOT has_table_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
       AND NOT has_any_column_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
       AND NOT EXISTS (SELECT FROM pg_proc AS prior WHERE prior.pronamespace = source.oid
                       AND has_function_privilege(login.oid, prior.oid, 'EXECUTE'))
       AND (SELECT count(*) FROM pg_proc AS fn WHERE fn.pronamespace = api.oid) = 1
       AND reader.proowner = owner.oid
       AND reader.prosecdef AND reader.proisstrict AND reader.proretset AND reader.prokind = 'f' AND reader.provolatile = 's'
       AND reader.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
       AND reader.prolang = (SELECT oid FROM pg_language WHERE lanname = 'sql')
       AND encode(sha256(convert_to(reader.prosrc, 'UTF8')), 'hex') =
           '58236e68211a6f430bb6729e24150e72e8284d1417eda5e71fa1c72e150caefc'
       AND has_function_privilege(login.oid, reader.oid, 'EXECUTE')
       AND NOT EXISTS (
           SELECT FROM aclexplode(coalesce(reader.proacl, acldefault('f', reader.proowner))) AS x
           WHERE x.grantee <> owner.oid AND (x.grantee <> runtime.oid OR x.privilege_type <> 'EXECUTE' OR x.is_grantable))
FROM pg_roles AS login CROSS JOIN pg_roles AS runtime CROSS JOIN pg_roles AS owner
JOIN pg_namespace AS source ON source.nspowner = owner.oid AND source.nspname = 'iori_job_migration'
JOIN pg_namespace AS api ON api.nspowner = owner.oid AND api.nspname = 'iori_job_migration_api'
JOIN pg_class AS journal ON journal.relnamespace = source.oid AND journal.relname = 'leases'
JOIN pg_proc AS reader ON reader.pronamespace = api.oid AND reader.oid = to_regprocedure('iori_job_migration_api.read_lease(jsonb)')
WHERE login.rolname = session_user AND runtime.rolname = 'iori_runtime' AND owner.rolname = 'iori_job_migration_owner'`
	var ok bool
	if err := conn.QueryRow(ctx, contract).Scan(&ok); err != nil || !ok {
		return dborderowner.ErrUnavailable
	}
	return nil
}
