// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckCLILoginRuntime verifies the installed session schema using the same
// restricted Iori writer login that will serve the ceremony.
func CheckCLILoginRuntime(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil || checkRuntime(ctx, pool) != nil {
		return errors.New("durable CLI sessions require the restricted Iori PostgreSQL writer")
	}
	const query = `SELECT count(*) = 2 AND bool_and(
		c.relkind = 'r' AND c.relpersistence = 'p' AND c.relowner = 'iori_owner'::pg_catalog.regrole
		AND c.relrowsecurity AND c.relforcerowsecurity
		AND pg_catalog.has_table_privilege(current_user, c.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(current_user, c.oid, 'INSERT')
		AND pg_catalog.has_table_privilege(current_user, c.oid, 'UPDATE')
		AND pg_catalog.has_table_privilege(current_user, c.oid, 'DELETE')
		AND NOT pg_catalog.has_table_privilege(current_user, c.oid, 'TRUNCATE, TRIGGER, MAINTAIN')
		AND NOT pg_catalog.has_table_privilege('iori_resolver', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
		AND EXISTS (SELECT FROM pg_catalog.pg_policy AS p WHERE p.polrelid = c.oid AND p.polname = 'cli_login_scope'
			AND p.polcmd = '*' AND p.polroles = ARRAY['iori_runtime'::pg_catalog.regrole::oid]
			AND p.polqual IS NOT NULL AND p.polwithcheck IS NOT NULL)
	) AND EXISTS (SELECT FROM pg_catalog.pg_proc AS prune
		WHERE prune.oid = pg_catalog.to_regprocedure('iori.prune_cli_login()') AND prune.prosecdef
		AND prune.proowner = 'iori_owner'::pg_catalog.regrole
		AND prune.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.has_function_privilege(current_user, prune.oid, 'EXECUTE')
		AND NOT pg_catalog.has_function_privilege('iori_resolver', prune.oid, 'EXECUTE'))
	FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
	WHERE n.nspname = 'iori' AND c.relname IN ('cli_login_sessions', 'cli_login_windows')`
	var ready bool
	if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		return errors.New("durable CLI session schema or PostgreSQL permissions are unavailable")
	}
	return nil
}
