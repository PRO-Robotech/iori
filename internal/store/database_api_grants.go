// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/deploy/postgresql"
)

var errDatabaseAPIGrants = errors.New("database API functions are unavailable")

// ConfirmDatabaseAPIGrants is a read-only controller observation. Resolve
// signatures from the catalog by OID so the observer needs neither USAGE on
// application schemas nor access to the service login or its credentials.
func ConfirmDatabaseAPIGrants(ctx context.Context, observer QueryRower) error {
	if ctx == nil || observer == nil {
		return errDatabaseAPIGrants
	}
	const query = `WITH available AS (
		SELECT pg_catalog.format('%I.%I(%s)', n.nspname, fn.proname,
			pg_catalog.replace(pg_catalog.oidvectortypes(fn.proargtypes), ', ', ',')) AS signature
		FROM pg_catalog.pg_proc AS fn
		JOIN pg_catalog.pg_namespace AS n ON n.oid = fn.pronamespace
		WHERE n.nspname IN ('iori','iori_database_enrollment') AND fn.prokind = 'f'
			AND pg_catalog.has_schema_privilege('iori_api', n.oid, 'USAGE')
			AND pg_catalog.has_function_privilege('iori_api', fn.oid, 'EXECUTE')
	)
	SELECT NOT EXISTS (SELECT pg_catalog.unnest($1::text[]) EXCEPT SELECT signature FROM available)`
	signatures := []string{
		"iori.submit_database_enrollment_witness(iori.database_enrollment_witnesses,timestamp with time zone)",
		"iori_database_enrollment.read_witness(text,text,text,text,text,uuid)",
		"iori.submit_database_binding_control(iori.database_binding_control)",
		"iori.read_database_binding_control(text,uuid,numeric)",
		"iori.claim_database_binding_control(text,uuid,numeric)",
		"iori.complete_database_binding_control(text,uuid,uuid,numeric,bytea,bytea,timestamp with time zone)",
		"iori.submit_database_publication_read(iori.database_publication_reads)",
		"iori.read_database_publication_read(text,text,text,text,text,uuid,numeric)",
		"iori.claim_database_publication_read(text,text,text,text,text,uuid,numeric)",
		"iori.complete_database_publication_read(text,text,text,text,text,uuid,uuid,numeric,bytea,bytea,timestamp with time zone)",
		"iori.record_database_publication_activation(iori.database_publication_activations,boolean)",
		"iori.read_database_publication_activation(text,text,text,text,text,uuid,numeric)",
	}
	var valid bool
	if err := observer.QueryRow(ctx, query, signatures).Scan(&valid); err != nil || !valid {
		return errDatabaseAPIGrants
	}
	return nil
}

// ConfirmMigrationAPIGrants runs only in the controller. The operator login
// needs catalog access, never SELECT on a journal or EXECUTE on its functions.
func ConfirmMigrationAPIGrants(ctx context.Context, observer QueryRower) error {
	if ctx == nil || observer == nil {
		return ErrWALUnavailable
	}
	contracts, ok := postgresql.MigrationAccessContracts()
	if !ok {
		return ErrWALUnavailable
	}
	const signature = `SELECT fn.proowner = owner.oid AND NOT owner.rolcanlogin
		AND NOT fn.prosecdef AND fn.proisstrict AND fn.provolatile = 's' AND NOT fn.proretset
		AND fn.prokind = 'f' AND fn.prorettype = fn.proargtypes[0]
		AND fn.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
		AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
		AND pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')) = $3::bytea
		AND pg_catalog.has_schema_privilege(login.oid, ns.oid, 'USAGE')
		AND NOT pg_catalog.has_schema_privilege(login.oid, ns.oid, 'CREATE')
		AND pg_catalog.has_function_privilege(login.oid, fn.oid, 'EXECUTE')
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(ns.nspacl, pg_catalog.acldefault('n', ns.nspowner))) AS acl
			WHERE acl.grantee <> owner.oid AND (acl.grantee <> login.oid OR acl.privilege_type <> 'USAGE' OR acl.is_grantable))
		AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(coalesce(fn.proacl, pg_catalog.acldefault('f', fn.proowner))) AS acl
			WHERE acl.grantee <> owner.oid AND (acl.grantee <> login.oid OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable))
		AND (SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace = ns.oid) = 3
	FROM pg_catalog.pg_namespace AS ns
	JOIN pg_catalog.pg_roles AS owner ON owner.oid = ns.nspowner AND owner.rolname = 'iori_job_migration_owner'
	JOIN pg_catalog.pg_roles AS login ON login.rolname = 'iori_api'
	JOIN pg_catalog.pg_proc AS fn ON fn.pronamespace = ns.oid AND fn.proname = $1 AND fn.pronargs = 1
		AND fn.proargtypes[0] = pg_catalog.to_regtype('pg_catalog.' || $2::text)
	WHERE ns.nspname = 'iori_job_migration_access' AND (`
	for _, contract := range contracts {
		var valid bool
		if err := observer.QueryRow(ctx, signature+contract.Predicate+")", contract.Name, contract.Argument, contract.BodySHA256[:]).Scan(&valid); err != nil || !valid {
			return ErrWALUnavailable
		}
	}
	return nil
}
