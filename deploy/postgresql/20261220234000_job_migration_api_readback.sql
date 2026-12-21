-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $owner$
BEGIN
    IF current_user <> 'iori_job_migration_owner'
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_class
                      WHERE oid = 'iori_job_migration.leases'::regclass AND relowner = current_user::regrole) THEN
        RAISE EXCEPTION 'migration API readback requires the migration journal owner';
    END IF;
END
$owner$;

CREATE SCHEMA iori_job_migration_api;
REVOKE ALL ON SCHEMA iori_job_migration_api FROM PUBLIC;

CREATE FUNCTION iori_job_migration_api.read_lease(body jsonb)
RETURNS TABLE (lease_version bigint, lease_phase text, lease_oid bigint)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $read_api$
    SELECT version, phase, login_oid FROM iori_job_migration.leases
    WHERE session_user = 'iori_api' AND NOT pg_catalog.pg_is_in_recovery()
      AND jsonb_typeof(body) = 'object' AND octet_length(body::text) < 16384
      AND decision_id = CASE WHEN (body #>> '{Key,DecisionID}') COLLATE "C" ~
          '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
          THEN (body #>> '{Key,DecisionID}')::uuid END
      AND request = body
      AND expires_at = CASE WHEN pg_catalog.pg_input_is_valid(body->>'ExpiresAt', 'timestamp with time zone')
          THEN (body->>'ExpiresAt')::timestamptz END
$read_api$;

REVOKE ALL ON FUNCTION iori_job_migration_api.read_lease(jsonb) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_migration_api TO iori_api;
GRANT EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) TO iori_api;

-- Only the API can pass an argument through this schema. The directory
-- observer reads the same catalog predicates without access to the journal.
CREATE SCHEMA iori_job_migration_access;
REVOKE ALL ON SCHEMA iori_job_migration_access FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_migration_access TO iori_api;

-- Authorize the argument in the same statement and snapshot as the operation.
CREATE FUNCTION iori_job_migration_access.lease(argument jsonb) RETURNS jsonb
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog, pg_temp
AS $access$
BEGIN
    IF current_user <> session_user OR session_user <> 'iori_api' OR NOT coalesce((
-- begin catalog predicate
SELECT pg_catalog.current_database() = 'iori' AND NOT pg_catalog.pg_is_in_recovery()
       AND login.rolcanlogin AND NOT owner.rolcanlogin AND NOT runtime.rolcanlogin
       AND pg_catalog.pg_has_role(login.oid, runtime.oid, 'USAGE') AND NOT pg_catalog.pg_has_role(login.oid, owner.oid, 'MEMBER')
       AND NOT EXISTS (
           SELECT FROM pg_catalog.pg_roles AS r WHERE r.oid IN (login.oid, owner.oid, runtime.oid)
             AND (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))
       AND api.nspowner = owner.oid AND source.nspowner = owner.oid AND journal.relowner = owner.oid
       AND journal.relkind = 'r' AND journal.relpersistence = 'p' AND NOT journal.relrowsecurity
       AND pg_catalog.has_schema_privilege(login.oid, api.oid, 'USAGE')
       AND pg_catalog.has_function_privilege(login.oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
       AND NOT pg_catalog.has_schema_privilege(login.oid, api.oid, 'CREATE')
       AND NOT EXISTS (
           SELECT FROM pg_catalog.aclexplode(coalesce(api.nspacl, pg_catalog.acldefault('n', api.nspowner))) AS x
           WHERE x.grantee <> owner.oid AND (x.grantee <> login.oid OR x.privilege_type <> 'USAGE' OR x.is_grantable))
       AND NOT pg_catalog.has_schema_privilege(login.oid, source.oid, 'USAGE')
       AND NOT pg_catalog.has_table_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
       AND NOT pg_catalog.has_any_column_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
       AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS prior WHERE prior.pronamespace = source.oid
                       AND pg_catalog.has_function_privilege(login.oid, prior.oid, 'EXECUTE'))
       AND (SELECT count(*) FROM pg_catalog.pg_proc AS fn WHERE fn.pronamespace = api.oid) = 1
       AND reader.proowner = owner.oid
       AND reader.prosecdef AND reader.proisstrict AND reader.proretset AND reader.prokind = 'f' AND reader.provolatile = 's'
       AND reader.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
       AND reader.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'sql')
       AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(reader.prosrc, 'UTF8')), 'hex') =
           '58236e68211a6f430bb6729e24150e72e8284d1417eda5e71fa1c72e150caefc'
       AND pg_catalog.has_function_privilege(login.oid, reader.oid, 'EXECUTE')
       AND NOT EXISTS (
           SELECT FROM pg_catalog.aclexplode(coalesce(reader.proacl, pg_catalog.acldefault('f', reader.proowner))) AS x
           WHERE x.grantee <> owner.oid AND (x.grantee <> login.oid OR x.privilege_type <> 'EXECUTE' OR x.is_grantable))
FROM pg_catalog.pg_roles AS login CROSS JOIN pg_catalog.pg_roles AS runtime CROSS JOIN pg_catalog.pg_roles AS owner
JOIN pg_catalog.pg_namespace AS source ON source.nspowner = owner.oid AND source.nspname = 'iori_job_migration'
JOIN pg_catalog.pg_namespace AS api ON api.nspowner = owner.oid AND api.nspname = 'iori_job_migration_api'
JOIN pg_catalog.pg_class AS journal ON journal.relnamespace = source.oid AND journal.relname = 'leases'
JOIN pg_catalog.pg_proc AS reader ON reader.pronamespace = api.oid AND reader.proname = 'read_lease'
   AND reader.pronargs = 1 AND reader.proargtypes[0] = 'pg_catalog.jsonb'::pg_catalog.regtype
WHERE login.rolname = 'iori_api' AND runtime.rolname = 'iori_runtime' AND owner.rolname = 'iori_job_migration_owner'
-- end catalog predicate
    ), false) THEN
        RAISE EXCEPTION 'migration lease access unavailable' USING ERRCODE = '42501';
    END IF;
    RETURN argument;
END
$access$;
REVOKE ALL ON FUNCTION iori_job_migration_access.lease(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_job_migration_access.lease(jsonb) TO iori_api;
COMMIT;
