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
-- The group exists during initdb. The function independently checks the API
-- login, which CNPG can reconcile after completing this bootstrap contract.
GRANT USAGE ON SCHEMA iori_job_migration_api TO iori_runtime;
GRANT EXECUTE ON FUNCTION iori_job_migration_api.read_lease(jsonb) TO iori_runtime;
COMMIT;
