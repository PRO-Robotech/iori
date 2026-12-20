-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori_database_enrollment.read_witness(
    installation text, account text, project text, application text, environment text, generation uuid
) RETURNS bytea LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $function$
    SELECT witness.witness
    FROM iori.database_enrollment_witnesses AS witness
    JOIN iori.environments AS env USING (account_id, project_id, application_id, environment_id)
    JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
    JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
    WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery()
      AND (witness.installation_id, witness.account_id, witness.project_id, witness.application_id, witness.environment_id) =
          (installation, account, project, application, environment)
      AND witness.enrollment_generation = generation AND witness.state = 'pending' AND env.confirmed
      AND witness.assignment_generation = assignment.active_generation AND witness.assignment_generation = assignment.latest_generation
      AND witness.revision = spec.revision AND clock_timestamp() < witness.observed_at + interval '15 seconds'
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_db_order_scope_registrar') THEN
        REVOKE EXECUTE ON FUNCTION iori_database_enrollment.read_witness(text, text, text, text, text, uuid)
            FROM iori_db_order_scope_registrar;
        REVOKE USAGE ON SCHEMA iori_database_enrollment FROM iori_db_order_scope_registrar;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_api') THEN
        GRANT USAGE ON SCHEMA iori_database_enrollment TO iori_api;
        GRANT EXECUTE ON FUNCTION iori_database_enrollment.read_witness(text, text, text, text, text, uuid) TO iori_api;
    END IF;
END
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori_database_enrollment.read_witness(
    installation text, account text, project text, application text, environment text, generation uuid
) RETURNS bytea LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $function$
    SELECT witness.witness
    FROM iori.database_enrollment_witnesses AS witness
    JOIN iori.environments AS env USING (account_id, project_id, application_id, environment_id)
    JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
    JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
    WHERE session_user = 'iori_db_order_scope_registrar' AND NOT pg_is_in_recovery()
      AND (witness.installation_id, witness.account_id, witness.project_id, witness.application_id, witness.environment_id) =
          (installation, account, project, application, environment)
      AND witness.enrollment_generation = generation AND witness.state = 'pending' AND env.confirmed
      AND witness.assignment_generation = assignment.active_generation AND witness.assignment_generation = assignment.latest_generation
      AND witness.revision = spec.revision AND clock_timestamp() < witness.observed_at + interval '15 seconds'
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_api') THEN
        REVOKE EXECUTE ON FUNCTION iori_database_enrollment.read_witness(text, text, text, text, text, uuid) FROM iori_api;
        REVOKE USAGE ON SCHEMA iori_database_enrollment FROM iori_api;
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_db_order_scope_registrar') THEN
        GRANT USAGE ON SCHEMA iori_database_enrollment TO iori_db_order_scope_registrar;
        GRANT EXECUTE ON FUNCTION iori_database_enrollment.read_witness(text, text, text, text, text, uuid)
            TO iori_db_order_scope_registrar;
    END IF;
END
$permissions$;
-- +goose StatementEnd
