-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Install after effects.sql. Enroll the separate login in runtime_scopes.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_db_order_qualification'
        AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN
        RAISE EXCEPTION 'a restricted iori_db_order_qualification group is required';
    END IF;
END
$roles$;

CREATE POLICY scoped_qualification ON iori_db_order.orders FOR SELECT TO iori_db_order_qualification
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_qualification ON iori_db_order.effect_plans FOR SELECT TO iori_db_order_qualification
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_qualification ON iori_db_order.effect_closures FOR SELECT TO iori_db_order_qualification
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));

GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_qualification;
GRANT EXECUTE ON FUNCTION iori_db_order.scope_matches(text, text, text, text, text),
    iori_db_order.runtime_scope_matches(text, text, text, text, text),
    iori_db_order.qualification_scope_matches(text, text, text, text, text) TO iori_db_order_qualification;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_qualification;
GRANT SELECT (installation_id, account_id, project_id, application_id, environment_id, request_id, class,
    attempt_id, decision_id, controller_subject_id, assignment_generation, spec_revision, spec_digest, targets_digest,
    evidence_digest, accepted_at) ON iori_db_order.orders TO iori_db_order_qualification;
GRANT SELECT (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
    ON iori_db_order.effect_plans, iori_db_order.effect_closures TO iori_db_order_qualification;

COMMIT;
