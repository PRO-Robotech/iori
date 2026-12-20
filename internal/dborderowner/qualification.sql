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
-- Only a named order can return a frozen public CREATE descriptor.
CREATE FUNCTION iori_db_order.qualification_frozen_plan(text, text, text, text, text, uuid, uuid, text)
RETURNS TABLE(provider_plan_digest text, plan bytea, frozen_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $frozen$
    SELECT frozen.provider_plan_digest, frozen.plan, frozen.frozen_at
    FROM iori_db_order.effect_plans AS frozen JOIN iori_db_order.orders AS orders
        USING (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
    WHERE (frozen.installation_id, frozen.account_id, frozen.project_id, frozen.application_id, frozen.environment_id)
        = ($1, $2, $3, $4, $5)
        AND frozen.attempt_id = $6 AND orders.decision_id = $7 AND orders.request_id = $8
        AND iori_db_order.scope_matches($1, $2, $3, $4, $5);
$frozen$;
REVOKE ALL ON FUNCTION iori_db_order.qualification_frozen_plan(text, text, text, text, text, uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_db_order.qualification_frozen_plan(text, text, text, text, text, uuid, uuid, text)
    TO iori_db_order_qualification;

COMMIT;
