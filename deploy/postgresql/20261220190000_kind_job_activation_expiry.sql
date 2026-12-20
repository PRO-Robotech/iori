-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

-- The namespace-only routine is an implementation detail. The proxy login
-- must bind each activation to the exact frozen Job and its permit, if any.
REVOKE ALL ON FUNCTION iori_job_ledger.activate_job_pod_admission(text,text,text,uuid,text,text,uuid)
    FROM PUBLIC, iori_job_activation_runtime;

CREATE OR REPLACE FUNCTION iori_job_ledger.activate_job_pod_admission_for_plan(
    p_installation text, p_cluster text, p_namespace text, p_namespace_uid uuid,
    p_profile text, p_creator text, p_creator_uid uuid,
    p_project text, p_application text, p_environment text, p_controller text,
    p_generation bigint, p_revision bigint, p_targets_digest text, p_component text, p_run_key text, p_definition_digest text,
    p_decision_id text, p_approval_digest text, p_expires_at timestamptz
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $activate$
DECLARE
    profile jsonb;
    migration jsonb;
    saved_definition text;
    saved_decision text;
    saved_digest text;
    saved_receipt jsonb;
    saved_expires timestamptz;
    result uuid;
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF p_installation IS DISTINCT FROM 'iori-mvp' OR p_cluster IS DISTINCT FROM 'iori-kind'
       OR p_generation IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'invalid native Job activation coordinates' USING ERRCODE = 'check_violation';
    END IF;

    SELECT convert_from(p.delivery_profile, 'UTF8')::jsonb, a.definition_digest, a.decision_id, a.approval_digest,
           convert_from(a.receipt, 'UTF8')::jsonb, a.expires_at
    INTO profile, saved_definition, saved_decision, saved_digest, saved_receipt, saved_expires
    FROM ONLY iori_job_plan.approved_plans AS p
    LEFT JOIN ONLY iori_job_plan.migration_approvals AS a USING
        (installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
         controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, run_key)
    WHERE (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id, p.owner_id, p.target_id,
           p.controller_id, p.assignment_generation, p.spec_revision, p.protected_targets_digest, p.component_id, p.run_key,
           p.definition_digest, p.cluster_id, p.namespace_uid) =
          (p_installation, p_namespace, p_project, p_application, p_environment, 'native-jobs', 'native-jobs',
           p_controller, p_generation, p_revision, p_targets_digest, p_component, p_run_key,
           p_definition_digest, p_cluster, p_namespace_uid::text);
    IF NOT FOUND OR profile IS NULL THEN
        RAISE EXCEPTION 'exact frozen native Job plan is required' USING ERRCODE = 'check_violation';
    END IF;

    migration := profile #> '{directDelivery,jobMigration}';
    IF migration IS NULL THEN
        IF profile -> 'jobMigrationApproval' IS NOT NULL OR saved_decision IS NOT NULL
           OR p_decision_id IS NOT NULL OR p_approval_digest IS NOT NULL OR p_expires_at IS NOT NULL THEN
            RAISE EXCEPTION 'ordinary Job activation conflicts with migration approval' USING ERRCODE = 'check_violation';
        END IF;
    ELSE
        IF saved_decision IS NULL OR saved_definition IS DISTINCT FROM p_definition_digest
           OR migration IS DISTINCT FROM jsonb_build_object('decisionId', saved_decision, 'approvalDigest', saved_digest)
           OR (profile -> 'jobMigrationApproval') IS DISTINCT FROM saved_receipt
           OR (p_decision_id, p_approval_digest, p_expires_at) IS DISTINCT FROM (saved_decision, saved_digest, saved_expires) THEN
            RAISE EXCEPTION 'exact migration approval is required for activation' USING ERRCODE = 'check_violation';
        END IF;
        IF saved_expires <= clock_timestamp() THEN
            RAISE EXCEPTION 'migration approval expired before activation' USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    result := iori_job_ledger.activate_job_pod_admission(p_installation, p_cluster, p_namespace, p_namespace_uid,
        p_profile, p_creator, p_creator_uid);

    -- The underlying routine can wait on the namespace activation lock.
    -- Raising here rolls back any write performed after the deadline.
    IF saved_expires IS NOT NULL AND saved_expires <= clock_timestamp() THEN
        RAISE EXCEPTION 'migration approval expired during activation' USING ERRCODE = 'check_violation';
    END IF;
    RETURN result;
END
$activate$;

REVOKE ALL ON FUNCTION iori_job_ledger.activate_job_pod_admission_for_plan(
    text,text,text,uuid,text,text,uuid,text,text,text,text,bigint,bigint,text,text,text,text,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_job_ledger.activate_job_pod_admission_for_plan(
    text,text,text,uuid,text,text,uuid,text,text,text,text,bigint,bigint,text,text,text,text,text,text,timestamptz)
    TO iori_job_activation_runtime;

COMMIT;
