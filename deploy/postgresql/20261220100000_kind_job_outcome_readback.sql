-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply after the Job ledger and its terminal outcome contract. The API's
-- independent login can read only the exact terminal evidence it is checking.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE SCHEMA IF NOT EXISTS iori_job_outcome_native;

CREATE OR REPLACE FUNCTION iori_job_outcome_native.read_outcome(
    p_account text, p_project text, p_application text, p_environment text, p_controller text,
    p_generation bigint, p_revision bigint, p_targets text, p_component text, p_run_key text,
    p_definition text, p_execution_ref text)
RETURNS TABLE(job_uid text, state text, runtime_image_digest text, execution_evidence_ref text, outcome_ref text,
    completed_at timestamptz, completed_at_submicrosecond smallint, bindings jsonb, fence_dispatch_closed boolean,
    change_digest text, image_digest text, namespace_uid text, object_name text, run_marker text, fence_marker text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $outcome$
    SELECT evidence.job_uid, evidence.state, evidence.runtime_image_digest, evidence.execution_evidence_ref,
           evidence.outcome_ref, evidence.completed_at, evidence.completed_at_submicrosecond, evidence.bindings,
           evidence.fence_dispatch_closed, run.change_digest, run.image_digest, run.namespace_uid, run.object_name,
           run.run_marker, run.fence_marker
      FROM ONLY iori_job_ledger.gates AS gate
      JOIN ONLY iori_job_ledger.runs AS run USING (installation_id, environment_id, target_id)
      JOIN ONLY iori_job_ledger.outcomes AS evidence USING (installation_id, environment_id, component_id, run_key)
     WHERE run.installation_id = 'iori-mvp' AND run.target_id = 'native-jobs' AND run.owner_id = 'native-jobs'
       AND run.cluster_id = 'iori-kind' AND run.object_namespace = p_account AND run.state = 'created'
       AND run.object_uid = evidence.job_uid AND (NOT run.fence_claimed OR evidence.fence_dispatch_closed)
       AND (run.trusted_policy_generation IS NULL OR run.trusted_manifest_digest = evidence.runtime_image_digest)
       AND (run.account_id, run.project_id, run.application_id, run.environment_id, run.controller_id) =
           (p_account, p_project, p_application, p_environment, p_controller)
       AND (run.generation, run.revision, run.targets_digest, run.component_id, run.run_key, run.definition_digest) =
           (p_generation, p_revision, p_targets, p_component, p_run_key, p_definition)
       AND p_generation = 1 AND evidence.execution_evidence_ref = p_execution_ref AND gate.is_open
       AND (gate.owner_id, gate.account_id, gate.project_id, gate.application_id, gate.controller_id, gate.generation,
            gate.revision, gate.targets_digest, gate.activation_bundle_digest, gate.base_policy_generation,
            gate.trusted_policy_generation, gate.trusted_policy_id, gate.trusted_policy_revision, gate.trusted_policy_digest) IS NOT DISTINCT FROM
           (run.owner_id, run.account_id, run.project_id, run.application_id, run.controller_id, run.generation,
            run.revision, run.targets_digest, run.activation_bundle_digest, run.base_policy_generation,
            run.trusted_policy_generation, run.trusted_policy_id, run.trusted_policy_revision, run.trusted_policy_digest)
       AND NOT EXISTS (SELECT FROM pg_catalog.jsonb_array_elements(evidence.bindings) AS entry WHERE entry->>'kind' = 'database');
$outcome$;

REVOKE ALL ON SCHEMA iori_job_outcome_native FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_job_outcome_native.read_outcome(text,text,text,text,text,bigint,bigint,text,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_outcome_native TO iori_job_outcome_read_runtime;
GRANT EXECUTE ON FUNCTION iori_job_outcome_native.read_outcome(text,text,text,text,text,bigint,bigint,text,text,text,text,text)
    TO iori_job_outcome_read_runtime;
COMMIT;
