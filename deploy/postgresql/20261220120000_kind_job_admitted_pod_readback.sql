-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE SCHEMA IF NOT EXISTS iori_job_pod_native;
REVOKE ALL ON SCHEMA iori_job_pod_native FROM PUBLIC;

CREATE OR REPLACE FUNCTION iori_job_pod_native.read_admitted_pod(
    p_namespace text, p_namespace_uid uuid, p_application text, p_service_account_uid uuid, p_pod_name text, p_pod_uid uuid)
RETURNS TABLE(project_id text, environment_id text, component_id text, run_key text, controller_id text,
    generation bigint, revision bigint, targets_digest text, definition_digest text, change_digest text,
    image_digest text, manifest_digest text, job_name text, job_uid uuid, admission_uid uuid,
    shape_digest text, creator_uid text, activation_id uuid, admission_profile_digest text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $read$
    SELECT run.project_id, run.environment_id, run.component_id, run.run_key, run.controller_id,
           run.generation, run.revision, run.targets_digest, run.definition_digest, run.change_digest,
           run.image_digest, seal.manifest_digest, run.object_name, pod.job_uid, pod.admission_uid,
           pod.shape_digest, pod.creator_uid, guard.activation_id, guard.profile_digest
      FROM ONLY iori_job_ledger.pod_attempts AS pod
      JOIN ONLY iori_job_ledger.pod_admission_lifetimes AS lifetime USING (installation_id, environment_id, component_id, run_key, activation_id)
      JOIN ONLY iori_job_ledger.runs AS run USING (installation_id, environment_id, component_id, run_key)
      JOIN ONLY iori_job_ledger.gates AS gate USING (installation_id, environment_id, target_id)
      JOIN ONLY iori_job_ledger.pod_admission_activations AS guard USING (activation_id)
      JOIN ONLY iori_job_plan.approved_plans AS seal ON
           (seal.installation_id, seal.account_id, seal.project_id, seal.application_id, seal.environment_id,
            seal.owner_id, seal.target_id, seal.controller_id, seal.assignment_generation, seal.spec_revision,
            seal.protected_targets_digest, seal.component_id, seal.run_key, seal.definition_digest, seal.change_digest,
            seal.image_digest, seal.cluster_id, seal.namespace_uid, seal.job_name) =
           (run.installation_id, run.account_id, run.project_id, run.application_id, run.environment_id,
            run.owner_id, run.target_id, run.controller_id, run.generation, run.revision,
            run.targets_digest, run.component_id, run.run_key, run.definition_digest, run.change_digest,
            run.image_digest, run.cluster_id, run.namespace_uid, run.object_name)
     WHERE (pod.pod_uid, pod.pod_name) = (p_pod_uid, p_pod_name)
       AND run.installation_id = 'iori-mvp' AND run.owner_id = 'native-jobs' AND run.target_id = 'native-jobs'
       AND run.cluster_id = 'iori-kind' AND run.generation = 1 AND run.revision > 0
       AND (run.account_id, run.object_namespace, run.namespace_uid, run.application_id) =
           (p_namespace, p_namespace, p_namespace_uid::text, p_application)
       AND (p_namespace COLLATE "C" ~ '^acc[0-9a-hjkmnp-tv-z]{17}$')
       AND (p_application COLLATE "C" ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$')
       AND (pg_catalog.convert_from(seal.delivery_profile, 'UTF8')::jsonb)->>'serviceAccountUid' = p_service_account_uid::text
       AND run.state = 'created' AND NOT run.fence_claimed AND run.object_uid = pod.job_uid::text
       AND lifetime.closed_at IS NULL AND guard.retired_at IS NULL
       AND (guard.installation_id, guard.cluster_id, guard.object_namespace, guard.namespace_uid) =
           (run.installation_id, run.cluster_id, run.object_namespace, run.namespace_uid)
       AND (guard.creator_name, guard.creator_uid) = (pod.creator_name, pod.creator_uid)
       AND guard.creator_name = 'system:serviceaccount:kube-system:job-controller'
       AND gate.is_open AND (gate.account_id, gate.project_id, gate.application_id, gate.owner_id,
             gate.controller_id, gate.generation, gate.revision, gate.targets_digest) =
           (run.account_id, run.project_id, run.application_id, run.owner_id,
            run.controller_id, run.generation, run.revision, run.targets_digest)
       AND (gate.activation_bundle_digest, gate.base_policy_generation, gate.trusted_policy_generation,
            gate.trusted_policy_id, gate.trusted_policy_revision, gate.trusted_policy_digest) IS NOT DISTINCT FROM
           (run.activation_bundle_digest, run.base_policy_generation, run.trusted_policy_generation,
            run.trusted_policy_id, run.trusted_policy_revision, run.trusted_policy_digest)
       AND (run.trusted_policy_generation IS NULL OR run.trusted_usable_until > pg_catalog.statement_timestamp());
$read$;

REVOKE ALL ON FUNCTION iori_job_pod_native.read_admitted_pod(text, uuid, text, uuid, text, uuid) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_pod_native TO iori_job_pod_reader_runtime;
GRANT EXECUTE ON FUNCTION iori_job_pod_native.read_admitted_pod(text, uuid, text, uuid, text, uuid) TO iori_job_pod_reader_runtime;
COMMIT;
