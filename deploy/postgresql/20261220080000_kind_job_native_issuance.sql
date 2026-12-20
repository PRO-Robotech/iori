-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply after the Job journal, Pod admission, protected plan and legacy
-- issuance contracts. The installed proxy uses the EXECUTE-only native role.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE SCHEMA IF NOT EXISTS iori_job_issuance_native;
CREATE TABLE IF NOT EXISTS iori_job_issuance_native.receipts (LIKE iori_job_issuance.receipts INCLUDING ALL);
CREATE OR REPLACE TRIGGER guard_receipt BEFORE INSERT OR UPDATE OR DELETE ON iori_job_issuance_native.receipts
    FOR EACH ROW EXECUTE FUNCTION iori_job_issuance.guard_receipt();
ALTER TABLE iori_job_issuance_native.receipts ENABLE ALWAYS TRIGGER guard_receipt;

CREATE OR REPLACE FUNCTION iori_job_issuance_native.record_native_receipt(p_metadata bytea)
RETURNS TABLE(receipt_digest text, recorded_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $record$
DECLARE
    body text;
    input jsonb;
    slot jsonb;
    job jsonb;
    pod jsonb;
    pair jsonb;
    plan jsonb;
    expected_bindings jsonb;
    attempt uuid;
    physical_job uuid;
    physical_pod uuid;
    wanted_generation bigint;
    wanted_revision bigint;
    prior iori_job_issuance_native.receipts%ROWTYPE;
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF (octet_length(p_metadata) BETWEEN 2 AND 16 * 1024) IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid native Job issuance metadata' USING ERRCODE = 'check_violation';
    END IF;
    BEGIN
        body := pg_catalog.convert_from(p_metadata, 'UTF8');
        IF body IS NOT JSON OBJECT WITH UNIQUE KEYS THEN
            RAISE EXCEPTION 'invalid native Job issuance metadata' USING ERRCODE = 'check_violation';
        END IF;
        input := body::jsonb;
        slot := input->'slot';
        job := input->'job';
        pod := input->'pod';
        pair := input->'pair';
        attempt := (input->>'attempt_id')::uuid;
        physical_job := (job->>'uid')::uuid;
        physical_pod := (pod->>'uid')::uuid;
        wanted_generation := (pair->>'generation')::bigint;
        wanted_revision := (pair->>'revision')::bigint;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'invalid native Job issuance metadata' USING ERRCODE = 'check_violation';
    END;
    IF slot->>'installation_id' IS DISTINCT FROM 'iori-mvp' OR input->>'cluster_id' IS DISTINCT FROM 'iori-kind'
       OR job->>'target_id' IS DISTINCT FROM 'native-jobs' OR (slot->>'account_id' COLLATE "C" ~ '^acc[0-9a-hjkmnp-tv-z]{17}$') IS NOT TRUE
       OR (slot->>'project_id' COLLATE "C" ~ '^prj[0-9a-hjkmnp-tv-z]{17}$') IS NOT TRUE
       OR (slot->>'application_id' COLLATE "C" ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$') IS NOT TRUE
       OR (slot->>'environment_id' COLLATE "C" ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$') IS NOT TRUE
       OR attempt IS NULL OR physical_job IS NULL OR physical_pod IS NULL OR physical_job = physical_pod
       OR wanted_generation IS DISTINCT FROM 1 OR wanted_revision IS NULL OR wanted_revision < 1 THEN
        RAISE EXCEPTION 'invalid native Job issuance selection' USING ERRCODE = 'check_violation';
    END IF;

    -- Serialize with the Job owner on the same canonical gate key. Protect the
    -- preregistration cut and native activation until the receipt commits.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'iori_job_ledger:["iori-mvp","' || (slot->>'environment_id') || '","native-jobs"]', 0));
    SELECT pg_catalog.convert_from(seal.delivery_profile, 'UTF8')::jsonb INTO plan
      FROM iori_job_ledger.gates AS gate
      JOIN iori_job_ledger.runs AS run USING (installation_id, environment_id, target_id)
      JOIN iori_job_ledger.pod_admission_lifetimes AS lifetime USING (installation_id, environment_id, component_id, run_key)
      JOIN iori_job_ledger.pod_attempts AS observed USING (installation_id, environment_id, component_id, run_key, activation_id)
      JOIN iori_job_ledger.pod_admission_activations AS guard USING (activation_id)
      JOIN iori_job_plan.approved_plans AS seal ON
        (seal.installation_id, seal.account_id, seal.project_id, seal.application_id, seal.environment_id,
         seal.owner_id, seal.target_id, seal.controller_id, seal.assignment_generation, seal.spec_revision,
         seal.protected_targets_digest, seal.component_id, seal.run_key, seal.definition_digest, seal.change_digest,
         seal.image_digest, seal.cluster_id, seal.namespace_uid, seal.job_name) =
        (run.installation_id, run.account_id, run.project_id, run.application_id, run.environment_id,
         run.owner_id, run.target_id, run.controller_id, run.generation, run.revision,
         run.targets_digest, run.component_id, run.run_key, run.definition_digest, run.change_digest,
         run.image_digest, run.cluster_id, run.namespace_uid, run.object_name)
     WHERE (run.installation_id, run.account_id, run.project_id, run.application_id, run.environment_id, run.component_id, run.run_key) =
           ('iori-mvp', slot->>'account_id', slot->>'project_id', slot->>'application_id', slot->>'environment_id', slot->>'component_id', job->>'run_key')
       AND (run.owner_id, run.target_id, run.controller_id, run.generation, run.revision, run.targets_digest,
            run.definition_digest, run.change_digest, run.object_name) =
           (job->>'owner_id', 'native-jobs', job->>'controller_id', wanted_generation, wanted_revision, pair->>'targets_digest',
            job->>'definition_digest', job->>'change_digest', job->>'name')
       AND (gate.owner_id, gate.account_id, gate.project_id, gate.application_id, gate.controller_id, gate.generation, gate.revision, gate.targets_digest) =
           (run.owner_id, run.account_id, run.project_id, run.application_id, run.controller_id, run.generation, run.revision, run.targets_digest)
       AND gate.is_open AND (gate.activation_bundle_digest, gate.base_policy_generation, gate.trusted_policy_generation,
           gate.trusted_policy_id, gate.trusted_policy_revision, gate.trusted_policy_digest) IS NOT DISTINCT FROM
           (run.activation_bundle_digest, run.base_policy_generation, run.trusted_policy_generation,
            run.trusted_policy_id, run.trusted_policy_revision, run.trusted_policy_digest)
       AND run.cluster_id = 'iori-kind' AND run.namespace_uid = pod->>'namespace_uid' AND run.state = 'created'
       AND run.object_uid = physical_job::text AND NOT run.fence_claimed AND lifetime.closed_at IS NULL
       AND (run.trusted_policy_generation IS NULL OR run.trusted_usable_until > pg_catalog.clock_timestamp())
       AND (observed.job_uid, observed.pod_uid, observed.pod_name) = (physical_job, physical_pod, pod->>'name')
       AND guard.retired_at IS NULL AND (guard.installation_id, guard.cluster_id, guard.object_namespace, guard.namespace_uid) =
           (run.installation_id, run.cluster_id, run.object_namespace, run.namespace_uid)
       AND (observed.creator_name, observed.creator_uid) = (guard.creator_name, guard.creator_uid)
       AND guard.creator_name = 'system:serviceaccount:kube-system:job-controller'
     FOR SHARE OF gate, run, lifetime, guard;
    IF plan IS NULL OR (plan->>'clusterId', plan->>'namespaceUid', plan->>'serviceAccountUid', plan->>'profileId', plan->>'profileDigest',
            plan->>'launchPlanDigest', plan->'directDelivery'->>'materialDigest', plan->>'aclDigest') IS DISTINCT FROM
           ('iori-kind', pod->>'namespace_uid', pod->>'service_account_uid', input->>'profile_id', input->>'profile_digest',
            input->>'launch_plan_digest', input->>'material_digest', input->>'acl_digest')
       OR NULLIF(plan->'directDelivery'->>'federationTokenAudience', '') IS NULL
       OR pg_catalog.jsonb_typeof(plan->'bindings') IS DISTINCT FROM 'array'
       OR pg_catalog.jsonb_typeof(plan->'render') IS DISTINCT FROM 'array'
       OR pg_catalog.jsonb_array_length(plan->'bindings') <> pg_catalog.jsonb_array_length(plan->'render') THEN
        RAISE EXCEPTION 'native Job issuance has no authorized active plan or Pod' USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- The installed Kind workload vault uses its root namespace. The approved
    -- immutable plan supplies the physical KV path, key and version for each
    -- ordinary binding. Rebuild precisely the redacted projection sent by Go.
    SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
            'file_name', physical->>'fileName', 'kind', logical->>'kind', 'version', physical->>'vaultKvVersion',
            'locator_digest', 'sha256:' || pg_catalog.encode(pg_catalog.sha256(
                'iori-job-issuance-vault-locator-v1'::bytea || pg_catalog.decode('00', 'hex') ||
                pg_catalog.convert_to('["",' || pg_catalog.to_jsonb(physical->>'vaultDataPath')::text || ',' ||
                    pg_catalog.to_jsonb(physical->>'key')::text || ']', 'UTF8')), 'hex')) ORDER BY (physical->>'fileName') COLLATE "C"), '[]'::jsonb)
      INTO expected_bindings
      FROM pg_catalog.jsonb_array_elements(plan->'bindings') AS logical
      JOIN pg_catalog.jsonb_array_elements(plan->'render') AS physical ON (physical->>'slot') = (logical->>'slot')
     WHERE logical->>'kind' IN ('config', 'secret');
    IF pg_catalog.jsonb_array_length(expected_bindings) <> pg_catalog.jsonb_array_length(plan->'bindings')
       OR expected_bindings IS DISTINCT FROM input->'bindings' THEN
        RAISE EXCEPTION 'native Job issuance differs from the approved bindings' USING ERRCODE = 'insufficient_privilege';
    END IF;

    INSERT INTO iori_job_issuance_native.receipts AS saved
           (installation_id, attempt_id, account_id, project_id, application_id, environment_id, component_id,
            run_key, job_uid, pod_uid, metadata)
    VALUES ('iori-mvp', attempt, slot->>'account_id', slot->>'project_id', slot->>'application_id', slot->>'environment_id',
            slot->>'component_id', job->>'run_key', physical_job, physical_pod, p_metadata)
    ON CONFLICT (installation_id, account_id, project_id, application_id, environment_id, component_id, attempt_id) DO NOTHING
    RETURNING saved.* INTO prior;
    IF NOT FOUND THEN
        SELECT saved.* INTO prior FROM ONLY iori_job_issuance_native.receipts AS saved
          WHERE (saved.installation_id, saved.account_id, saved.project_id, saved.application_id, saved.environment_id, saved.component_id, saved.attempt_id) =
                ('iori-mvp', slot->>'account_id', slot->>'project_id', slot->>'application_id', slot->>'environment_id', slot->>'component_id', attempt);
        IF NOT FOUND OR prior.metadata IS DISTINCT FROM p_metadata THEN
            RAISE EXCEPTION 'native Job issuance attempt conflicts' USING ERRCODE = 'unique_violation';
        END IF;
    END IF;
    RETURN QUERY SELECT prior.receipt_digest, prior.recorded_at;
END
$record$;

REVOKE ALL ON SCHEMA iori_job_issuance_native FROM PUBLIC;
REVOKE ALL ON TABLE iori_job_issuance_native.receipts FROM PUBLIC, iori_job_issuance_native_runtime;
REVOKE ALL ON FUNCTION iori_job_issuance_native.record_native_receipt(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_issuance_native TO iori_job_issuance_native_runtime;
GRANT EXECUTE ON FUNCTION iori_job_issuance_native.record_native_receipt(bytea) TO iori_job_issuance_native_runtime;
COMMIT;
