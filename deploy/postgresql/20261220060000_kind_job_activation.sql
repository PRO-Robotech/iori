-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- The proxy verifies the installed webhook and the Kubernetes identities.
-- The Job writer cannot enroll namespaces or retire the attestation.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE FUNCTION iori_job_ledger.activate_job_pod_admission(
    p_installation text, p_cluster text, p_namespace text, p_namespace_uid uuid,
    p_profile text, p_creator text, p_creator_uid uuid
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $activate$
DECLARE
    previous iori_job_ledger.pod_admission_activations%ROWTYPE;
    result uuid;
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF p_installation IS DISTINCT FROM 'iori-mvp' OR p_cluster IS DISTINCT FROM 'iori-kind'
       OR p_namespace IS NULL OR p_namespace COLLATE "C" !~ '^acc[0-9a-hjkmnp-tv-z]{17}$'
       OR p_namespace_uid IS NULL OR p_namespace_uid = '00000000-0000-0000-0000-000000000000'::uuid
       OR p_profile IS NULL OR p_profile COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR p_creator IS DISTINCT FROM 'system:serviceaccount:kube-system:job-controller'
       OR p_creator_uid IS NULL OR p_creator_uid = '00000000-0000-0000-0000-000000000000'::uuid THEN
        RAISE EXCEPTION 'invalid Kind Job admission identity' USING ERRCODE = 'check_violation';
    END IF;

    -- Serialize the first enrollment and its exact retries. The partial unique
    -- index remains the final guard even across writes by the schema owner.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('iori:job-activation:' || p_namespace_uid::text, 0));
    SELECT a.* INTO previous FROM iori_job_ledger.pod_admission_activations a
        WHERE (a.installation_id, a.cluster_id, a.namespace_uid) =
              (p_installation, p_cluster, p_namespace_uid::text)
          AND a.retired_at IS NULL FOR UPDATE;
    IF FOUND THEN
        IF (previous.object_namespace, previous.profile_digest, previous.creator_name, previous.creator_uid)
           IS DISTINCT FROM (p_namespace, p_profile, p_creator, p_creator_uid::text) THEN
            RAISE EXCEPTION 'conflicting Job admission activation' USING ERRCODE = 'check_violation';
        END IF;
        RETURN previous.activation_id;
    END IF;
    IF EXISTS (SELECT FROM iori_job_ledger.pod_admission_activations a
        WHERE (a.installation_id, a.cluster_id, a.namespace_uid, a.profile_digest) =
              (p_installation, p_cluster, p_namespace_uid::text, p_profile)
          AND a.retired_at IS NOT NULL) THEN
        RAISE EXCEPTION 'retired Job admission profile' USING ERRCODE = 'check_violation';
    END IF;
    INSERT INTO iori_job_ledger.pod_admission_activations
        (activation_id, installation_id, cluster_id, object_namespace, namespace_uid, profile_digest, creator_name, creator_uid)
    VALUES (pg_catalog.gen_random_uuid(), p_installation, p_cluster, p_namespace, p_namespace_uid::text,
            p_profile, p_creator, p_creator_uid::text)
    RETURNING activation_id INTO result;
    RETURN result;
END
$activate$;

REVOKE ALL ON FUNCTION iori_job_ledger.activate_job_pod_admission(text,text,text,uuid,text,text,uuid) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_ledger TO iori_job_activation_runtime;
GRANT EXECUTE ON FUNCTION iori_job_ledger.activate_job_pod_admission(text,text,text,uuid,text,text,uuid)
    TO iori_job_activation_runtime;
COMMIT;
