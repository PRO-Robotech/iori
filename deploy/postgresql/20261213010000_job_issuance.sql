-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the receipt schema owner in a UTF-8 database. First provision the
-- iori_job_issuance_runtime NOLOGIN group and a dedicated inheriting login
-- for each delivery slot. Grant the group EXECUTE on pg_catalog.pg_control_system()
-- for WAL sampling. As the schema owner, enroll each login's pg_roles.oid, name and
-- exact delivery coordinates in writer_slots before starting the service.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles
        WHERE rolname = 'iori_job_issuance_runtime'
          AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_job_issuance_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_job_issuance;

CREATE TABLE IF NOT EXISTS iori_job_issuance.writer_slots (
    writer_role oid PRIMARY KEY,
    writer_name name NOT NULL,
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    component_id text COLLATE "C" NOT NULL
);

CREATE OR REPLACE FUNCTION iori_job_issuance.permits_slot(
    installation text, account text, project text, application text, environment text, component text
)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $slot$
    SELECT EXISTS (
        SELECT FROM iori_job_issuance.writer_slots AS slot
        JOIN pg_catalog.pg_roles AS login ON login.oid = slot.writer_role
        WHERE login.rolname = session_user AND login.rolname = slot.writer_name AND login.rolcanlogin
          AND slot.installation_id = installation AND slot.account_id = account AND slot.project_id = project
          AND slot.application_id = application AND slot.environment_id = environment AND slot.component_id = component
    );
$slot$;

CREATE TABLE IF NOT EXISTS iori_job_issuance.receipts (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    attempt_id uuid NOT NULL CHECK (attempt_id::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    component_id text COLLATE "C" NOT NULL CHECK (component_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    run_key text COLLATE "C" NOT NULL CHECK (run_key ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    job_uid uuid NOT NULL,
    pod_uid uuid NOT NULL CHECK (pod_uid <> job_uid),
    metadata bytea NOT NULL CHECK (octet_length(metadata) BETWEEN 2 AND 16 * 1024),
    receipt_digest text COLLATE "C" GENERATED ALWAYS AS (
        'sha256:' || pg_catalog.encode(pg_catalog.sha256(
            'iori-job-issuance-receipt-v1'::bytea || pg_catalog.decode('00', 'hex') || metadata
        ), 'hex')
    ) STORED,
    recorded_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
        CHECK (recorded_at >= timestamptz '1970-01-01' AND recorded_at < timestamptz '10000-01-01'),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, component_id, attempt_id)
);

CREATE INDEX IF NOT EXISTS receipts_by_run_pod ON iori_job_issuance.receipts
    (installation_id, account_id, project_id, application_id, environment_id, component_id, run_key, job_uid, pod_uid);

CREATE OR REPLACE FUNCTION iori_job_issuance.guard_receipt()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $guard$
DECLARE
    id_pattern CONSTANT text := '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$';
    uuid_pattern CONSTANT text := '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$';
    digest_pattern CONSTANT text := '^sha256:[0-9a-f]{64}$';
    dns_name_pattern CONSTANT text := '^[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)*$';
    decimal_pattern CONSTANT text := '^[1-9][0-9]{0,18}$';
    body text;
    receipt jsonb;
    pod jsonb;
    job jsonb;
    pair jsonb;
    canonical text;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'protected Job issuance receipts are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'protected Job issuance requires a durable PostgreSQL primary';
    END IF;
    IF octet_length(NEW.metadata) NOT BETWEEN 2 AND 16 * 1024 OR NEW.metadata IS NULL THEN
        RAISE EXCEPTION 'invalid protected Job issuance metadata' USING ERRCODE = 'check_violation';
    END IF;
    BEGIN
        body := pg_catalog.convert_from(NEW.metadata, 'UTF8');
        IF body IS NOT JSON OBJECT WITH UNIQUE KEYS THEN
            RAISE EXCEPTION 'invalid protected Job issuance metadata' USING ERRCODE = 'check_violation';
        END IF;
        receipt := body::jsonb;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'invalid protected Job issuance metadata' USING ERRCODE = 'check_violation';
    END;
    pod := receipt->'pod';
    job := receipt->'job';
    pair := receipt->'pair';
    IF receipt->'version' IS DISTINCT FROM '1'::jsonb
       OR receipt->'attempt_id' IS DISTINCT FROM pg_catalog.to_jsonb(NEW.attempt_id::text)
       OR receipt->'slot' IS DISTINCT FROM pg_catalog.jsonb_build_object(
           'installation_id', NEW.installation_id, 'account_id', NEW.account_id, 'project_id', NEW.project_id,
           'application_id', NEW.application_id, 'environment_id', NEW.environment_id, 'component_id', NEW.component_id)
       OR pg_catalog.jsonb_typeof(pod) IS DISTINCT FROM 'object'
       OR pg_catalog.jsonb_typeof(job) IS DISTINCT FROM 'object'
       OR pg_catalog.jsonb_typeof(pair) IS DISTINCT FROM 'object'
       OR pg_catalog.jsonb_typeof(receipt->'bindings') IS DISTINCT FROM 'array'
       OR job->'run_key' IS DISTINCT FROM pg_catalog.to_jsonb(NEW.run_key)
       OR job->'uid' IS DISTINCT FROM pg_catalog.to_jsonb(NEW.job_uid::text)
       OR pod->'uid' IS DISTINCT FROM pg_catalog.to_jsonb(NEW.pod_uid::text) THEN
        RAISE EXCEPTION 'invalid protected Job issuance metadata' USING ERRCODE = 'check_violation';
    END IF;
    IF (receipt - ARRAY['version', 'attempt_id', 'slot', 'cluster_id', 'profile_id', 'profile_digest',
            'launch_plan_digest', 'material_digest', 'pod', 'job', 'pair', 'fence_inventory_digest',
            'acl_digest', 'applied_projection_digest', 'applied_projection_revision', 'bindings']) <> '{}'::jsonb
       OR (pod - ARRAY['name', 'uid', 'audit_id', 'namespace_uid', 'service_account_uid']) <> '{}'::jsonb
       OR (job - ARRAY['owner_id', 'target_id', 'controller_id', 'run_key', 'definition_digest',
            'change_digest', 'name', 'uid']) <> '{}'::jsonb
       OR (pair - ARRAY['generation', 'revision', 'targets_digest']) <> '{}'::jsonb
       OR EXISTS (
            SELECT FROM (VALUES
                (receipt, 'cluster_id', id_pattern), (receipt, 'profile_id', id_pattern),
                (receipt, 'profile_digest', digest_pattern), (receipt, 'launch_plan_digest', digest_pattern),
                (receipt, 'material_digest', digest_pattern), (receipt, 'fence_inventory_digest', digest_pattern),
                (receipt, 'acl_digest', digest_pattern), (receipt, 'applied_projection_digest', digest_pattern),
                (pod, 'name', dns_name_pattern), (pod, 'uid', uuid_pattern), (pod, 'audit_id', uuid_pattern),
                (pod, 'namespace_uid', uuid_pattern), (pod, 'service_account_uid', uuid_pattern),
                (job, 'owner_id', id_pattern), (job, 'target_id', id_pattern), (job, 'controller_id', id_pattern),
                (job, 'definition_digest', digest_pattern), (job, 'change_digest', digest_pattern),
                (job, 'name', '^iori-job-[a-f0-9]{52}$'), (job, 'uid', uuid_pattern),
                (pair, 'targets_digest', digest_pattern)
            ) AS fields(node, key, pattern)
            WHERE (pg_catalog.jsonb_typeof(node->key) = 'string'
                AND (node->>key) COLLATE "C" ~ pattern) IS NOT TRUE
       )
       OR length(pod->>'name') > 253
       OR EXISTS (
            SELECT FROM (VALUES (receipt, 'applied_projection_revision'),
                (pair, 'generation'), (pair, 'revision')) AS fields(node, key)
            WHERE (pg_catalog.jsonb_typeof(node->key) = 'string'
                AND (node->>key) COLLATE "C" ~ decimal_pattern
                AND (length(node->>key) < 19 OR (node->>key) COLLATE "C" <= '9223372036854775807')) IS NOT TRUE
       ) THEN
        RAISE EXCEPTION 'invalid protected Job issuance metadata' USING ERRCODE = 'check_violation';
    END IF;
    IF pg_catalog.jsonb_array_length(receipt->'bindings') > 32 OR EXISTS (
        SELECT FROM (
            SELECT binding, file_name, kind, version, locator_digest,
                   lag(file_name) OVER (ORDER BY position) AS previous_file
            FROM pg_catalog.jsonb_array_elements(receipt->'bindings') WITH ORDINALITY AS b(binding, position)
            CROSS JOIN LATERAL (
                SELECT binding->>'file_name', binding->>'kind', binding->>'version', binding->>'locator_digest'
            ) AS fields(file_name, kind, version, locator_digest)
        ) AS projection
        WHERE (binding = pg_catalog.jsonb_build_object('file_name', file_name, 'kind', kind,
                   'version', version, 'locator_digest', locator_digest)
               AND file_name COLLATE "C" ~ id_pattern
               AND (previous_file IS NULL OR previous_file COLLATE "C" < file_name COLLATE "C")
               AND kind IN ('config', 'secret', 'database') AND version COLLATE "C" ~ decimal_pattern
               AND (length(version) < 19 OR version COLLATE "C" <= '9223372036854775807')
               AND (kind = 'database' OR version = '1')
               AND locator_digest COLLATE "C" ~ digest_pattern) IS NOT TRUE
    ) THEN
        RAISE EXCEPTION 'invalid protected Job issuance bindings' USING ERRCODE = 'check_violation';
    END IF;
    -- All keys and scalar strings are restricted to ASCII. Rebuild this
    -- closed shape in JCS key order so alternate encodings cannot enter the
    -- bytewise receipt digest or change the meaning of an exact retry.
    WITH objects AS (
        SELECT 'slot' AS name, 0::bigint AS position, receipt->'slot' AS node
        UNION ALL SELECT 'pod', 0, pod
        UNION ALL SELECT 'job', 0, job
        UNION ALL SELECT 'pair', 0, pair
        UNION ALL SELECT 'bindings', position, binding
            FROM pg_catalog.jsonb_array_elements(receipt->'bindings') WITH ORDINALITY AS b(binding, position)
    ), canonical_objects AS (
        SELECT name, position, '{' || string_agg(pg_catalog.to_jsonb(key)::text || ':' || value::text,
            ',' ORDER BY key COLLATE "C") || '}' AS encoded
        FROM objects CROSS JOIN LATERAL pg_catalog.jsonb_each(node) AS fields(key, value)
        GROUP BY name, position
    ), canonical_fields AS (
        SELECT name, encoded FROM canonical_objects WHERE name <> 'bindings'
        UNION ALL SELECT 'bindings', '[' || COALESCE(string_agg(encoded, ',' ORDER BY position), '') || ']'
            FROM canonical_objects WHERE name = 'bindings'
        UNION ALL SELECT key, value::text FROM pg_catalog.jsonb_each(receipt) AS fields(key, value)
            WHERE key NOT IN ('slot', 'pod', 'job', 'pair', 'bindings')
    )
    SELECT '{' || string_agg(pg_catalog.to_jsonb(name)::text || ':' || encoded,
        ',' ORDER BY name COLLATE "C") || '}' INTO canonical FROM canonical_fields;
    IF body COLLATE "C" IS DISTINCT FROM canonical OR receipt->>'version' <> '1' THEN
        RAISE EXCEPTION 'invalid protected Job issuance metadata' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE TRIGGER guard_receipt BEFORE INSERT OR UPDATE OR DELETE ON iori_job_issuance.receipts
    FOR EACH ROW EXECUTE FUNCTION iori_job_issuance.guard_receipt();
ALTER TABLE iori_job_issuance.receipts ENABLE ALWAYS TRIGGER guard_receipt;

ALTER TABLE iori_job_issuance.receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_job_issuance.receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS writer_slot ON iori_job_issuance.receipts;
CREATE POLICY writer_slot ON iori_job_issuance.receipts TO iori_job_issuance_runtime
    USING (iori_job_issuance.permits_slot(installation_id, account_id, project_id, application_id, environment_id, component_id))
    WITH CHECK (iori_job_issuance.permits_slot(installation_id, account_id, project_id, application_id, environment_id, component_id));

REVOKE ALL ON SCHEMA iori_job_issuance FROM PUBLIC, iori_job_issuance_runtime;
REVOKE ALL ON iori_job_issuance.receipts, iori_job_issuance.writer_slots FROM PUBLIC, iori_job_issuance_runtime;
REVOKE ALL ON FUNCTION iori_job_issuance.permits_slot(text, text, text, text, text, text)
    FROM PUBLIC, iori_job_issuance_runtime;
REVOKE ALL ON FUNCTION iori_job_issuance.guard_receipt() FROM PUBLIC, iori_job_issuance_runtime;
GRANT USAGE ON SCHEMA iori_job_issuance TO iori_job_issuance_runtime;
GRANT EXECUTE ON FUNCTION iori_job_issuance.permits_slot(text, text, text, text, text, text)
    TO iori_job_issuance_runtime;
GRANT SELECT ON iori_job_issuance.receipts TO iori_job_issuance_runtime;
GRANT INSERT (installation_id, attempt_id, account_id, project_id, application_id, environment_id, component_id,
    run_key, job_uid, pod_uid, metadata) ON iori_job_issuance.receipts TO iori_job_issuance_runtime;

COMMIT;
