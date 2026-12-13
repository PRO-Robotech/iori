-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the receipt schema owner in a UTF-8 database. First provision the
-- iori_job_issuance_runtime NOLOGIN group and its dedicated inheriting login.
-- Grant the group EXECUTE on pg_catalog.pg_control_system() for WAL sampling.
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
    PRIMARY KEY (installation_id, attempt_id)
);

CREATE INDEX IF NOT EXISTS receipts_by_run_pod ON iori_job_issuance.receipts
    (installation_id, account_id, environment_id, component_id, run_key, job_uid, pod_uid);

CREATE OR REPLACE FUNCTION iori_job_issuance.guard_receipt()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $guard$
DECLARE
    body text;
    receipt jsonb;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'protected Job issuance receipts are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'protected Job issuance requires a durable PostgreSQL primary';
    END IF;
    body := pg_catalog.convert_from(NEW.metadata, 'UTF8');
    IF NOT (body IS JSON OBJECT WITH UNIQUE KEYS) THEN
        RAISE EXCEPTION 'invalid protected Job issuance metadata' USING ERRCODE = 'check_violation';
    END IF;
    receipt := body::jsonb;
    IF receipt->'version' IS DISTINCT FROM '1'::jsonb
       OR receipt->>'attempt_id' IS DISTINCT FROM NEW.attempt_id::text
       OR receipt->'slot' IS DISTINCT FROM pg_catalog.jsonb_build_object(
           'installation_id', NEW.installation_id, 'account_id', NEW.account_id, 'project_id', NEW.project_id,
           'application_id', NEW.application_id, 'environment_id', NEW.environment_id, 'component_id', NEW.component_id)
       OR receipt #>> '{job,run_key}' IS DISTINCT FROM NEW.run_key
       OR receipt #>> '{job,uid}' IS DISTINCT FROM NEW.job_uid::text
       OR receipt #>> '{pod,uid}' IS DISTINCT FROM NEW.pod_uid::text
       OR pg_catalog.jsonb_typeof(receipt->'bindings') IS DISTINCT FROM 'array' THEN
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
               AND file_name COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
               AND (previous_file IS NULL OR previous_file COLLATE "C" < file_name COLLATE "C")
               AND kind IN ('config', 'secret', 'database') AND version COLLATE "C" ~ '^[1-9][0-9]{0,18}$'
               AND (length(version) < 19 OR version COLLATE "C" <= '9223372036854775807')
               AND (kind = 'database' OR version = '1')
               AND locator_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$') IS NOT TRUE
    ) THEN
        RAISE EXCEPTION 'invalid protected Job issuance bindings' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE TRIGGER guard_receipt BEFORE INSERT OR UPDATE OR DELETE ON iori_job_issuance.receipts
    FOR EACH ROW EXECUTE FUNCTION iori_job_issuance.guard_receipt();
ALTER TABLE iori_job_issuance.receipts ENABLE ALWAYS TRIGGER guard_receipt;

REVOKE ALL ON SCHEMA iori_job_issuance FROM PUBLIC, iori_job_issuance_runtime;
REVOKE ALL ON iori_job_issuance.receipts FROM PUBLIC, iori_job_issuance_runtime;
REVOKE ALL ON FUNCTION iori_job_issuance.guard_receipt() FROM PUBLIC, iori_job_issuance_runtime;
GRANT USAGE ON SCHEMA iori_job_issuance TO iori_job_issuance_runtime;
GRANT SELECT ON iori_job_issuance.receipts TO iori_job_issuance_runtime;
GRANT INSERT (installation_id, attempt_id, account_id, project_id, application_id, environment_id, component_id,
    run_key, job_uid, pod_uid, metadata) ON iori_job_issuance.receipts TO iori_job_issuance_runtime;

COMMIT;
