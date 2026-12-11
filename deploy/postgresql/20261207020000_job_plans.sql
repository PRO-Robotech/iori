-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the plan schema owner in a UTF-8 database. Provision the
-- iori_job_plan_runtime NOLOGIN group and its dedicated inheriting login first.
-- Grant the group EXECUTE on pg_catalog.pg_control_system() for WAL sampling.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles
        WHERE rolname = 'iori_job_plan_runtime'
          AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_job_plan_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_job_plan;

CREATE TABLE IF NOT EXISTS iori_job_plan.approved_plans (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    owner_id text COLLATE "C" NOT NULL CHECK (owner_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    target_id text COLLATE "C" NOT NULL CHECK (target_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    controller_id text COLLATE "C" NOT NULL CHECK (controller_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0),
    spec_revision bigint NOT NULL CHECK (spec_revision > 0),
    protected_targets_digest text COLLATE "C" NOT NULL CHECK (protected_targets_digest ~ '^sha256:[0-9a-f]{64}$'),
    component_id text COLLATE "C" NOT NULL CHECK (component_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    run_key text COLLATE "C" NOT NULL CHECK (run_key ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    definition_digest text COLLATE "C" NOT NULL CHECK (definition_digest ~ '^sha256:[0-9a-f]{64}$'),
    snapshot_digest text COLLATE "C" NOT NULL CHECK (snapshot_digest ~ '^sha256:[0-9a-f]{64}$'),
    change_digest text COLLATE "C" NOT NULL CHECK (change_digest ~ '^sha256:[0-9a-f]{64}$'),
    image_digest text COLLATE "C" NOT NULL CHECK (image_digest ~ '^sha256:[0-9a-f]{64}$'),
    manifest_digest text COLLATE "C" NOT NULL CHECK (manifest_digest ~ '^sha256:[0-9a-f]{64}$'),
    cluster_id text COLLATE "C" NOT NULL CHECK (cluster_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    namespace_uid text COLLATE "C" NOT NULL CHECK (namespace_uid ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    job_name text COLLATE "C" NOT NULL CHECK (job_name ~ '^iori-job-[0-9a-f]{52}$'),
    pod_template bytea NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
                 controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, run_key),
    CHECK (approved_at > timestamptz '0001-01-01 00:00:00+00' AND approved_at < timestamptz '10000-01-01 00:00:00+00'),
    CHECK (CASE WHEN octet_length(pod_template) BETWEEN 2 AND 512 * 1024 THEN
        change_digest = 'sha256:' || encode(sha256(pod_template), 'hex')
        AND convert_from(pod_template, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS
    ELSE false END)
);

-- Earlier template-only approvals retain their original row and can still be
-- read by the start/admission paths. New publications include the private profile.
ALTER TABLE iori_job_plan.approved_plans ADD COLUMN IF NOT EXISTS delivery_profile bytea
    CHECK (CASE WHEN delivery_profile IS NULL THEN true
                WHEN octet_length(delivery_profile) BETWEEN 2 AND 256 * 1024 THEN
                    convert_from(delivery_profile, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS
                ELSE false END);

CREATE OR REPLACE FUNCTION iori_job_plan.guard_approval()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $guard$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'protected Job plans are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.delivery_profile IS NULL THEN
        RAISE EXCEPTION 'protected Job plans require a delivery profile' USING ERRCODE = 'not_null_violation';
    END IF;
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'protected Job plans require a durable PostgreSQL primary';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE TRIGGER guard_approval
BEFORE INSERT OR UPDATE OR DELETE ON iori_job_plan.approved_plans
FOR EACH ROW EXECUTE FUNCTION iori_job_plan.guard_approval();

ALTER TABLE iori_job_plan.approved_plans ENABLE ALWAYS TRIGGER guard_approval;

REVOKE ALL ON SCHEMA iori_job_plan FROM PUBLIC, iori_job_plan_runtime;
REVOKE ALL ON iori_job_plan.approved_plans FROM PUBLIC, iori_job_plan_runtime;
REVOKE ALL ON FUNCTION iori_job_plan.guard_approval() FROM PUBLIC, iori_job_plan_runtime;
GRANT USAGE ON SCHEMA iori_job_plan TO iori_job_plan_runtime;
GRANT SELECT ON iori_job_plan.approved_plans TO iori_job_plan_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
    controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, run_key,
    definition_digest, snapshot_digest, change_digest, image_digest, manifest_digest, cluster_id, namespace_uid,
    job_name, pod_template, delivery_profile) ON iori_job_plan.approved_plans TO iori_job_plan_runtime;

COMMIT;
