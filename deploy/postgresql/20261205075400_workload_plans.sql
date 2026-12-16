-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the workload plan owner in its dedicated UTF-8 database. The
-- operator provisions the iori_workload_plan_runtime group and login first.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS role
        WHERE role.rolname = 'iori_workload_plan_runtime'
          AND NOT (role.rolcanlogin OR role.rolsuper OR role.rolbypassrls
                   OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_workload_plan_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_workload_plan;

CREATE TABLE IF NOT EXISTS iori_workload_plan.approved_plans (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0),
    spec_revision bigint NOT NULL CHECK (spec_revision > 0),
    protected_targets_digest text COLLATE "C" NOT NULL CHECK (protected_targets_digest ~ '^sha256:[0-9a-f]{64}$'),
    target_id text COLLATE "C" NOT NULL CHECK (target_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    component_id text COLLATE "C" NOT NULL CHECK (component_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    profile_id text COLLATE "C" NOT NULL CHECK (profile_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    data bytea NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id,
                 assignment_generation, spec_revision, protected_targets_digest, target_id, component_id),
    CHECK (approved_at > timestamptz '0001-01-01 00:00:00+00' AND approved_at < timestamptz '10000-01-01 00:00:00+00'),
    CHECK (CASE WHEN octet_length(data) BETWEEN 1 AND 4 * 1024 * 1024 THEN
        convert_from(data, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS
        AND (convert_from(data, 'UTF8')::jsonb ->> 'profileId' = profile_id) IS TRUE
    ELSE false END)
);

CREATE UNIQUE INDEX IF NOT EXISTS approved_plans_exact_profile ON iori_workload_plan.approved_plans
    (installation_id, account_id, project_id, application_id, environment_id,
     assignment_generation, spec_revision, protected_targets_digest, target_id, component_id, profile_id);

CREATE TABLE IF NOT EXISTS iori_workload_plan.deployment_pod_admissions (
    installation_id text COLLATE "C" NOT NULL,
    cluster_id text COLLATE "C" NOT NULL CHECK (cluster_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    pod_uid text COLLATE "C" NOT NULL CHECK (pod_uid ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    assignment_generation bigint NOT NULL,
    spec_revision bigint NOT NULL,
    protected_targets_digest text COLLATE "C" NOT NULL,
    target_id text COLLATE "C" NOT NULL,
    component_id text COLLATE "C" NOT NULL,
    profile_id text COLLATE "C" NOT NULL,
    data bytea NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 64 * 1024),
    PRIMARY KEY (installation_id, cluster_id, pod_uid),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id,
                 assignment_generation, spec_revision, protected_targets_digest, target_id, component_id, profile_id)
        REFERENCES iori_workload_plan.approved_plans
            (installation_id, account_id, project_id, application_id, environment_id,
             assignment_generation, spec_revision, protected_targets_digest, target_id, component_id, profile_id)
);

CREATE OR REPLACE FUNCTION iori_workload_plan.require_durable_insert()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $durable$
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'workload plans require a durable PostgreSQL primary';
    END IF;
    RETURN NEW;
END
$durable$;

CREATE OR REPLACE TRIGGER require_durable_insert
BEFORE INSERT ON iori_workload_plan.approved_plans
FOR EACH ROW EXECUTE FUNCTION iori_workload_plan.require_durable_insert();

CREATE OR REPLACE TRIGGER require_durable_insert
BEFORE INSERT ON iori_workload_plan.deployment_pod_admissions
FOR EACH ROW EXECUTE FUNCTION iori_workload_plan.require_durable_insert();

ALTER TABLE iori_workload_plan.approved_plans ENABLE ALWAYS TRIGGER require_durable_insert;
ALTER TABLE iori_workload_plan.deployment_pod_admissions ENABLE ALWAYS TRIGGER require_durable_insert;

REVOKE ALL ON SCHEMA iori_workload_plan FROM PUBLIC, iori_workload_plan_runtime;
REVOKE ALL ON iori_workload_plan.approved_plans FROM PUBLIC, iori_workload_plan_runtime;
REVOKE ALL ON iori_workload_plan.deployment_pod_admissions FROM PUBLIC, iori_workload_plan_runtime;
REVOKE ALL ON FUNCTION iori_workload_plan.require_durable_insert() FROM PUBLIC, iori_workload_plan_runtime;
GRANT USAGE ON SCHEMA iori_workload_plan TO iori_workload_plan_runtime;
GRANT SELECT ON iori_workload_plan.approved_plans TO iori_workload_plan_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id,
    assignment_generation, spec_revision, protected_targets_digest, target_id, component_id, profile_id, data)
    ON iori_workload_plan.approved_plans TO iori_workload_plan_runtime;
GRANT SELECT, INSERT ON iori_workload_plan.deployment_pod_admissions TO iori_workload_plan_runtime;

-- Standalone plan installations may omit the fence reader. The delivery
-- proxy uses this existing login to read the receipt and its exact approval.
DO $reader$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_workload_fence_reader') THEN
        GRANT USAGE ON SCHEMA iori_workload_plan TO iori_workload_fence_reader;
        GRANT SELECT ON iori_workload_plan.approved_plans, iori_workload_plan.deployment_pod_admissions
            TO iori_workload_fence_reader;
    END IF;
END
$reader$;

COMMIT;
