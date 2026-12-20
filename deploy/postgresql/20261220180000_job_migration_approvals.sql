-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the Job plan schema owner after 20261207020000_job_plans.sql.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE TABLE IF NOT EXISTS iori_job_plan.migration_approvals (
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
    decision_id text COLLATE "C" NOT NULL CHECK (decision_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    approval_digest text COLLATE "C" NOT NULL CHECK (approval_digest ~ '^sha256:[0-9a-f]{64}$'),
    receipt bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
                 controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, run_key),
    UNIQUE (installation_id, decision_id),
    CHECK (expires_at > timestamptz '1970-01-01 00:00:00+00' AND expires_at < timestamptz '10000-01-01 00:00:00+00'
           AND date_trunc('second', expires_at) = expires_at),
    CHECK (CASE WHEN octet_length(receipt) BETWEEN 2 AND 16 * 1024 THEN
        convert_from(receipt, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS
    ELSE false END)
);

CREATE OR REPLACE FUNCTION iori_job_plan.guard_migration_approval()
RETURNS trigger
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, pg_temp
AS $guard$
DECLARE
    saved_approval iori_job_plan.migration_approvals%ROWTYPE;
    saved_profile bytea;
    saved_definition text;
    profile_exists boolean := true;
    profile jsonb;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'Job migration approvals are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF pg_is_in_recovery() OR current_setting('fsync') <> 'on' OR current_setting('full_page_writes') <> 'on'
       OR current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'Job migration approvals require a durable PostgreSQL primary';
    END IF;
    -- The volatile SELECT after the lock must see a concurrent commit.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'Job plan writes require read committed' USING ERRCODE = 'check_violation';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(
        NEW.installation_id, NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id,
        NEW.owner_id, NEW.target_id, NEW.controller_id, NEW.assignment_generation, NEW.spec_revision,
        NEW.protected_targets_digest, NEW.component_id, NEW.run_key
    )::text, 20261220180000));

    IF TG_TABLE_NAME = 'approved_plans' THEN
        saved_profile := NEW.delivery_profile;
        saved_definition := NEW.definition_digest;
        SELECT a.* INTO saved_approval FROM ONLY iori_job_plan.migration_approvals AS a
        WHERE (a.installation_id, a.account_id, a.project_id, a.application_id, a.environment_id,
               a.owner_id, a.target_id, a.controller_id, a.assignment_generation, a.spec_revision,
               a.protected_targets_digest, a.component_id, a.run_key) =
              (NEW.installation_id, NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id,
               NEW.owner_id, NEW.target_id, NEW.controller_id, NEW.assignment_generation, NEW.spec_revision,
               NEW.protected_targets_digest, NEW.component_id, NEW.run_key);
        IF NOT FOUND THEN
            profile := convert_from(saved_profile, 'UTF8')::jsonb;
            IF profile #> '{directDelivery,jobMigration}' IS NOT NULL OR profile -> 'jobMigrationApproval' IS NOT NULL THEN
                RAISE EXCEPTION 'Job migration plan requires its stored approval'
                    USING ERRCODE = 'check_violation', CONSTRAINT = 'migration_approval_plan_conflict';
            END IF;
            RETURN NEW;
        END IF;
    ELSE
        saved_approval := NEW;
        SELECT p.delivery_profile, p.definition_digest INTO saved_profile, saved_definition
        FROM ONLY iori_job_plan.approved_plans AS p
        WHERE (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id,
               p.owner_id, p.target_id, p.controller_id, p.assignment_generation, p.spec_revision,
               p.protected_targets_digest, p.component_id, p.run_key) =
              (NEW.installation_id, NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id,
               NEW.owner_id, NEW.target_id, NEW.controller_id, NEW.assignment_generation, NEW.spec_revision,
               NEW.protected_targets_digest, NEW.component_id, NEW.run_key);
        profile_exists := FOUND;
    END IF;

    IF clock_timestamp() >= saved_approval.expires_at THEN
        RAISE EXCEPTION 'Job migration approval expired'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'migration_approval_expired';
    END IF;
    profile := convert_from(saved_profile, 'UTF8')::jsonb;
    IF profile_exists AND (saved_definition IS DISTINCT FROM saved_approval.definition_digest
       OR (profile #> '{directDelivery,jobMigration}') IS DISTINCT FROM jsonb_build_object(
           'decisionId', saved_approval.decision_id, 'approvalDigest', saved_approval.approval_digest)
       OR (profile -> 'jobMigrationApproval') IS DISTINCT FROM convert_from(saved_approval.receipt, 'UTF8')::jsonb) THEN
        RAISE EXCEPTION 'Job plan conflicts with stored migration approval'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'migration_approval_plan_conflict';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE TRIGGER guard_migration_approval BEFORE INSERT ON iori_job_plan.approved_plans
FOR EACH ROW EXECUTE FUNCTION iori_job_plan.guard_migration_approval();
ALTER TABLE iori_job_plan.approved_plans ENABLE ALWAYS TRIGGER guard_migration_approval;

CREATE OR REPLACE TRIGGER guard_migration_approval BEFORE INSERT OR UPDATE OR DELETE ON iori_job_plan.migration_approvals
FOR EACH ROW EXECUTE FUNCTION iori_job_plan.guard_migration_approval();
ALTER TABLE iori_job_plan.migration_approvals ENABLE ALWAYS TRIGGER guard_migration_approval;

REVOKE ALL ON iori_job_plan.migration_approvals FROM PUBLIC, iori_job_plan_runtime;
REVOKE ALL ON FUNCTION iori_job_plan.guard_migration_approval() FROM PUBLIC, iori_job_plan_runtime;
GRANT SELECT ON iori_job_plan.migration_approvals TO iori_job_plan_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id,
    controller_id, assignment_generation, spec_revision, protected_targets_digest, component_id, run_key,
    definition_digest, decision_id, approval_digest, receipt, expires_at) ON iori_job_plan.migration_approvals TO iori_job_plan_runtime;

COMMIT;
