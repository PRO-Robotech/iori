-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the ledger schema owner in a dedicated UTF-8 database. Provision
-- the restricted NOLOGIN group and a separate inheriting login first. The
-- database administrator also grants EXECUTE on pg_catalog.pg_control_system()
-- to the group for WAL sampling on the serving session.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles
        WHERE rolname = 'iori_job_ledger_runtime'
          AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_job_ledger_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_job_ledger;

CREATE TABLE IF NOT EXISTS iori_job_ledger.gates (
    installation_id text COLLATE "C" NOT NULL CHECK (octet_length(installation_id) BETWEEN 1 AND 128),
    environment_id text COLLATE "C" NOT NULL CHECK (octet_length(environment_id) BETWEEN 1 AND 128),
    owner_id text COLLATE "C" NOT NULL CHECK (octet_length(owner_id) BETWEEN 1 AND 1024),
    target_id text COLLATE "C" NOT NULL CHECK (octet_length(target_id) BETWEEN 1 AND 128),
    account_id text COLLATE "C" NOT NULL CHECK (octet_length(account_id) BETWEEN 1 AND 128),
    project_id text COLLATE "C" NOT NULL CHECK (octet_length(project_id) BETWEEN 1 AND 128),
    application_id text COLLATE "C" NOT NULL CHECK (octet_length(application_id) BETWEEN 1 AND 128),
    generation bigint NOT NULL CHECK (generation > 0),
    revision bigint NOT NULL CHECK (revision >= 0),
    targets_digest text COLLATE "C" NOT NULL CHECK (octet_length(targets_digest) BETWEEN 1 AND 128),
    controller_id text COLLATE "C" NOT NULL CHECK (octet_length(controller_id) BETWEEN 1 AND 1024),
    is_open boolean NOT NULL,
    fence_ready_at timestamptz CHECK (pg_catalog.isfinite(fence_ready_at)),
    barrier_expires_at timestamptz,
    barrier_digest text COLLATE "C",
    CONSTRAINT gates_opening_evidence CHECK (
        (NOT is_open AND barrier_expires_at IS NULL AND barrier_digest IS NULL)
        OR (is_open AND fence_ready_at IS NOT NULL
            AND barrier_expires_at IS NOT NULL AND pg_catalog.isfinite(barrier_expires_at)
            AND barrier_expires_at > 'epoch'::timestamptz
            AND barrier_expires_at = pg_catalog.date_trunc('second', barrier_expires_at)
            AND barrier_digest IS NOT NULL AND barrier_digest ~ '^sha256:[0-9a-f]{64}$')
    ),
    PRIMARY KEY (installation_id, environment_id, target_id)
);

-- Earlier trial schemas could open a gate without recording barrier evidence.
-- Stop before changing their journal or granting runtime access.
DO $layout$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_job_ledger.gates'::regclass AND conname = 'gates_opening_evidence'
          AND contype = 'c' AND convalidated AND conenforced
    ) THEN
        RAISE EXCEPTION 'existing Job ledger schema lacks opening evidence; provision a new ledger database or migrate the trial journal separately'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$layout$;

CREATE TABLE IF NOT EXISTS iori_job_ledger.runs (
    installation_id text COLLATE "C" NOT NULL CHECK (octet_length(installation_id) BETWEEN 1 AND 128),
    environment_id text COLLATE "C" NOT NULL CHECK (octet_length(environment_id) BETWEEN 1 AND 128),
    component_id text COLLATE "C" NOT NULL CHECK (octet_length(component_id) BETWEEN 1 AND 128),
    run_key text COLLATE "C" NOT NULL CHECK (octet_length(run_key) BETWEEN 1 AND 128),
    account_id text COLLATE "C" NOT NULL CHECK (octet_length(account_id) BETWEEN 1 AND 128),
    project_id text COLLATE "C" NOT NULL CHECK (octet_length(project_id) BETWEEN 1 AND 128),
    application_id text COLLATE "C" NOT NULL CHECK (octet_length(application_id) BETWEEN 1 AND 128),
    owner_id text COLLATE "C" NOT NULL CHECK (octet_length(owner_id) BETWEEN 1 AND 1024),
    target_id text COLLATE "C" NOT NULL CHECK (octet_length(target_id) BETWEEN 1 AND 128),
    generation bigint NOT NULL CHECK (generation > 0),
    revision bigint NOT NULL CHECK (revision >= 0),
    targets_digest text COLLATE "C" NOT NULL CHECK (octet_length(targets_digest) BETWEEN 1 AND 128),
    controller_id text COLLATE "C" NOT NULL CHECK (octet_length(controller_id) BETWEEN 1 AND 1024),
    definition_digest text COLLATE "C" NOT NULL CHECK (octet_length(definition_digest) BETWEEN 1 AND 128),
    change_digest text COLLATE "C" NOT NULL CHECK (octet_length(change_digest) BETWEEN 1 AND 128),
    image_digest text COLLATE "C" NOT NULL CHECK (octet_length(image_digest) BETWEEN 1 AND 128),
    cluster_id text COLLATE "C" NOT NULL CHECK (octet_length(cluster_id) BETWEEN 1 AND 128),
    object_namespace text COLLATE "C" NOT NULL CHECK (object_namespace = account_id),
    namespace_uid text COLLATE "C" NOT NULL CHECK (octet_length(namespace_uid) BETWEEN 1 AND 128),
    object_name text COLLATE "C" NOT NULL CHECK (octet_length(object_name) BETWEEN 1 AND 253),
    run_marker text COLLATE "C" NOT NULL CHECK (octet_length(run_marker) BETWEEN 1 AND 1024),
    fence_marker text COLLATE "C" NOT NULL CHECK (octet_length(fence_marker) BETWEEN 1 AND 1024 AND fence_marker <> run_marker),
    fence_claimed boolean NOT NULL DEFAULT false,
    state text COLLATE "C" NOT NULL DEFAULT 'reserved',
    object_uid text COLLATE "C" CHECK (octet_length(object_uid) BETWEEN 1 AND 128),
    PRIMARY KEY (installation_id, environment_id, component_id, run_key),
    UNIQUE (cluster_id, namespace_uid, object_name),
    FOREIGN KEY (installation_id, environment_id, target_id)
        REFERENCES iori_job_ledger.gates (installation_id, environment_id, target_id),
    CHECK ((state = 'reserved' AND object_uid IS NULL)
        OR (state = 'created' AND object_uid IS NOT NULL)
        OR (state = 'fenced' AND object_uid IS NOT NULL AND fence_claimed))
);

-- The canonical environment ID identifies its full address. All targets for
-- one owner share a single unresolved dispatch in that environment.
CREATE UNIQUE INDEX IF NOT EXISTS runs_one_reserved_owner ON iori_job_ledger.runs
    (installation_id, environment_id, owner_id) WHERE state = 'reserved';

-- A created Job settles dispatch and remains pending for drain.
CREATE INDEX IF NOT EXISTS runs_pending_scope ON iori_job_ledger.runs
    (installation_id, environment_id, owner_id, target_id, component_id, run_key)
    WHERE state IN ('reserved', 'created');

CREATE OR REPLACE FUNCTION iori_job_ledger.require_durable_write()
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $durable$
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'Job ledger requires a durable PostgreSQL primary';
    END IF;
END
$durable$;

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_gate()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $gate$
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF TG_OP = 'INSERT' THEN
        IF NEW.is_open OR NEW.fence_ready_at IS NOT NULL THEN
            RAISE EXCEPTION 'Job gate must start closed without a fence checkpoint' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;

    IF (OLD.installation_id, OLD.environment_id, OLD.owner_id, OLD.target_id, OLD.account_id, OLD.project_id, OLD.application_id)
       IS DISTINCT FROM
       (NEW.installation_id, NEW.environment_id, NEW.owner_id, NEW.target_id, NEW.account_id, NEW.project_id, NEW.application_id)
       OR NEW.generation < OLD.generation OR NEW.revision < OLD.revision
       OR (NEW.generation = OLD.generation AND (NEW.targets_digest, NEW.controller_id)
           IS DISTINCT FROM (OLD.targets_digest, OLD.controller_id)) THEN
        RAISE EXCEPTION 'Job gate must preserve its scope and advance monotonically' USING ERRCODE = 'check_violation';
    END IF;

    IF (NEW.generation, NEW.revision) = (OLD.generation, OLD.revision) THEN
        IF OLD.is_open OR EXISTS (
            SELECT FROM iori_job_ledger.runs AS run
            WHERE (run.installation_id, run.environment_id, run.owner_id, run.target_id) =
                  (OLD.installation_id, OLD.environment_id, OLD.owner_id, OLD.target_id)
              AND run.state IN ('reserved', 'created')
        ) THEN
            RAISE EXCEPTION 'Job gate checkpoint or opening requires a closed epoch and resolved predecessors' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.is_open THEN
            IF OLD.fence_ready_at IS NULL OR NEW.fence_ready_at IS DISTINCT FROM OLD.fence_ready_at THEN
                RAISE EXCEPTION 'Job gate opening requires its recorded fence checkpoint' USING ERRCODE = 'check_violation';
            END IF;
            -- Sample the primary clock at the row write, after any wait for
            -- locks and checks. An expired update affects no row. Commit and
            -- remote WAL confirmation may complete after this deadline.
            IF NEW.barrier_expires_at <= pg_catalog.clock_timestamp() THEN
                RETURN NULL;
            END IF;
        ELSIF OLD.fence_ready_at IS NULL AND NEW.fence_ready_at IS NOT NULL THEN
            NEW.fence_ready_at := pg_catalog.date_trunc('milliseconds', pg_catalog.clock_timestamp()) + interval '1 millisecond';
        ELSE
            RAISE EXCEPTION 'Job gate fence checkpoint can be recorded only once' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.is_open OR NEW.fence_ready_at IS NOT NULL THEN
        RAISE EXCEPTION 'a new Job gate epoch must start closed without a fence checkpoint' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$gate$;

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_run()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $run$
DECLARE
    gate iori_job_ledger.gates%ROWTYPE;
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF TG_OP = 'UPDATE' THEN
        IF OLD.state <> 'reserved' OR
           (to_jsonb(NEW) - 'state' - 'object_uid' - 'fence_claimed') IS DISTINCT FROM
           (to_jsonb(OLD) - 'state' - 'object_uid' - 'fence_claimed') THEN
            RAISE EXCEPTION 'Job ledger reservation and bound identity are immutable' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.state IN ('created', 'fenced') AND NEW.fence_claimed = OLD.fence_claimed THEN
            RETURN NEW;
        END IF;
        IF NEW.state <> 'reserved' OR OLD.fence_claimed OR NOT NEW.fence_claimed THEN
            RAISE EXCEPTION 'invalid Job fence dispatch claim' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.state <> 'reserved' OR NEW.fence_claimed THEN
        RAISE EXCEPTION 'Job ledger requires an unclaimed reservation first' USING ERRCODE = 'check_violation';
    END IF;

    SELECT * INTO gate FROM iori_job_ledger.gates AS current
    WHERE (current.installation_id, current.environment_id, current.target_id) =
          (NEW.installation_id, NEW.environment_id, NEW.target_id)
    FOR SHARE;
    IF NOT FOUND OR (NEW.owner_id, NEW.account_id, NEW.project_id, NEW.application_id) IS DISTINCT FROM
                    (gate.owner_id, gate.account_id, gate.project_id, gate.application_id) THEN
        RAISE EXCEPTION 'Job reservation must use its canonical gate scope' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NOT gate.is_open OR (NEW.generation, NEW.revision, NEW.targets_digest, NEW.controller_id) IS DISTINCT FROM
           (gate.generation, gate.revision, gate.targets_digest, gate.controller_id) THEN
            RAISE EXCEPTION 'Job reservation requires its exact open epoch' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF gate.is_open OR gate.generation < NEW.generation OR gate.revision < NEW.revision
          OR (gate.generation, gate.revision) = (NEW.generation, NEW.revision) THEN
        RAISE EXCEPTION 'Job fence dispatch requires a closed successor epoch' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$run$;

CREATE OR REPLACE TRIGGER guard_gate BEFORE INSERT OR UPDATE ON iori_job_ledger.gates
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.guard_gate();
CREATE OR REPLACE TRIGGER guard_run BEFORE INSERT OR UPDATE ON iori_job_ledger.runs
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.guard_run();
ALTER TABLE iori_job_ledger.gates ENABLE ALWAYS TRIGGER guard_gate;
ALTER TABLE iori_job_ledger.runs ENABLE ALWAYS TRIGGER guard_run;

REVOKE ALL ON SCHEMA iori_job_ledger FROM PUBLIC, iori_job_ledger_runtime;
REVOKE ALL ON iori_job_ledger.gates, iori_job_ledger.runs FROM PUBLIC, iori_job_ledger_runtime;
REVOKE ALL ON FUNCTION iori_job_ledger.require_durable_write(), iori_job_ledger.guard_gate(), iori_job_ledger.guard_run()
    FROM PUBLIC, iori_job_ledger_runtime;
GRANT USAGE ON SCHEMA iori_job_ledger TO iori_job_ledger_runtime;
GRANT EXECUTE ON FUNCTION iori_job_ledger.require_durable_write() TO iori_job_ledger_runtime;
GRANT SELECT, INSERT ON iori_job_ledger.gates TO iori_job_ledger_runtime;
GRANT UPDATE (generation, revision, targets_digest, controller_id, is_open, fence_ready_at, barrier_expires_at, barrier_digest)
    ON iori_job_ledger.gates TO iori_job_ledger_runtime;
GRANT SELECT ON iori_job_ledger.runs TO iori_job_ledger_runtime;
GRANT INSERT (installation_id, environment_id, component_id, run_key, account_id, project_id, application_id,
    owner_id, target_id, generation, revision, targets_digest, controller_id, definition_digest, change_digest, image_digest,
    cluster_id, object_namespace, namespace_uid, object_name, run_marker, fence_marker)
    ON iori_job_ledger.runs TO iori_job_ledger_runtime;
GRANT UPDATE (state, fence_claimed, object_uid) ON iori_job_ledger.runs TO iori_job_ledger_runtime;

COMMIT;
