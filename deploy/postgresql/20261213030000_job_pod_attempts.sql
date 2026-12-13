-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Draft contract applied by the Job ledger schema owner after the run ledger.
-- An activation is written by the trusted installer only after it verifies
-- that every serving apiserver requires this final admission profile for all
-- Pod CREATEs of the namespace's protected Jobs. Retire the activation before
-- withdrawing that guarantee. The runtime role cannot activate or backfill.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE TABLE IF NOT EXISTS iori_job_ledger.pod_admission_activations (
    activation_id uuid PRIMARY KEY CHECK (activation_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    installation_id text COLLATE "C" NOT NULL CHECK (octet_length(installation_id) BETWEEN 1 AND 128),
    cluster_id text COLLATE "C" NOT NULL CHECK (octet_length(cluster_id) BETWEEN 1 AND 128),
    object_namespace text COLLATE "C" NOT NULL CHECK (octet_length(object_namespace) BETWEEN 1 AND 63),
    namespace_uid text COLLATE "C" NOT NULL CHECK (octet_length(namespace_uid) BETWEEN 1 AND 128),
    profile_digest text COLLATE "C" NOT NULL CHECK (profile_digest ~ '^sha256:[0-9a-f]{64}$'),
    creator_name text COLLATE "C" NOT NULL CHECK (creator_name ~ '^[!-~]{1,253}$' AND creator_name <> 'system:anonymous'),
    creator_uid text COLLATE "C" NOT NULL
        CONSTRAINT pod_admission_pinned_creator_uid CHECK (creator_uid ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    activated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp() CHECK (pg_catalog.isfinite(activated_at)),
    retired_at timestamptz CHECK (pg_catalog.isfinite(retired_at) AND retired_at >= activated_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS pod_admission_active_namespace ON iori_job_ledger.pod_admission_activations
    (installation_id, cluster_id, namespace_uid) WHERE retired_at IS NULL;

CREATE TABLE IF NOT EXISTS iori_job_ledger.pod_admission_lifetimes (
    installation_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    component_id text COLLATE "C" NOT NULL,
    run_key text COLLATE "C" NOT NULL,
    activation_id uuid NOT NULL REFERENCES iori_job_ledger.pod_admission_activations (activation_id),
    preregistered_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp() CHECK (pg_catalog.isfinite(preregistered_at)),
    closed_at timestamptz CHECK (pg_catalog.isfinite(closed_at) AND closed_at >= preregistered_at),
    PRIMARY KEY (installation_id, environment_id, component_id, run_key),
    FOREIGN KEY (installation_id, environment_id, component_id, run_key)
        REFERENCES iori_job_ledger.runs (installation_id, environment_id, component_id, run_key)
);

CREATE TABLE IF NOT EXISTS iori_job_ledger.pod_attempts (
    installation_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    component_id text COLLATE "C" NOT NULL,
    run_key text COLLATE "C" NOT NULL,
    activation_id uuid NOT NULL REFERENCES iori_job_ledger.pod_admission_activations (activation_id),
    job_uid uuid NOT NULL CHECK (job_uid <> '00000000-0000-0000-0000-000000000000'::uuid),
    pod_uid uuid NOT NULL CHECK (pod_uid <> job_uid AND pod_uid <> '00000000-0000-0000-0000-000000000000'::uuid),
    pod_name text COLLATE "C" NOT NULL CHECK (
        octet_length(pod_name) BETWEEN 1 AND 253 AND pod_name ~ '^[a-z0-9]([-a-z0-9]*[a-z0-9])?([.][a-z0-9]([-a-z0-9]*[a-z0-9])?)*$'),
    admission_uid uuid NOT NULL CHECK (admission_uid <> '00000000-0000-0000-0000-000000000000'::uuid),
    shape_digest text COLLATE "C" NOT NULL CHECK (shape_digest ~ '^sha256:[0-9a-f]{64}$'),
    creator_name text COLLATE "C" NOT NULL,
    creator_uid text COLLATE "C" NOT NULL,
    attempt_number integer NOT NULL CONSTRAINT pod_attempt_number_bounds CHECK (attempt_number BETWEEN 1 AND 1024),
    PRIMARY KEY (installation_id, environment_id, component_id, run_key, pod_uid),
    UNIQUE (installation_id, environment_id, component_id, run_key, attempt_number),
    UNIQUE (activation_id, admission_uid),
    UNIQUE (activation_id, pod_uid),
    FOREIGN KEY (installation_id, environment_id, component_id, run_key)
        REFERENCES iori_job_ledger.pod_admission_lifetimes (installation_id, environment_id, component_id, run_key)
);

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_pod_admission_activation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $activation$
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF TG_OP = 'INSERT' AND NEW.retired_at IS NULL THEN
        NEW.activated_at := pg_catalog.clock_timestamp();
    ELSIF TG_OP = 'UPDATE' AND OLD.retired_at IS NULL AND NEW.retired_at IS NOT NULL
          AND (to_jsonb(NEW) - 'retired_at') = (to_jsonb(OLD) - 'retired_at') THEN
        NEW.retired_at := greatest(OLD.activated_at, pg_catalog.clock_timestamp());
    ELSE
        RAISE EXCEPTION 'Job Pod admission activation is immutable except for retirement' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$activation$;

-- Only a new reservation can be preregistered, in that reservation's write.
-- A pre-installation reservation can already have a CREATE in flight.
CREATE OR REPLACE FUNCTION iori_job_ledger.preregister_pod_admission()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $preregister$
DECLARE
    enrolled uuid;
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    SELECT activation.activation_id INTO enrolled FROM iori_job_ledger.pod_admission_activations AS activation
    WHERE (activation.installation_id, activation.cluster_id, activation.object_namespace, activation.namespace_uid) =
          (NEW.installation_id, NEW.cluster_id, NEW.object_namespace, NEW.namespace_uid)
          AND activation.retired_at IS NULL
    FOR SHARE;
    IF FOUND THEN
        INSERT INTO iori_job_ledger.pod_admission_lifetimes (installation_id, environment_id, component_id, run_key, activation_id)
        VALUES (NEW.installation_id, NEW.environment_id, NEW.component_id, NEW.run_key, enrolled);
    END IF;
    RETURN NEW;
END
$preregister$;

CREATE OR REPLACE FUNCTION iori_job_ledger.close_pod_admission_lifetime()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $close_lifetime$
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF OLD.closed_at IS NOT NULL OR NEW.closed_at IS NULL OR
       (to_jsonb(NEW) - 'closed_at') IS DISTINCT FROM (to_jsonb(OLD) - 'closed_at') THEN
        RAISE EXCEPTION 'Job Pod admission lifetime can be closed once' USING ERRCODE = 'check_violation';
    END IF;
    PERFORM 1 FROM iori_job_ledger.pod_admission_activations AS activation
    JOIN iori_job_ledger.runs AS run ON
        (run.installation_id, run.environment_id, run.component_id, run.run_key) =
        (OLD.installation_id, OLD.environment_id, OLD.component_id, OLD.run_key)
    WHERE activation.activation_id = OLD.activation_id AND activation.retired_at IS NULL AND run.state = 'created'
    FOR SHARE OF activation;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Job Pod admission close requires a bound run and active enrollment' USING ERRCODE = 'check_violation';
    END IF;
    NEW.closed_at := greatest(OLD.preregistered_at, pg_catalog.clock_timestamp());
    RETURN NEW;
END
$close_lifetime$;

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_pod_attempt()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $attempt$
DECLARE
    proof_deadline timestamptz;
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    SELECT run.trusted_usable_until INTO proof_deadline
    FROM iori_job_ledger.pod_admission_lifetimes AS lifetime
    JOIN iori_job_ledger.pod_admission_activations AS activation USING (activation_id)
    JOIN iori_job_ledger.runs AS run ON
        (run.installation_id, run.environment_id, run.component_id, run.run_key) =
        (lifetime.installation_id, lifetime.environment_id, lifetime.component_id, lifetime.run_key)
    WHERE (lifetime.installation_id, lifetime.environment_id, lifetime.component_id, lifetime.run_key) =
          (NEW.installation_id, NEW.environment_id, NEW.component_id, NEW.run_key)
      AND lifetime.closed_at IS NULL AND activation.retired_at IS NULL AND lifetime.activation_id = NEW.activation_id
      AND run.state = 'created' AND run.object_uid = NEW.job_uid::text
      AND (activation.creator_name, activation.creator_uid) = (NEW.creator_name, NEW.creator_uid)
    FOR UPDATE OF lifetime FOR SHARE OF activation;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Job Pod admission requires its active open enrollment and exact bound Job' USING ERRCODE = 'check_violation';
    END IF;
    -- Existing identities must reach the unique constraints even when the
    -- lifetime is full. The caller compares the complete candidate on replay.
    SELECT attempt.attempt_number INTO NEW.attempt_number
    FROM iori_job_ledger.pod_attempts AS attempt
    WHERE attempt.activation_id = NEW.activation_id
      AND (attempt.pod_uid = NEW.pod_uid OR attempt.admission_uid = NEW.admission_uid)
    LIMIT 1;
    IF NOT FOUND THEN
        SELECT coalesce(max(attempt.attempt_number), 0) + 1 INTO NEW.attempt_number
        FROM iori_job_ledger.pod_attempts AS attempt
        WHERE (attempt.installation_id, attempt.environment_id, attempt.component_id, attempt.run_key) =
              (NEW.installation_id, NEW.environment_id, NEW.component_id, NEW.run_key);
    END IF;
    -- A registration or exact replay can wait for the activation lock after
    -- the caller's initial check. Sample the primary clock after the wait.
    IF proof_deadline IS NOT NULL AND proof_deadline <= pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION 'Job Pod admission requires fresh trusted proof' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$attempt$;

DROP TRIGGER IF EXISTS guard_pod_admission_activation ON iori_job_ledger.pod_admission_activations;
CREATE TRIGGER guard_pod_admission_activation BEFORE INSERT OR UPDATE OR DELETE ON iori_job_ledger.pod_admission_activations
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.guard_pod_admission_activation();
ALTER TABLE iori_job_ledger.pod_admission_activations ENABLE ALWAYS TRIGGER guard_pod_admission_activation;

DROP TRIGGER IF EXISTS preregister_pod_admission ON iori_job_ledger.runs;
CREATE TRIGGER preregister_pod_admission AFTER INSERT ON iori_job_ledger.runs
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.preregister_pod_admission();
ALTER TABLE iori_job_ledger.runs ENABLE ALWAYS TRIGGER preregister_pod_admission;

DROP TRIGGER IF EXISTS close_pod_admission_lifetime ON iori_job_ledger.pod_admission_lifetimes;
CREATE TRIGGER close_pod_admission_lifetime BEFORE UPDATE ON iori_job_ledger.pod_admission_lifetimes
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.close_pod_admission_lifetime();
ALTER TABLE iori_job_ledger.pod_admission_lifetimes ENABLE ALWAYS TRIGGER close_pod_admission_lifetime;

DROP TRIGGER IF EXISTS guard_pod_attempt ON iori_job_ledger.pod_attempts;
CREATE TRIGGER guard_pod_attempt BEFORE INSERT ON iori_job_ledger.pod_attempts
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.guard_pod_attempt();
ALTER TABLE iori_job_ledger.pod_attempts ENABLE ALWAYS TRIGGER guard_pod_attempt;

REVOKE ALL ON iori_job_ledger.pod_admission_activations, iori_job_ledger.pod_admission_lifetimes, iori_job_ledger.pod_attempts
    FROM PUBLIC, iori_job_ledger_runtime;
REVOKE ALL ON FUNCTION iori_job_ledger.guard_pod_admission_activation(), iori_job_ledger.preregister_pod_admission(),
    iori_job_ledger.close_pod_admission_lifetime(), iori_job_ledger.guard_pod_attempt() FROM PUBLIC, iori_job_ledger_runtime;
GRANT SELECT ON iori_job_ledger.pod_admission_activations, iori_job_ledger.pod_admission_lifetimes, iori_job_ledger.pod_attempts
    TO iori_job_ledger_runtime;
GRANT UPDATE (closed_at) ON iori_job_ledger.pod_admission_lifetimes TO iori_job_ledger_runtime;
GRANT INSERT (installation_id, environment_id, component_id, run_key, activation_id, job_uid, pod_uid, pod_name,
    admission_uid, shape_digest, creator_name, creator_uid) ON iori_job_ledger.pod_attempts TO iori_job_ledger_runtime;

COMMIT;
