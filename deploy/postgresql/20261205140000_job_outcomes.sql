-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the ledger schema owner after 20261205130000_job_ledger.sql.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE TABLE IF NOT EXISTS iori_job_ledger.outcomes (
    installation_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    component_id text COLLATE "C" NOT NULL,
    run_key text COLLATE "C" NOT NULL,
    job_uid text COLLATE "C" NOT NULL CHECK (job_uid ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    state text COLLATE "C" NOT NULL CHECK (state IN ('succeeded', 'failed')),
    runtime_image_digest text COLLATE "C" NOT NULL CHECK (runtime_image_digest ~ '^sha256:[0-9a-f]{64}$'),
    execution_evidence_ref text COLLATE "C" NOT NULL CHECK (execution_evidence_ref ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    outcome_ref text COLLATE "C" NOT NULL CHECK (outcome_ref ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    completed_at timestamptz NOT NULL CHECK (
        pg_catalog.isfinite(completed_at) AND completed_at >= '1970-01-01T00:00:01Z'::timestamptz
        AND completed_at < '10000-01-01T00:00:00Z'::timestamptz
    ),
    -- PostgreSQL timestamps preserve microseconds. Keep the remaining digits
    -- so a changed completion time cannot succeed as an exact replay.
    completed_at_submicrosecond smallint NOT NULL CHECK (completed_at_submicrosecond BETWEEN 0 AND 999),
    bindings jsonb NOT NULL CHECK (
        CASE WHEN pg_catalog.jsonb_typeof(bindings) = 'array' THEN pg_catalog.jsonb_array_length(bindings) <= 32 ELSE false END
    ),
    fence_dispatch_closed boolean NOT NULL,
    PRIMARY KEY (installation_id, environment_id, component_id, run_key),
    FOREIGN KEY (installation_id, environment_id, component_id, run_key)
        REFERENCES iori_job_ledger.runs (installation_id, environment_id, component_id, run_key)
);

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_outcome()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $outcome$
DECLARE
    bound iori_job_ledger.runs%ROWTYPE;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'terminal Job evidence is immutable' USING ERRCODE = 'check_violation';
    END IF;
    PERFORM iori_job_ledger.require_durable_write();

    SELECT * INTO bound FROM iori_job_ledger.runs AS run
    WHERE (run.installation_id, run.environment_id, run.component_id, run.run_key) =
          (NEW.installation_id, NEW.environment_id, NEW.component_id, NEW.run_key)
    FOR SHARE;
    IF NOT FOUND OR bound.state <> 'created' OR bound.object_uid IS DISTINCT FROM NEW.job_uid
       OR (bound.fence_claimed AND NOT NEW.fence_dispatch_closed) THEN
        RAISE EXCEPTION 'terminal Job evidence requires the bound real Job and closure of each claimed fence dispatch'
            USING ERRCODE = 'check_violation';
    END IF;
    IF bound.trusted_policy_generation IS NOT NULL
       AND bound.trusted_manifest_digest IS DISTINCT FROM NEW.runtime_image_digest THEN
        RAISE EXCEPTION 'terminal Job image must match the trusted native manifest' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.completed_at > pg_catalog.clock_timestamp() THEN
        RAISE EXCEPTION 'terminal Job completion cannot be in the future' USING ERRCODE = 'check_violation';
    END IF;

    IF pg_catalog.jsonb_typeof(NEW.bindings) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'Job bindings must be an array' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (
        SELECT FROM (
            SELECT binding, kind, id, version, slot, lag(slot) OVER (ORDER BY position) AS previous_slot
            FROM pg_catalog.jsonb_array_elements(NEW.bindings) WITH ORDINALITY AS b(binding, position)
            CROSS JOIN LATERAL (
                SELECT binding->>'kind', binding->>'id', binding->>'version', binding->>'slot'
            ) AS fields(kind, id, version, slot)
        ) AS entries
        WHERE (binding = pg_catalog.jsonb_build_object('kind', kind, 'id', id, 'version', version, 'slot', slot)
            AND slot COLLATE "C" ~ '^[A-Z_][A-Z0-9_]{0,63}$'
            AND (previous_slot IS NULL OR previous_slot COLLATE "C" < slot COLLATE "C")
            AND CASE kind
                WHEN 'database' THEN id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
                    AND version COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
                WHEN 'config' THEN id COLLATE "C" ~ '^icf-[0-9a-hjkmnp-tv-z]{17}$'
                    AND slot <> 'DATABASE_URL'
                    AND version COLLATE "C" ~ '^[1-9][0-9]{0,18}$'
                    AND (length(version) < 19 OR version COLLATE "C" <= '9223372036854775807')
                WHEN 'secret' THEN id COLLATE "C" ~ '^ise-[0-9a-hjkmnp-tv-z]{17}$'
                    AND version COLLATE "C" ~ '^[1-9][0-9]{0,18}$'
                    AND (length(version) < 19 OR version COLLATE "C" <= '9223372036854775807')
                ELSE false
            END) IS NOT TRUE
    ) THEN
        RAISE EXCEPTION 'terminal Job bindings must be unique, exact references ordered by slot'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$outcome$;

-- A durable, verified terminal result releases the finished real Job from
-- the gate checkpoint while its run row still owns the protected name.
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
              AND NOT EXISTS (
                  SELECT FROM iori_job_ledger.outcomes AS outcome
                  WHERE (outcome.installation_id, outcome.environment_id, outcome.component_id, outcome.run_key) =
                        (run.installation_id, run.environment_id, run.component_id, run.run_key)
                    AND (run.trusted_policy_generation IS NULL OR outcome.runtime_image_digest = run.trusted_manifest_digest)
              )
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

CREATE OR REPLACE TRIGGER guard_outcome BEFORE INSERT OR UPDATE OR DELETE ON iori_job_ledger.outcomes
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.guard_outcome();
ALTER TABLE iori_job_ledger.outcomes ENABLE ALWAYS TRIGGER guard_outcome;

REVOKE ALL ON iori_job_ledger.outcomes FROM PUBLIC, iori_job_ledger_runtime;
REVOKE ALL ON FUNCTION iori_job_ledger.guard_outcome() FROM PUBLIC, iori_job_ledger_runtime;
GRANT SELECT, INSERT ON iori_job_ledger.outcomes TO iori_job_ledger_runtime;

-- NULL is retained for historical gates and runs. An explicit base admission
-- needs only the policy generation. Its scope and pair are the row's own.
ALTER TABLE iori_job_ledger.gates ADD COLUMN IF NOT EXISTS base_policy_generation bigint
    CONSTRAINT gates_base_policy_admission_shape
    CHECK (base_policy_generation IS NULL OR (base_policy_generation >= 0 AND is_open));
ALTER TABLE iori_job_ledger.runs ADD COLUMN IF NOT EXISTS base_policy_generation bigint
    CHECK (base_policy_generation >= 0);

ALTER TABLE iori_job_ledger.gates
    ADD COLUMN IF NOT EXISTS trusted_policy_generation bigint,
    ADD COLUMN IF NOT EXISTS trusted_policy_id text COLLATE "C",
    ADD COLUMN IF NOT EXISTS trusted_policy_revision text COLLATE "C",
    ADD COLUMN IF NOT EXISTS trusted_policy_digest text COLLATE "C",
    ADD COLUMN IF NOT EXISTS activation_bundle_digest text COLLATE "C";
ALTER TABLE iori_job_ledger.runs
    ADD COLUMN IF NOT EXISTS trusted_policy_generation bigint,
    ADD COLUMN IF NOT EXISTS trusted_policy_id text COLLATE "C",
    ADD COLUMN IF NOT EXISTS trusted_policy_revision text COLLATE "C",
    ADD COLUMN IF NOT EXISTS trusted_policy_digest text COLLATE "C",
    ADD COLUMN IF NOT EXISTS trusted_manifest_digest text COLLATE "C",
    ADD COLUMN IF NOT EXISTS trusted_usable_until timestamptz,
    ADD COLUMN IF NOT EXISTS activation_bundle_digest text COLLATE "C";

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_gate_base_admission()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $gate$
BEGIN
    IF NEW.is_open THEN
        IF NEW.activation_bundle_digest IS NOT NULL AND
            (NEW.activation_bundle_digest !~ '^sha256:[0-9a-f]{64}$' OR
             NEW.activation_bundle_digest IS DISTINCT FROM NEW.barrier_digest) THEN
            RAISE EXCEPTION 'Job gate activation must match its accepted barrier digest' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.trusted_policy_generation IS NOT NULL THEN
            IF NEW.base_policy_generation IS NOT NULL OR NEW.trusted_policy_generation <= 0 OR
                NEW.trusted_policy_id IS NULL OR NEW.trusted_policy_id !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR
                NEW.trusted_policy_revision IS NULL OR NEW.trusted_policy_revision !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR
                NEW.trusted_policy_digest IS NULL OR NEW.trusted_policy_digest !~ '^sha256:[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'Job gate opening requires an exact trusted policy admission' USING ERRCODE = 'check_violation';
            END IF;
        ELSIF NEW.base_policy_generation IS NULL OR NEW.base_policy_generation < 0 OR
            pg_catalog.num_nonnulls(NEW.trusted_policy_id, NEW.trusted_policy_revision, NEW.trusted_policy_digest) <> 0 THEN
            RAISE EXCEPTION 'Job gate opening requires an explicit policy admission' USING ERRCODE = 'check_violation';
        END IF;
    ELSE
        NEW.base_policy_generation := NULL;
        NEW.trusted_policy_generation := NULL;
        NEW.trusted_policy_id := NULL;
        NEW.trusted_policy_revision := NULL;
        NEW.trusted_policy_digest := NULL;
        NEW.activation_bundle_digest := NULL;
    END IF;
    RETURN NEW;
END
$gate$;

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_run_base_admission()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $run$
DECLARE
    gate_policy iori_job_ledger.gates%ROWTYPE;
BEGIN
    -- guard_run has already locked and verified the exact open gate. Keep its
    -- original check and retain any still-pending run from before this update.
    SELECT current.* INTO gate_policy
    FROM iori_job_ledger.gates AS current
    WHERE (current.installation_id, current.environment_id, current.target_id) =
          (NEW.installation_id, NEW.environment_id, NEW.target_id);
    IF NOT FOUND OR NEW.activation_bundle_digest IS DISTINCT FROM gate_policy.activation_bundle_digest THEN
        RAISE EXCEPTION 'Job reservation requires its exact policy admission' USING ERRCODE = 'check_violation';
    END IF;
    IF gate_policy.trusted_policy_generation IS NOT NULL THEN
        IF NEW.base_policy_generation IS NOT NULL OR
            (NEW.trusted_policy_generation, NEW.trusted_policy_id, NEW.trusted_policy_revision, NEW.trusted_policy_digest)
            IS DISTINCT FROM (gate_policy.trusted_policy_generation, gate_policy.trusted_policy_id,
                              gate_policy.trusted_policy_revision, gate_policy.trusted_policy_digest) OR
            NEW.trusted_manifest_digest IS NULL OR NEW.trusted_manifest_digest !~ '^sha256:[0-9a-f]{64}$' OR
            NEW.trusted_usable_until IS NULL OR NOT pg_catalog.isfinite(NEW.trusted_usable_until) THEN
            RAISE EXCEPTION 'Job reservation requires a matching trusted policy admission' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.trusted_usable_until <= pg_catalog.clock_timestamp() THEN
            RETURN NULL;
        END IF;
    ELSIF NEW.base_policy_generation IS NULL OR NEW.base_policy_generation < 0 OR
        (gate_policy.base_policy_generation IS NOT NULL AND NEW.base_policy_generation <> gate_policy.base_policy_generation) OR
        pg_catalog.num_nonnulls(NEW.trusted_policy_generation, NEW.trusted_policy_id, NEW.trusted_policy_revision,
                               NEW.trusted_policy_digest, NEW.trusted_manifest_digest, NEW.trusted_usable_until) <> 0 THEN
        RAISE EXCEPTION 'Job reservation requires a matching explicit base policy admission' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$run$;

CREATE OR REPLACE TRIGGER guard_gate_base_admission BEFORE INSERT OR UPDATE ON iori_job_ledger.gates
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.guard_gate_base_admission();
CREATE OR REPLACE TRIGGER guard_run_base_admission BEFORE INSERT ON iori_job_ledger.runs
    FOR EACH ROW EXECUTE FUNCTION iori_job_ledger.guard_run_base_admission();
ALTER TABLE iori_job_ledger.gates ENABLE ALWAYS TRIGGER guard_gate_base_admission;
ALTER TABLE iori_job_ledger.runs ENABLE ALWAYS TRIGGER guard_run_base_admission;

REVOKE ALL ON FUNCTION iori_job_ledger.guard_gate_base_admission(), iori_job_ledger.guard_run_base_admission()
    FROM PUBLIC, iori_job_ledger_runtime;
GRANT UPDATE (base_policy_generation) ON iori_job_ledger.gates TO iori_job_ledger_runtime;
GRANT INSERT (base_policy_generation) ON iori_job_ledger.runs TO iori_job_ledger_runtime;
GRANT UPDATE (trusted_policy_generation, trusted_policy_id, trusted_policy_revision, trusted_policy_digest, activation_bundle_digest)
    ON iori_job_ledger.gates TO iori_job_ledger_runtime;
GRANT INSERT (trusted_policy_generation, trusted_policy_id, trusted_policy_revision, trusted_policy_digest,
              trusted_manifest_digest, trusted_usable_until, activation_bundle_digest) ON iori_job_ledger.runs TO iori_job_ledger_runtime;

COMMIT;
