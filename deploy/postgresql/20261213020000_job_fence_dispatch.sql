-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the Job ledger schema owner after the ledger and outcomes contracts.
-- Historical boolean claims retain their state and have no dispatch identity.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

ALTER TABLE iori_job_ledger.runs
    ADD COLUMN IF NOT EXISTS fence_dispatch_audit_id uuid,
    ADD COLUMN IF NOT EXISTS fence_dispatch_generation bigint,
    ADD COLUMN IF NOT EXISTS fence_dispatch_revision bigint,
    ADD COLUMN IF NOT EXISTS fence_dispatch_targets_digest text COLLATE "C",
    ADD COLUMN IF NOT EXISTS fence_dispatch_controller_id text COLLATE "C";

DO $key$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_job_ledger.runs'::regclass AND conname = 'runs_fence_dispatch_audit_id_key'
    ) THEN
        ALTER TABLE iori_job_ledger.runs ADD CONSTRAINT runs_fence_dispatch_audit_id_key UNIQUE (fence_dispatch_audit_id);
    END IF;
END
$key$;

CREATE OR REPLACE FUNCTION iori_job_ledger.guard_run()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $run$
DECLARE
    gate iori_job_ledger.gates%ROWTYPE;
    claim_columns CONSTANT text[] := ARRAY['fence_claimed', 'fence_dispatch_audit_id', 'fence_dispatch_generation',
        'fence_dispatch_revision', 'fence_dispatch_targets_digest', 'fence_dispatch_controller_id'];
BEGIN
    PERFORM iori_job_ledger.require_durable_write();
    IF TG_OP = 'UPDATE' THEN
        IF OLD.state <> 'reserved' OR
           (to_jsonb(NEW) - 'state' - 'object_uid' - claim_columns) IS DISTINCT FROM
           (to_jsonb(OLD) - 'state' - 'object_uid' - claim_columns) THEN
            RAISE EXCEPTION 'Job ledger reservation and bound identity are immutable' USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.state IN ('created', 'fenced') AND
           (NEW.fence_claimed, NEW.fence_dispatch_audit_id, NEW.fence_dispatch_generation, NEW.fence_dispatch_revision,
            NEW.fence_dispatch_targets_digest, NEW.fence_dispatch_controller_id) IS NOT DISTINCT FROM
           (OLD.fence_claimed, OLD.fence_dispatch_audit_id, OLD.fence_dispatch_generation, OLD.fence_dispatch_revision,
            OLD.fence_dispatch_targets_digest, OLD.fence_dispatch_controller_id) THEN
            RETURN NEW;
        END IF;
        IF NEW.state <> 'reserved' OR OLD.fence_claimed OR NOT NEW.fence_claimed OR
           NEW.fence_dispatch_audit_id IS NULL OR NEW.fence_dispatch_audit_id = '00000000-0000-0000-0000-000000000000'::uuid THEN
            RAISE EXCEPTION 'invalid Job fence dispatch claim' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.state <> 'reserved' OR NEW.fence_claimed OR NOT
          ((NEW.fence_dispatch_audit_id, NEW.fence_dispatch_generation, NEW.fence_dispatch_revision,
            NEW.fence_dispatch_targets_digest, NEW.fence_dispatch_controller_id) IS NULL) THEN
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
          OR (gate.generation = NEW.generation AND (gate.revision = NEW.revision OR gate.targets_digest <> NEW.targets_digest))
          OR (NEW.fence_dispatch_generation, NEW.fence_dispatch_revision, NEW.fence_dispatch_targets_digest,
              NEW.fence_dispatch_controller_id) IS DISTINCT FROM (gate.generation, gate.revision, gate.targets_digest, gate.controller_id) THEN
        RAISE EXCEPTION 'Job fence dispatch requires its exact closed successor epoch' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$run$;

GRANT UPDATE (fence_dispatch_audit_id, fence_dispatch_generation, fence_dispatch_revision,
    fence_dispatch_targets_digest, fence_dispatch_controller_id) ON iori_job_ledger.runs TO iori_job_ledger_runtime;

COMMIT;
