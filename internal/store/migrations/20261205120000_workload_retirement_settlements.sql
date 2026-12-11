-- +goose Up
SET LOCAL ROLE iori_owner;

-- Drain existing status writers before changing the ledger and its readiness guard.
LOCK TABLE iori.environments IN EXCLUSIVE MODE;

ALTER TABLE iori.workload_retirements
    ADD COLUMN settled_at_revision bigint,
    ADD COLUMN settled_generation bigint,
    ADD COLUMN settled_sequence bigint,
    ADD COLUMN settled_snapshot_id text,
    ADD COLUMN settled_coverage_digest text,
    ADD COLUMN settled_measured_at timestamptz,
    ADD CONSTRAINT workload_retirement_settlement_shape CHECK (
        (settled_at_revision IS NULL AND settled_generation IS NULL AND settled_sequence IS NULL
            AND settled_snapshot_id IS NULL AND settled_coverage_digest IS NULL AND settled_measured_at IS NULL)
        OR (settled_at_revision IS NOT NULL AND settled_at_revision >= removed_at_revision
            AND settled_generation IS NOT NULL AND settled_sequence IS NOT NULL
            AND settled_snapshot_id IS NOT NULL
            AND settled_snapshot_id COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND settled_coverage_digest IS NOT NULL
            AND settled_coverage_digest COLLATE pg_catalog."C" ~ '^sha256:[a-f0-9]{64}$'
            AND settled_measured_at IS NOT NULL AND pg_catalog.isfinite(settled_measured_at))
    ),
    ADD CONSTRAINT workload_retirement_settlement_observation
        FOREIGN KEY (account_id, project_id, application_id, environment_id,
            settled_generation, settled_sequence, settled_at_revision)
        REFERENCES iori.status_observations (account_id, project_id, application_id, environment_id, generation, sequence, revision)
        DEFERRABLE INITIALLY DEFERRED;

CREATE INDEX workload_retirements_open ON iori.workload_retirements
    (account_id, project_id, application_id, environment_id, removed_at_revision, component_id)
    WHERE settled_at_revision IS NULL;

-- Runtime reads expose pending work. Older readers also see only open episodes
-- while the schema owner retains access to the settlement provenance.
ALTER POLICY tenant_scope ON iori.workload_retirements USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true)
    AND settled_at_revision IS NULL
);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.guard_workload_retirement_readiness() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF NEW.complete AND EXISTS (
        SELECT 1 FROM iori.workload_retirements AS retirement
        WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND retirement.removed_at_revision <= NEW.revision AND retirement.settled_at_revision IS NULL
    ) THEN
        NEW.complete := false;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.accept_status_with_workload_retirements(
    target_account text, target_project text, target_application text, target_environment text,
    raw_controller text, expected_generation bigint, expected_sequence bigint, receipt_subject text,
    receipt_owner_account text, receipt_key text, receipt_hash bytea, receipt_rule_version bigint,
    report_revision bigint, observed_seconds bigint, observed_nanos integer, report_view jsonb,
    report_complete boolean, report_terminal boolean, verified_routes jsonb,
    new_operation_id text, receipt_client text, new_request_id text,
    expected_targets_digest text, verified_retirements jsonb
) RETURNS text
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    operation text;
    retirement record;
    earliest_measurement timestamptz;
    latest_measurement timestamptz;
    accepted_clock timestamptz;
BEGIN
    -- replay_status scopes the request and holds the Environment lock for both
    -- settlement and the subsequent observation write. Replay settles nothing.
    operation := iori.replay_status(target_account, target_project, target_application, target_environment,
        raw_controller, expected_generation, expected_sequence, receipt_subject, receipt_owner_account,
        receipt_key, receipt_hash, receipt_rule_version);
    IF operation IS NOT NULL THEN
        RETURN operation;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM iori.spec_heads AS h
        JOIN iori.assignment_generations AS a USING (account_id, project_id, application_id, environment_id)
        WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
            (target_account, target_project, target_application, target_environment)
            AND h.revision = report_revision
            AND a.generation = expected_generation AND a.targets_digest = expected_targets_digest
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'status_evidence',
            MESSAGE = 'workload retirement evidence does not match the active declaration and protected targets';
    END IF;

    IF pg_catalog.jsonb_typeof(verified_retirements) <> 'array' THEN
        RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'invalid workload retirement evidence shape';
    END IF;
    IF pg_catalog.jsonb_array_length(verified_retirements) NOT BETWEEN 1 AND 64 THEN
        RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'invalid workload retirement evidence count';
    END IF;

    FOR retirement IN
        SELECT * FROM pg_catalog.jsonb_to_recordset(verified_retirements) AS p(
            component_id text, component_kind text, removed_at_revision bigint, snapshot_id text,
            coverage_digest text, measured_at timestamptz)
    LOOP
        UPDATE iori.workload_retirements AS r
        SET settled_at_revision = report_revision, settled_generation = expected_generation, settled_sequence = expected_sequence,
            settled_snapshot_id = retirement.snapshot_id, settled_coverage_digest = retirement.coverage_digest,
            settled_measured_at = retirement.measured_at
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
            (target_account, target_project, target_application, target_environment)
            AND (r.component_id, r.component_kind, r.removed_at_revision) =
                (retirement.component_id, retirement.component_kind, retirement.removed_at_revision)
            AND r.settled_at_revision IS NULL;
        IF NOT FOUND THEN
            RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'workload retirement episode is not open';
        END IF;
        earliest_measurement := LEAST(earliest_measurement, retirement.measured_at);
        latest_measurement := GREATEST(latest_measurement, retirement.measured_at);
    END LOOP;

    -- The readiness trigger sees the new settlements. The deferred provenance
    -- constraint ties each settlement to the exact observation at commit.
    operation := iori.accept_status(target_account, target_project, target_application, target_environment,
        raw_controller, expected_generation, expected_sequence, receipt_subject, receipt_owner_account,
        receipt_key, receipt_hash, receipt_rule_version, report_revision, observed_seconds, observed_nanos,
        report_view, report_complete, report_terminal, verified_routes, new_operation_id, receipt_client, new_request_id);

    accepted_clock := pg_catalog.clock_timestamp();
    IF operation IS DISTINCT FROM new_operation_id OR NOT EXISTS (
        SELECT 1 FROM iori.status_observations AS o
        WHERE (o.account_id, o.project_id, o.application_id, o.environment_id, o.generation, o.sequence, o.revision) =
            (target_account, target_project, target_application, target_environment, expected_generation, expected_sequence, report_revision)
            AND o.operation_id = operation
            AND accepted_clock < o.observed_at + interval '120 seconds'
            AND earliest_measurement >= o.observed_at
            AND latest_measurement <= o.observed_at + interval '5 seconds'
            AND latest_measurement <= accepted_clock + interval '5 seconds'
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'status_evidence',
            MESSAGE = 'workload retirement evidence is outside the fresh observation window';
    END IF;

    RETURN operation;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.accept_status_with_workload_retirements(
    text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint, bigint, bigint, integer, jsonb,
    boolean, boolean, jsonb, text, text, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.accept_status_with_workload_retirements(
    text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint, bigint, bigint, integer, jsonb,
    boolean, boolean, jsonb, text, text, text, text, jsonb) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

LOCK TABLE iori.environments IN EXCLUSIVE MODE NOWAIT;
LOCK TABLE iori.workload_retirements, iori.status_observations IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT 1 FROM iori.workload_retirements WHERE settled_at_revision IS NOT NULL) THEN
        RAISE feature_not_supported USING MESSAGE =
            'workload retirement settlement rollback requires READ COMMITTED and no settlements';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP FUNCTION iori.accept_status_with_workload_retirements(
    text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint, bigint, bigint, integer, jsonb,
    boolean, boolean, jsonb, text, text, text, text, jsonb);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.guard_workload_retirement_readiness() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF NEW.complete AND EXISTS (
        SELECT 1 FROM iori.workload_retirements AS retirement
        WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND retirement.removed_at_revision <= NEW.revision
    ) THEN
        NEW.complete := false;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

DROP INDEX iori.workload_retirements_open;
ALTER POLICY tenant_scope ON iori.workload_retirements USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true)
);
ALTER TABLE iori.workload_retirements
    DROP CONSTRAINT workload_retirement_settlement_observation,
    DROP CONSTRAINT workload_retirement_settlement_shape,
    DROP COLUMN settled_at_revision,
    DROP COLUMN settled_generation,
    DROP COLUMN settled_sequence,
    DROP COLUMN settled_snapshot_id,
    DROP COLUMN settled_coverage_digest,
    DROP COLUMN settled_measured_at;

RESET ROLE;
