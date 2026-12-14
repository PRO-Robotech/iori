-- +goose Up
SET LOCAL ROLE iori_owner;

-- Quiesce revision and head writes before checking history and attaching the
-- trigger. The preceding normalization rules could not save a Job.
LOCK TABLE iori.spec_revisions, iori.spec_heads, iori.operation_receipts IN SHARE ROW EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (
            SELECT FROM iori.spec_revisions AS r
            WHERE r.normalization_version NOT IN (1, 2)
                OR r.spec @> '{"components":[{"kind":"job"}]}'
        )
        OR EXISTS (
            SELECT FROM iori.operation_receipts AS r
            WHERE r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec' AND r.rule_version >= 3
        ) THEN
        RAISE feature_not_supported USING MESSAGE =
            'job run migration requires READ COMMITTED and pre-Job revision history';
    END IF;
END;
$guard$;
-- +goose StatementEnd

CREATE TABLE iori.job_runs (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    component_id text COLLATE pg_catalog."C" NOT NULL CHECK (component_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    run_key text COLLATE pg_catalog."C" NOT NULL CHECK (run_key ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    definition_digest text COLLATE pg_catalog."C" NOT NULL CHECK (definition_digest ~ '^sha256:[0-9a-f]{64}$'),
    first_revision bigint NOT NULL,
    retired_at_revision bigint CHECK (retired_at_revision > first_revision),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, component_id, run_key),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, first_revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, retired_at_revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX job_runs_one_active_key ON iori.job_runs
    (account_id, project_id, application_id, environment_id, component_id)
    WHERE retired_at_revision IS NULL;

ALTER TABLE iori.job_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.job_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.job_runs TO iori_owner USING (true);

-- +goose StatementBegin
CREATE FUNCTION iori.track_job_runs() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    saved_spec jsonb;
    saved_fingerprints jsonb;
    saved_rules bigint;
    previous_rules bigint;
    candidate record;
    bound_run record;
    current_components text[] := ARRAY[]::text[];
BEGIN
    -- The spec head write is subject to RLS. Use the same Environment lock as
    -- ReplaceSpec, including when a previous binary writes the head.
    PERFORM 1 FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;

    SELECT r.spec, r.component_fingerprints, r.normalization_version
    INTO STRICT saved_spec, saved_fingerprints, saved_rules
    FROM iori.spec_revisions AS r
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.revision);

    -- A previous binary can re-read the head and satisfy CAS even though it
    -- cannot preserve the semantics of the newer declaration rules.
    IF TG_OP = 'UPDATE' AND saved_rules < 3 THEN
        SELECT r.normalization_version INTO STRICT previous_rules
        FROM iori.spec_revisions AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
            (OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id, OLD.revision);
        IF previous_rules >= 3 THEN
            RAISE check_violation USING CONSTRAINT = 'spec_rule_downgrade',
                MESSAGE = 'declaration rules cannot cross the job run boundary backwards';
        END IF;
    END IF;

    FOR candidate IN
        SELECT c ->> 'componentId' AS component_id, c ->> 'runKey' AS run_key,
            saved_fingerprints ->> (c ->> 'componentId') AS definition_digest,
            pg_catalog.jsonb_typeof(c -> 'componentId') = 'string'
                AND pg_catalog.jsonb_typeof(c -> 'runKey') = 'string'
                AND pg_catalog.jsonb_typeof(saved_fingerprints -> (c ->> 'componentId')) = 'string' AS typed
        FROM pg_catalog.jsonb_array_elements(saved_spec -> 'components') AS components(c)
        WHERE c -> 'kind' = '"job"'::jsonb
        ORDER BY (c ->> 'componentId') COLLATE pg_catalog."C"
    LOOP
        IF saved_rules < 3 OR candidate.typed IS NOT TRUE
            OR candidate.component_id COLLATE pg_catalog."C" !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
            OR candidate.run_key COLLATE pg_catalog."C" !~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            OR candidate.definition_digest COLLATE pg_catalog."C" !~ '^sha256:[0-9a-f]{64}$'
            OR candidate.component_id COLLATE pg_catalog."C" = ANY (current_components) THEN
            RAISE check_violation USING MESSAGE = 'saved job declaration is inconsistent';
        END IF;

        SELECT run.definition_digest, run.retired_at_revision INTO bound_run
        FROM iori.job_runs AS run
        WHERE (run.account_id, run.project_id, run.application_id, run.environment_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND run.component_id = candidate.component_id AND run.run_key = candidate.run_key;

        IF FOUND THEN
            IF bound_run.retired_at_revision IS NOT NULL
                OR bound_run.definition_digest COLLATE pg_catalog."C" <> candidate.definition_digest THEN
                RAISE check_violation USING CONSTRAINT = 'job_run_key_conflict',
                    MESSAGE = 'job run key conflict', DETAIL = candidate.component_id;
            END IF;
        ELSE
            UPDATE iori.job_runs AS run SET retired_at_revision = NEW.revision
            WHERE (run.account_id, run.project_id, run.application_id, run.environment_id) =
                (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
                AND run.component_id = candidate.component_id AND run.retired_at_revision IS NULL;

            INSERT INTO iori.job_runs
                (account_id, project_id, application_id, environment_id, component_id, run_key, definition_digest, first_revision)
            VALUES
                (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id,
                    candidate.component_id, candidate.run_key, candidate.definition_digest, NEW.revision);
        END IF;
        current_components := pg_catalog.array_append(current_components, candidate.component_id);
    END LOOP;

    UPDATE iori.job_runs AS run SET retired_at_revision = NEW.revision
    WHERE (run.account_id, run.project_id, run.application_id, run.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        AND run.retired_at_revision IS NULL AND NOT (run.component_id = ANY (current_components));

    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.track_job_runs() FROM PUBLIC;
CREATE TRIGGER track_job_runs AFTER INSERT OR UPDATE OF revision ON iori.spec_heads
    FOR EACH ROW EXECUTE FUNCTION iori.track_job_runs();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

-- The preceding binaries cannot interpret Job history or compare v3 receipts.
LOCK TABLE iori.spec_heads, iori.job_runs IN ACCESS EXCLUSIVE MODE NOWAIT;
-- A writer using revision-first SQL may hold a revision lock and be waiting
-- on the head. Fail this rollback attempt instead of waiting on that writer.
-- Dropping job_runs drops the foreign-key triggers on spec_revisions.
LOCK TABLE iori.spec_revisions, iori.operation_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.job_runs)
        OR EXISTS (
            SELECT FROM iori.spec_revisions AS r
            WHERE r.normalization_version NOT IN (1, 2)
                OR r.spec @> '{"components":[{"kind":"job"}]}'
        )
        OR EXISTS (
            SELECT FROM iori.operation_receipts AS r
            WHERE r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec' AND r.rule_version >= 3
        ) THEN
        RAISE feature_not_supported USING MESSAGE =
            'job run migration requires READ COMMITTED and pre-Job data for rollback';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP TRIGGER track_job_runs ON iori.spec_heads;
DROP FUNCTION iori.track_job_runs();
DROP TABLE iori.job_runs;

RESET ROLE;
