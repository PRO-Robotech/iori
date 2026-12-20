-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.assignment_generations
    ADD COLUMN initial_job_component text NOT NULL DEFAULT '',
    ADD CONSTRAINT initial_job_placement_shape CHECK (
        initial_job_component = '' OR (
            NOT initial_workload_placement AND generation = 1 AND base_revision IS NOT NULL AND base_revision > 0
            AND controller_home_account_id <> ''
            AND initial_job_component COLLATE pg_catalog."C" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
            AND pg_catalog.jsonb_array_length(targets) = 1 AND targets -> 0 ->> 'kind' = 'jobs')
    ),
    DROP CONSTRAINT controller_home_account_shape,
    ADD CONSTRAINT controller_home_account_shape CHECK (
        controller_home_account_id = '' OR (
            (initial_workload_placement OR initial_job_component <> '') AND controller_home_account_id <> account_id
            AND controller_home_account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$')
    );

-- +goose StatementBegin
CREATE FUNCTION iori.request_installation_job_assignment(
    target_account text, target_project text, target_application text, target_environment text,
    new_controller text, expected_generation bigint, expected_revision bigint,
    protected_targets jsonb, protected_targets_digest text, request_operation_id text,
    controller_home_account text, job_component text, expected_spec_digest text
) RETURNS TABLE (assigned_generation bigint, assigned_at timestamptz)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF expected_generation <> 0 OR expected_revision <= 0 THEN
        RAISE check_violation USING CONSTRAINT = 'assignment_generation_cas',
            MESSAGE = 'initial Job placement requires an accepted revision and no previous assignment';
    END IF;
    IF controller_home_account = target_account OR
        controller_home_account !~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$' THEN
        RAISE check_violation USING CONSTRAINT = 'controller_home_account_shape',
            MESSAGE = 'the installation controller must have a distinct home Account';
    END IF;

    SELECT r.assigned_generation, r.assigned_at INTO assigned_generation, assigned_at
    FROM iori.request_assignment(target_account, target_project, target_application,
        target_environment, new_controller, expected_generation, expected_revision,
        protected_targets, protected_targets_digest, request_operation_id) AS r;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    -- request_assignment still holds the Environment lock and checked the spec head.
    -- The same accepted snapshot must name the active, immutable run in job_runs.
    IF NOT EXISTS (
        SELECT FROM iori.spec_revisions AS d
        JOIN iori.job_runs AS j USING (account_id, project_id, application_id, environment_id)
        WHERE (d.account_id, d.project_id, d.application_id, d.environment_id, d.revision) =
            (target_account, target_project, target_application, target_environment, expected_revision)
          AND d.digest = expected_spec_digest AND d.normalization_version IN (3, 4)
          AND pg_catalog.jsonb_array_length(d.spec -> 'components') = 1
          AND NOT (d.spec ? 'databaseRequests')
          AND d.spec -> 'components' -> 0 -> 'kind' = '"job"'::jsonb
          AND d.spec -> 'components' -> 0 -> 'componentId' = to_jsonb(job_component)
          AND d.spec -> 'components' -> 0 -> 'runKey' = to_jsonb(j.run_key)
          AND j.component_id = job_component AND j.retired_at_revision IS NULL
          AND j.definition_digest = d.component_fingerprints ->> job_component
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'assignment_revision_cas',
            MESSAGE = 'initial Job placement does not match the accepted run';
    END IF;

    UPDATE iori.assignment_generations AS g
    SET controller_home_account_id = controller_home_account, initial_job_component = job_component
    WHERE (g.account_id, g.project_id, g.application_id, g.environment_id, g.generation, g.operation_id) =
        (target_account, target_project, target_application, target_environment, assigned_generation, request_operation_id);
    IF NOT FOUND THEN
        RAISE internal_error USING MESSAGE = 'installation Job assignment generation is missing';
    END IF;
    RETURN NEXT;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.request_installation_job_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text, text, text, text) FROM PUBLIC, iori_resolver;
GRANT EXECUTE ON FUNCTION iori.request_installation_job_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text, text, text, text) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

-- The previous layout cannot represent an assignment to an initial Job.
LOCK TABLE iori.assignment_generations IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.assignment_generations WHERE initial_job_component <> '') THEN
        RAISE EXCEPTION 'cannot remove initial Job placement after assigning a Job';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP FUNCTION iori.request_installation_job_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text, text, text, text);
ALTER TABLE iori.assignment_generations
    DROP CONSTRAINT controller_home_account_shape,
    DROP COLUMN initial_job_component,
    ADD CONSTRAINT controller_home_account_shape CHECK (
        controller_home_account_id = '' OR (
            initial_workload_placement AND controller_home_account_id <> account_id
            AND controller_home_account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$')
    );

RESET ROLE;
