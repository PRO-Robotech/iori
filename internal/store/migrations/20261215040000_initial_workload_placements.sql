-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.assignment_generations
    ADD COLUMN initial_workload_placement boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT initial_workload_placement_shape CHECK (
        NOT initial_workload_placement OR (generation = 1 AND base_revision IS NULL
            AND pg_catalog.jsonb_array_length(targets) = 1
            AND targets -> 0 ->> 'kind' = 'workloads')
    );

-- +goose StatementBegin
CREATE FUNCTION iori.request_initial_workload_assignment(
    target_account text, target_project text, target_application text, target_environment text,
    new_controller text, expected_generation bigint, expected_revision bigint,
    protected_targets jsonb, protected_targets_digest text, request_operation_id text
) RETURNS TABLE (assigned_generation bigint, assigned_at timestamptz)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF expected_generation <> 0 OR expected_revision <> 0 THEN
        RAISE check_violation USING CONSTRAINT = 'assignment_generation_cas',
            MESSAGE = 'initial workload placement requires generation and revision zero';
    END IF;

    SELECT r.assigned_generation, r.assigned_at INTO assigned_generation, assigned_at
    FROM iori.request_assignment(target_account, target_project, target_application, target_environment,
        new_controller, expected_generation, expected_revision, protected_targets, protected_targets_digest,
        request_operation_id) AS r;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    UPDATE iori.assignment_generations AS g SET initial_workload_placement = true
    WHERE (g.account_id, g.project_id, g.application_id, g.environment_id, g.generation, g.operation_id) =
        (target_account, target_project, target_application, target_environment, assigned_generation, request_operation_id);
    IF NOT FOUND THEN
        RAISE internal_error USING MESSAGE = 'initial workload assignment generation is missing';
    END IF;
    RETURN NEXT;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.request_initial_workload_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.request_initial_workload_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP FUNCTION iori.request_initial_workload_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text);
ALTER TABLE iori.assignment_generations DROP COLUMN initial_workload_placement;
RESET ROLE;
