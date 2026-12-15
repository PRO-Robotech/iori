-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.assignment_generations
    ADD COLUMN controller_home_account_id text NOT NULL DEFAULT '',
    ADD CONSTRAINT controller_home_account_shape CHECK (
        controller_home_account_id = '' OR (
            initial_workload_placement AND controller_home_account_id <> account_id
            AND controller_home_account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$')
    );

CREATE INDEX installation_controller_projects_idx ON iori.assignment_generations
    (controller_home_account_id, controller_subject_id, project_id COLLATE pg_catalog."C", account_id)
    WHERE controller_home_account_id <> '';

-- +goose StatementBegin
CREATE FUNCTION iori.request_installation_workload_assignment(
    target_account text, target_project text, target_application text, target_environment text,
    new_controller text, expected_generation bigint, expected_revision bigint,
    protected_targets jsonb, protected_targets_digest text, request_operation_id text,
    controller_home_account text
) RETURNS TABLE (assigned_generation bigint, assigned_at timestamptz)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF controller_home_account = target_account OR
        controller_home_account !~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$' THEN
        RAISE check_violation USING CONSTRAINT = 'controller_home_account_shape',
            MESSAGE = 'the installation controller must have a distinct home Account';
    END IF;

    SELECT r.assigned_generation, r.assigned_at INTO assigned_generation, assigned_at
    FROM iori.request_initial_workload_assignment(target_account, target_project, target_application,
        target_environment, new_controller, expected_generation, expected_revision, protected_targets,
        protected_targets_digest, request_operation_id) AS r;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    UPDATE iori.assignment_generations AS g SET controller_home_account_id = controller_home_account
    WHERE (g.account_id, g.project_id, g.application_id, g.environment_id, g.generation, g.operation_id) =
        (target_account, target_project, target_application, target_environment, assigned_generation, request_operation_id);
    IF NOT FOUND THEN
        RAISE internal_error USING MESSAGE = 'installation workload assignment generation is missing';
    END IF;
    RETURN NEXT;
END;
$function$;
-- +goose StatementEnd

-- A count may include an installation assignment from another home Account.
-- Require a current ordinary assignment before using it for home discovery.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.controller_assigned_projects(controller_subject text, after_project text, page_limit integer)
RETURNS TABLE (project_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    SELECT counts.project_id
    FROM iori.controller_target_counts AS counts
    WHERE counts.account_id = pg_catalog.current_setting('iori.account_id', true)
      AND pg_catalog.current_setting('iori.project_id', true) = ''
      AND pg_catalog.current_setting('iori.application_id', true) = ''
      AND pg_catalog.current_setting('iori.environment_id', true) = ''
      AND counts.controller_subject_id = controller_subject
      AND counts.target_count > 0
      AND counts.project_id COLLATE pg_catalog."C" > after_project
      AND EXISTS (
          SELECT 1
          FROM iori.assignment_heads AS h
          JOIN iori.assignment_generations AS g USING (account_id, project_id, application_id, environment_id)
          WHERE (h.account_id, h.project_id, h.controller_subject_id) =
                (counts.account_id, counts.project_id, counts.controller_subject_id)
            AND g.generation = h.latest_generation
            AND g.controller_subject_id = h.controller_subject_id
            AND g.controller_home_account_id = ''
      )
    ORDER BY counts.project_id COLLATE pg_catalog."C"
    LIMIT CASE WHEN page_limit BETWEEN 1 AND 101 THEN page_limit ELSE 0 END
$function$;
-- +goose StatementEnd

-- The caller supplies only its verified home Account and exact controller.
-- The cross-Account arm can see only current assignments that pinned that identity.
-- +goose StatementBegin
CREATE FUNCTION iori.installation_controller_projects(controller_subject text, after_project text, page_limit integer)
RETURNS TABLE (account_id text, project_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    SELECT candidates.account_id, candidates.project_id
    FROM (
        SELECT pg_catalog.current_setting('iori.account_id', true) AS account_id, home.project_id COLLATE pg_catalog."C" AS project_id
        FROM iori.controller_assigned_projects(controller_subject, after_project, page_limit) AS home

        UNION ALL

        (
            SELECT DISTINCT g.account_id, g.project_id COLLATE pg_catalog."C"
            FROM iori.assignment_generations AS g
            JOIN iori.assignment_heads AS h USING (account_id, project_id, application_id, environment_id)
            WHERE g.controller_home_account_id = pg_catalog.current_setting('iori.account_id', true)
              AND g.controller_home_account_id <> ''
              AND g.controller_subject_id = controller_subject
              AND h.controller_subject_id = controller_subject
              AND g.generation = h.latest_generation
              AND g.project_id COLLATE pg_catalog."C" > after_project
              AND pg_catalog.current_setting('iori.project_id', true) = ''
              AND pg_catalog.current_setting('iori.application_id', true) = ''
              AND pg_catalog.current_setting('iori.environment_id', true) = ''
            ORDER BY 2
            LIMIT CASE WHEN page_limit BETWEEN 1 AND 101 THEN page_limit ELSE 0 END
        )
    ) AS candidates
    ORDER BY candidates.project_id COLLATE pg_catalog."C"
    LIMIT CASE WHEN page_limit BETWEEN 1 AND 101 THEN page_limit ELSE 0 END
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.request_installation_workload_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text, text) FROM PUBLIC, iori_resolver;
REVOKE EXECUTE ON FUNCTION iori.installation_controller_projects(text, text, integer) FROM PUBLIC, iori_resolver;
GRANT EXECUTE ON FUNCTION iori.request_installation_workload_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text, text) TO iori_runtime;
GRANT EXECUTE ON FUNCTION iori.installation_controller_projects(text, text, integer) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP FUNCTION iori.installation_controller_projects(text, text, integer);
DROP FUNCTION iori.request_installation_workload_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text, text);
DROP INDEX iori.installation_controller_projects_idx;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.controller_assigned_projects(controller_subject text, after_project text, page_limit integer)
RETURNS TABLE (project_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    SELECT counts.project_id
    FROM iori.controller_target_counts AS counts
    WHERE counts.account_id = pg_catalog.current_setting('iori.account_id', true)
      AND pg_catalog.current_setting('iori.project_id', true) = ''
      AND pg_catalog.current_setting('iori.application_id', true) = ''
      AND pg_catalog.current_setting('iori.environment_id', true) = ''
      AND counts.controller_subject_id = controller_subject
      AND counts.target_count > 0
      AND counts.project_id COLLATE pg_catalog."C" > after_project
    ORDER BY counts.project_id COLLATE pg_catalog."C"
    LIMIT CASE WHEN page_limit BETWEEN 1 AND 101 THEN page_limit ELSE 0 END
$function$;
-- +goose StatementEnd

ALTER TABLE iori.assignment_generations DROP COLUMN controller_home_account_id;
RESET ROLE;
