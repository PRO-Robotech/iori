-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.request_quotas DROP CONSTRAINT request_quotas_project_id_check;
ALTER TABLE iori.request_quotas ADD CONSTRAINT request_quotas_project_id_check CHECK (
    project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        OR (project_id = '' AND NOT mutation AND subject_id LIKE 'service_account:%')
);

CREATE INDEX controller_assigned_projects_idx ON iori.controller_target_counts
    (account_id, controller_subject_id, project_id COLLATE pg_catalog."C")
    WHERE target_count > 0;

-- Read only candidate Project IDs owned by the authenticated controller in its
-- account. The API checks live Project permission before disclosing each ID.
-- +goose StatementBegin
CREATE FUNCTION iori.controller_assigned_projects(controller_subject text, after_project text, page_limit integer)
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

REVOKE ALL ON FUNCTION iori.controller_assigned_projects(text, text, integer) FROM PUBLIC, iori_resolver;
GRANT EXECUTE ON FUNCTION iori.controller_assigned_projects(text, text, integer) TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;

DROP FUNCTION iori.controller_assigned_projects(text, text, integer);
DROP INDEX iori.controller_assigned_projects_idx;
DELETE FROM iori.request_quotas WHERE project_id = '';
ALTER TABLE iori.request_quotas DROP CONSTRAINT request_quotas_project_id_check;
ALTER TABLE iori.request_quotas ADD CONSTRAINT request_quotas_project_id_check
    CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$');
