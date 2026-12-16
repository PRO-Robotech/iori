-- +goose Up
SET LOCAL ROLE iori_owner;

-- Match the exact cluster and audience before seeking by the unique SOC.
CREATE INDEX workload_enrollment_installation_history_idx ON iori.workload_enrollments
    (cluster_id, audience, client_id COLLATE pg_catalog."C");

-- A formerly assigned Application can still have an ACL to empty. Use its
-- durable assignment generations without requiring a current assignment or
-- registration. Only the installed controller's exact workload target counts.
-- The Iori API supplies these pins from trusted installation configuration.
-- +goose StatementBegin
CREATE FUNCTION iori.installation_workload_enrollment_history(
    controller_subject text, workload_target text, installed_cluster text, vault_audience text, after_client text, page_limit integer
) RETURNS TABLE (account_id text, project_id text, application_id text, service_account_id text,
    client_id text, generation bigint, expires_at timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    SELECT e.account_id, e.project_id, e.application_id, b.service_account_id, e.client_id, e.generation, e.expires_at
    FROM iori.workload_enrollments AS e
    JOIN iori.workload_enrollment_subjects AS b USING (account_id, project_id, application_id)
    WHERE pg_catalog.current_setting('iori.account_id', true) COLLATE pg_catalog."C" ~ '^acc[0-9a-hjkmnp-tv-z]{17}$'
      AND pg_catalog.current_setting('iori.project_id', true) = ''
      AND pg_catalog.current_setting('iori.application_id', true) = ''
      AND pg_catalog.current_setting('iori.environment_id', true) = ''
      AND controller_subject COLLATE pg_catalog."C" ~ '^sva[0-9a-hjkmnp-tv-z]{17}$'
      AND (after_client = '' OR after_client COLLATE pg_catalog."C" ~ '^soc[0-9a-hjkmnp-tv-z]{17}$')
      AND e.cluster_id = installed_cluster AND e.audience = vault_audience
      AND e.client_id COLLATE pg_catalog."C" > after_client
      AND EXISTS (
          SELECT 1 FROM iori.assignment_generations AS g
          WHERE (g.account_id, g.project_id, g.application_id) = (e.account_id, e.project_id, e.application_id)
            AND g.controller_subject_id = controller_subject
            AND (g.controller_home_account_id = pg_catalog.current_setting('iori.account_id', true)
                OR (g.controller_home_account_id = '' AND g.account_id = pg_catalog.current_setting('iori.account_id', true)))
            AND g.targets @> pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object('kind', 'workloads', 'targetId', workload_target))
      )
    ORDER BY e.client_id COLLATE pg_catalog."C"
    LIMIT CASE WHEN page_limit BETWEEN 1 AND 128 THEN page_limit ELSE 0 END
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.installation_workload_enrollment_history(text, text, text, text, text, integer)
    FROM PUBLIC, iori_resolver;
GRANT EXECUTE ON FUNCTION iori.installation_workload_enrollment_history(text, text, text, text, text, integer)
    TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP FUNCTION iori.installation_workload_enrollment_history(text, text, text, text, text, integer);
DROP INDEX iori.workload_enrollment_installation_history_idx;
RESET ROLE;
