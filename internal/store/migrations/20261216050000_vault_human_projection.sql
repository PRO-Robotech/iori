-- +goose Up
SET LOCAL ROLE iori_owner;

-- Keep one immutable scope per authorized human. Closing an intent or
-- retiring an item must not hide a scope that could still have ACL to withdraw.
CREATE TABLE iori.vault_human_projection_scopes (
    client_id text COLLATE pg_catalog."C" NOT NULL,
    account_id text COLLATE pg_catalog."C" NOT NULL,
    project_id text COLLATE pg_catalog."C" NOT NULL,
    application_id text COLLATE pg_catalog."C" NOT NULL,
    environment_id text COLLATE pg_catalog."C" NOT NULL,
    subject_id text COLLATE pg_catalog."C" NOT NULL,
    PRIMARY KEY (client_id, account_id, project_id, application_id, environment_id, subject_id)
);
ALTER TABLE iori.vault_human_projection_scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.vault_human_projection_scopes FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.vault_human_projection_scopes TO iori_owner USING (true);

-- Lock source writes before taking the backfill snapshot and installing the
-- trigger. This also covers reservations made by a previous API binary.
LOCK TABLE iori.vault_intents IN SHARE ROW EXCLUSIVE MODE;
INSERT INTO iori.vault_human_projection_scopes
    (client_id, account_id, project_id, application_id, environment_id, subject_id)
SELECT DISTINCT client_id, account_id, project_id, application_id, environment_id, subject_id
FROM iori.vault_intents
WHERE subject_kind = 'user' AND subject_id LIKE 'user:%' AND owner_account_id = account_id;

-- +goose StatementBegin
CREATE FUNCTION iori.record_vault_human_projection_scope() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    INSERT INTO iori.vault_human_projection_scopes
        (client_id, account_id, project_id, application_id, environment_id, subject_id)
    VALUES (NEW.client_id, NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.subject_id)
    ON CONFLICT DO NOTHING;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.record_vault_human_projection_scope() FROM PUBLIC;
CREATE TRIGGER record_vault_human_projection_scope AFTER INSERT ON iori.vault_intents
    FOR EACH ROW WHEN (NEW.subject_kind = 'user' AND NEW.subject_id LIKE 'user:%' AND NEW.owner_account_id = NEW.account_id)
    EXECUTE FUNCTION iori.record_vault_human_projection_scope();

-- Only the reconciler's installed OAuth client reaches the private API list.
-- The runtime role receives bounded metadata and an exact scoped point read
-- rather than access to the roster table or broader Vault intent RLS.
-- +goose StatementBegin
CREATE FUNCTION iori.vault_human_projection_page(
    primary_client text, after_account text, after_project text, after_application text,
    after_environment text, after_subject text, page_limit integer
) RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text, subject_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT s.account_id, s.project_id, s.application_id, s.environment_id, s.subject_id
    FROM iori.vault_human_projection_scopes AS s
    WHERE s.client_id = primary_client
      AND s.account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
      AND s.project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
      AND s.application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'
      AND s.environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'
      AND s.subject_id ~ '^user:[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
      AND (s.account_id, s.project_id, s.application_id, s.environment_id, s.subject_id)
        > (after_account, after_project, after_application, after_environment, after_subject)
      AND pg_catalog.current_setting('iori.account_id', true) = ''
      AND pg_catalog.current_setting('iori.project_id', true) = ''
      AND pg_catalog.current_setting('iori.application_id', true) = ''
      AND pg_catalog.current_setting('iori.environment_id', true) = ''
    ORDER BY s.account_id, s.project_id, s.application_id, s.environment_id, s.subject_id
    LIMIT CASE WHEN page_limit BETWEEN 1 AND 33 THEN page_limit ELSE 0 END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.vault_human_projection_scope(primary_client text, human_subject text)
RETURNS boolean
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT EXISTS (
        SELECT FROM iori.vault_human_projection_scopes AS s
        WHERE (s.client_id, s.account_id, s.project_id, s.application_id, s.environment_id, s.subject_id) =
              (primary_client, pg_catalog.current_setting('iori.account_id', true),
               pg_catalog.current_setting('iori.project_id', true),
               pg_catalog.current_setting('iori.application_id', true),
               pg_catalog.current_setting('iori.environment_id', true), human_subject)
    );
$function$;
-- +goose StatementEnd

-- The protected executor has already checked the original paired actor and
-- each exact Kaname grant. The write rechecks the live published resource in
-- the scoped transaction and stores only the same six columns as reservation.
-- +goose StatementBegin
CREATE FUNCTION iori.record_vault_human_projection_read(
    primary_client text, human_subject text, target_kind text, target_item text,
    target_version bigint, registration_source timestamptz, require_head boolean
) RETURNS boolean
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    WITH target AS MATERIALIZED (
        SELECT i.account_id, i.project_id, i.application_id, i.environment_id
        FROM iori.vault_items AS i
        JOIN iori.vault_versions AS v USING (account_id, project_id, application_id, environment_id, kind, item_id)
        JOIN iori.vault_intents AS w USING (account_id, project_id, application_id, environment_id, kind, item_id, operation_id)
        JOIN iori.applications AS a USING (account_id, project_id, application_id)
        JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
        LEFT JOIN iori.vault_registration_receipts AS r USING (account_id, project_id, application_id, environment_id, kind, item_id)
        WHERE (i.account_id, i.project_id, i.application_id, i.environment_id) =
              (pg_catalog.current_setting('iori.account_id', true), pg_catalog.current_setting('iori.project_id', true),
               pg_catalog.current_setting('iori.application_id', true), pg_catalog.current_setting('iori.environment_id', true))
          AND primary_client COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
          AND human_subject COLLATE pg_catalog."C" ~ '^user:[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
          AND (i.kind, i.item_id, v.version) = (target_kind, target_item, target_version)
          AND COALESCE(r.native_source_version, i.source_at) = registration_source
          AND a.confirmed AND e.confirmed AND w.state = 'COMMITTED'
          AND i.current_version IS NOT NULL AND i.deleted_at IS NULL AND NOT i.abandoned
          AND (NOT require_head OR i.current_version = target_version)
    ), retained AS (
        INSERT INTO iori.vault_human_projection_scopes
            (client_id, account_id, project_id, application_id, environment_id, subject_id)
        SELECT primary_client, account_id, project_id, application_id, environment_id, human_subject FROM target
        ON CONFLICT DO NOTHING
    )
    SELECT EXISTS (SELECT FROM target);
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.vault_human_projection_page(text, text, text, text, text, text, integer),
    iori.vault_human_projection_scope(text, text),
    iori.record_vault_human_projection_read(text, text, text, text, bigint, timestamptz, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.vault_human_projection_page(text, text, text, text, text, text, integer),
    iori.vault_human_projection_scope(text, text),
    iori.record_vault_human_projection_read(text, text, text, text, bigint, timestamptz, boolean) TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;

LOCK TABLE iori.vault_intents IN SHARE ROW EXCLUSIVE MODE;
DROP TRIGGER record_vault_human_projection_scope ON iori.vault_intents;
DROP FUNCTION iori.record_vault_human_projection_scope();
DROP FUNCTION iori.vault_human_projection_page(text, text, text, text, text, text, integer);
DROP FUNCTION iori.vault_human_projection_scope(text, text);
DROP FUNCTION iori.record_vault_human_projection_read(text, text, text, text, bigint, timestamptz, boolean);
DROP TABLE iori.vault_human_projection_scopes;
