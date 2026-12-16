-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.vault_registration_receipts (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    kind text NOT NULL,
    item_id text NOT NULL,
    operation_id text NOT NULL UNIQUE CHECK (operation_id <> ''),
    create_operation_id text NOT NULL UNIQUE REFERENCES iori.vault_versions (operation_id) ON DELETE RESTRICT,
    owner_account_id text NOT NULL CHECK (owner_account_id <> ''),
    subject_id text NOT NULL CHECK (subject_id ~ '^user:[^:[:space:]]+$'),
    client_id text NOT NULL CHECK (client_id <> ''),
    idempotency_key text NOT NULL CHECK (idempotency_key <> ''),
    request_id text NOT NULL CHECK (request_id <> ''),
    native_source_version timestamptz NOT NULL CHECK (isfinite(native_source_version)
        AND native_source_version > TIMESTAMPTZ '0001-01-01 00:00:00+00'
        AND native_source_version <= TIMESTAMPTZ '9999-12-31 23:59:59.999999+00'),
    committed_at timestamptz NOT NULL DEFAULT pg_catalog.date_trunc('second', pg_catalog.clock_timestamp()),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, kind, item_id),
    CONSTRAINT vault_registration_request_key
        UNIQUE (account_id, project_id, application_id, environment_id, kind, subject_id, client_id, idempotency_key),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, kind, item_id)
        REFERENCES iori.vault_items ON DELETE RESTRICT,
    CHECK (operation_id <> create_operation_id)
);

ALTER TABLE iori.vault_registration_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.vault_registration_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.vault_registration_receipts TO iori_owner USING (true);
CREATE POLICY tenant_scope ON iori.vault_registration_receipts TO iori_runtime USING (
    account_id = current_setting('iori.account_id', true)
    AND project_id = current_setting('iori.project_id', true)
    AND application_id = current_setting('iori.application_id', true)
    AND environment_id = current_setting('iori.environment_id', true)
);
CREATE POLICY vault_registration_origin ON iori.vault_registration_receipts AS RESTRICTIVE FOR INSERT TO iori_runtime
    WITH CHECK (EXISTS (
        SELECT FROM iori.vault_intents AS w JOIN iori.vault_items AS i
        USING (account_id, project_id, application_id, environment_id, kind, item_id)
        JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
        JOIN iori.applications AS a USING (account_id, project_id, application_id)
        WHERE w.operation_id = vault_registration_receipts.create_operation_id
            AND (i.account_id, i.project_id, i.application_id, i.environment_id, i.kind, i.item_id)
                = (vault_registration_receipts.account_id, vault_registration_receipts.project_id,
                    vault_registration_receipts.application_id, vault_registration_receipts.environment_id,
                    vault_registration_receipts.kind, vault_registration_receipts.item_id)
            AND w.action = 'create' AND w.state = 'COMMITTED' AND w.version = 1
            AND w.owner_account_id = vault_registration_receipts.owner_account_id
            AND (w.subject_id, w.subject_kind, w.client_id) = (i.creator_id, i.creator_kind, i.creator_client_id)
            AND w.subject_kind = 'user'
            AND (w.subject_id, w.client_id) = (vault_registration_receipts.subject_id, vault_registration_receipts.client_id)
            AND i.current_version IS NOT NULL AND i.deleted_at IS NULL AND a.confirmed AND e.confirmed
    ));
GRANT SELECT ON iori.vault_registration_receipts TO iori_runtime;
GRANT INSERT (account_id, project_id, application_id, environment_id, kind, item_id, operation_id,
    create_operation_id, owner_account_id, subject_id, client_id, idempotency_key, request_id, native_source_version)
    ON iori.vault_registration_receipts TO iori_runtime;
CREATE TRIGGER claim_operation_id AFTER INSERT OR UPDATE ON iori.vault_registration_receipts
    FOR EACH ROW EXECUTE FUNCTION iori.claim_operation_id();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.locate_vault_item(target_kind text, target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    source_at timestamptz, deleted_at timestamptz, creator_id text, creator_kind text, creator_client_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT i.account_id, i.project_id, i.application_id, i.environment_id,
        COALESCE(r.native_source_version, i.source_at), i.deleted_at,
        i.creator_id, i.creator_kind, i.creator_client_id
    FROM iori.vault_items AS i LEFT JOIN iori.vault_registration_receipts AS r
    USING (account_id, project_id, application_id, environment_id, kind, item_id)
    WHERE i.item_id = target_id AND i.kind = target_kind AND i.current_version IS NOT NULL;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.locate_vault_receipt(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    owner_account_id text, subject_id text, subject_kind text, client_id text, kind text, item_id text, action text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT i.account_id, i.project_id, i.application_id, i.environment_id, i.owner_account_id,
        i.subject_id, i.subject_kind, i.client_id, i.kind, i.item_id, i.action
    FROM iori.vault_intents AS i WHERE i.operation_id = target_id AND i.state = 'COMMITTED'
    UNION ALL
    SELECT r.account_id, r.project_id, r.application_id, r.environment_id, r.owner_account_id,
        r.subject_id, 'user', r.client_id, r.kind, r.item_id, 'confirm-registration'
    FROM iori.vault_registration_receipts AS r WHERE r.operation_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.vault_registration_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.vault_registration_receipts) THEN
        RAISE feature_not_supported USING MESSAGE = 'native Vault registration receipts prevent migration rollback';
    END IF;
END;
$guard$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.locate_vault_item(target_kind text, target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    source_at timestamptz, deleted_at timestamptz, creator_id text, creator_kind text, creator_client_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT i.account_id, i.project_id, i.application_id, i.environment_id, i.source_at, i.deleted_at,
        i.creator_id, i.creator_kind, i.creator_client_id
    FROM iori.vault_items AS i
    WHERE i.item_id = target_id AND i.kind = target_kind AND i.current_version IS NOT NULL;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.locate_vault_receipt(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    owner_account_id text, subject_id text, subject_kind text, client_id text, kind text, item_id text, action text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT i.account_id, i.project_id, i.application_id, i.environment_id, i.owner_account_id,
        i.subject_id, i.subject_kind, i.client_id, i.kind, i.item_id, i.action
    FROM iori.vault_intents AS i WHERE i.operation_id = target_id AND i.state = 'COMMITTED';
$function$;
-- +goose StatementEnd

DROP TABLE iori.vault_registration_receipts;
