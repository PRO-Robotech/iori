-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.vault_items (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('secret', 'config')),
    item_id text NOT NULL UNIQUE,
    name text NOT NULL CHECK (name <> ''),
    source_at timestamptz NOT NULL,
    created_at timestamptz,
    creator_id text NOT NULL CHECK (creator_id <> ''),
    creator_kind text NOT NULL CHECK (creator_kind IN ('user', 'service_account')),
    creator_client_id text NOT NULL CHECK (creator_client_id <> ''),
    last_version bigint NOT NULL CHECK (last_version > 0),
    current_version bigint CHECK (current_version > 0 AND current_version <= last_version),
    deleted_at timestamptz,
    abandoned boolean NOT NULL DEFAULT false,
    PRIMARY KEY (account_id, project_id, application_id, environment_id, kind, item_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE RESTRICT,
    CHECK ((kind = 'secret' AND item_id ~ '^ise-[0-9a-hjkmnp-tv-z]{17}$')
        OR (kind = 'config' AND item_id ~ '^icf-[0-9a-hjkmnp-tv-z]{17}$')),
    CHECK ((current_version IS NULL) = (created_at IS NULL)),
    CHECK (created_at IS NULL OR created_at = source_at),
    CHECK (deleted_at IS NULL OR current_version IS NOT NULL),
    CHECK (NOT abandoned OR current_version IS NULL)
);

CREATE UNIQUE INDEX vault_item_live_name ON iori.vault_items
    (account_id, project_id, application_id, environment_id, kind, name)
    WHERE deleted_at IS NULL AND NOT abandoned;
CREATE INDEX vault_item_catalog ON iori.vault_items
    (account_id, project_id, application_id, environment_id, kind, created_at, item_id COLLATE "C")
    WHERE current_version IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE iori.vault_intents (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    kind text NOT NULL,
    item_id text NOT NULL,
    action text NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    operation_id text PRIMARY KEY CHECK (operation_id <> ''),
    expected_version bigint NOT NULL CHECK (expected_version >= 0),
    version bigint NOT NULL CHECK (version > 0),
    nonce text NOT NULL UNIQUE CHECK (nonce <> ''),
    path text NOT NULL UNIQUE CHECK (path <> ''),
    owner_account_id text NOT NULL CHECK (owner_account_id <> ''),
    subject_id text NOT NULL CHECK (subject_id <> ''),
    subject_kind text NOT NULL CHECK (subject_kind IN ('user', 'service_account')),
    client_id text NOT NULL CHECK (client_id <> ''),
    idempotency_key text NOT NULL CHECK (idempotency_key <> ''),
    rule_version bigint NOT NULL CHECK (rule_version > 0),
    hmac_key_id text NOT NULL CHECK (hmac_key_id <> ''),
    request_mac bytea NOT NULL CHECK (octet_length(request_mac) = 32),
    keys text[] NOT NULL CHECK (coalesce(array_ndims(keys), 1) = 1
        AND array_position(keys, NULL) IS NULL AND array_position(keys, '') IS NULL),
    created_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'COMMITTED', 'CLOSED')),
    committed_at timestamptz,
    published_version bigint GENERATED ALWAYS AS (CASE WHEN state = 'COMMITTED' THEN version END) STORED,
    audit_id uuid UNIQUE,
    request_id text CHECK (request_id <> ''),
    close_operation_id text UNIQUE CHECK (close_operation_id <> '' AND close_operation_id <> operation_id),
    close_owner_account_id text CHECK (close_owner_account_id <> ''),
    close_subject_id text CHECK (close_subject_id <> ''),
    close_subject_kind text CHECK (close_subject_kind IN ('user', 'service_account')),
    close_client_id text CHECK (close_client_id <> ''),
    close_key text CHECK (close_key <> ''),
    close_rule_version bigint CHECK (close_rule_version > 0),
    close_hmac_key_id text CHECK (close_hmac_key_id <> ''),
    close_mac bytea CHECK (octet_length(close_mac) = 32),
    close_reason text CHECK (close_reason IN ('initiator_unavailable', 'outcome_unverifiable', 'incident_stop')),
    close_ticket_id text CHECK (close_ticket_id <> ''),
    UNIQUE (account_id, project_id, application_id, environment_id, kind, item_id, operation_id, version, path),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, kind, item_id)
        REFERENCES iori.vault_items (account_id, project_id, application_id, environment_id, kind, item_id) ON DELETE RESTRICT,
    CHECK ((action = 'create' AND expected_version = 0 AND version = 1 AND cardinality(keys) > 0)
        OR (action = 'update' AND expected_version > 0 AND version > expected_version AND cardinality(keys) > 0)
        OR (action = 'delete' AND expected_version = version AND cardinality(keys) = 0)),
    CHECK ((state = 'PENDING' AND committed_at IS NULL AND audit_id IS NULL AND request_id IS NULL)
        OR (state <> 'PENDING' AND committed_at IS NOT NULL AND audit_id IS NOT NULL AND request_id IS NOT NULL)),
    CHECK ((state = 'CLOSED' AND num_nonnulls(close_operation_id, close_owner_account_id, close_subject_id,
            close_subject_kind, close_client_id, close_key, close_rule_version, close_hmac_key_id, close_mac,
            close_reason, close_ticket_id) = 11)
        OR (state <> 'CLOSED' AND num_nonnulls(close_operation_id, close_owner_account_id, close_subject_id,
            close_subject_kind, close_client_id, close_key, close_rule_version, close_hmac_key_id, close_mac,
            close_reason, close_ticket_id) = 0))
);

CREATE UNIQUE INDEX vault_intent_actor_key ON iori.vault_intents
    (account_id, project_id, application_id, environment_id, owner_account_id, subject_kind, subject_id,
        client_id, kind, action, idempotency_key, (CASE WHEN action = 'create' THEN '' ELSE item_id END));
CREATE UNIQUE INDEX vault_close_actor_key ON iori.vault_intents
    (account_id, project_id, application_id, environment_id, close_owner_account_id, close_subject_kind,
        close_subject_id, close_client_id, close_key) WHERE state = 'CLOSED';
CREATE UNIQUE INDEX vault_intent_active_slot ON iori.vault_intents
    (account_id, project_id, application_id, environment_id, kind, item_id) WHERE state = 'PENDING';
CREATE UNIQUE INDEX vault_intent_logical_version ON iori.vault_intents
    (account_id, project_id, application_id, environment_id, kind, item_id, version) WHERE action <> 'delete';
CREATE INDEX vault_intent_audit ON iori.vault_intents
    (account_id, project_id, application_id, environment_id, committed_at DESC, audit_id DESC)
    WHERE state <> 'PENDING';

CREATE TABLE iori.vault_versions (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    kind text NOT NULL,
    item_id text NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    operation_id text NOT NULL UNIQUE,
    path text NOT NULL UNIQUE CHECK (path <> ''),
    keys text[] NOT NULL CHECK (array_ndims(keys) = 1 AND cardinality(keys) > 0
        AND array_position(keys, NULL) IS NULL AND array_position(keys, '') IS NULL),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (account_id, project_id, application_id, environment_id, kind, item_id, version),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, kind, item_id, operation_id, version, path)
        REFERENCES iori.vault_intents (account_id, project_id, application_id, environment_id, kind, item_id,
            operation_id, version, path) ON DELETE RESTRICT
);

ALTER TABLE iori.vault_items ADD CONSTRAINT vault_item_head
    FOREIGN KEY (account_id, project_id, application_id, environment_id, kind, item_id, current_version)
    REFERENCES iori.vault_versions (account_id, project_id, application_id, environment_id, kind, item_id, version)
    ON DELETE RESTRICT;
ALTER TABLE iori.vault_intents ADD CONSTRAINT vault_intent_publication
    FOREIGN KEY (account_id, project_id, application_id, environment_id, kind, item_id, published_version)
    REFERENCES iori.vault_versions (account_id, project_id, application_id, environment_id, kind, item_id, version)
    ON DELETE RESTRICT;

CREATE TABLE iori.vault_read_audit (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    kind text NOT NULL,
    item_id text NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    audit_id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    request_id text NOT NULL CHECK (request_id <> ''),
    owner_account_id text NOT NULL CHECK (owner_account_id <> ''),
    subject_id text NOT NULL CHECK (subject_id <> ''),
    subject_kind text NOT NULL CHECK (subject_kind IN ('user', 'service_account')),
    client_id text NOT NULL CHECK (client_id <> ''),
    event_at timestamptz NOT NULL DEFAULT pg_catalog.date_trunc('second', pg_catalog.clock_timestamp()),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, kind, item_id, version)
        REFERENCES iori.vault_versions (account_id, project_id, application_id, environment_id, kind, item_id, version)
        ON DELETE RESTRICT
);
CREATE INDEX vault_read_audit_cursor ON iori.vault_read_audit
    (account_id, project_id, application_id, environment_id, event_at DESC, audit_id DESC);

-- +goose StatementBegin
DO $policies$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['vault_items', 'vault_intents', 'vault_versions', 'vault_read_audit'] LOOP
        EXECUTE format('ALTER TABLE iori.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE iori.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format('CREATE POLICY tenant_scope ON iori.%I TO iori_runtime USING (
            account_id = current_setting(''iori.account_id'', true)
            AND project_id = current_setting(''iori.project_id'', true)
            AND application_id = current_setting(''iori.application_id'', true)
            AND environment_id = current_setting(''iori.environment_id'', true)
        )', table_name);
        EXECUTE format('CREATE POLICY schema_owner ON iori.%I TO iori_owner USING (true)', table_name);
    END LOOP;
END
$policies$;
-- +goose StatementEnd

GRANT SELECT ON iori.vault_items, iori.vault_intents, iori.vault_versions, iori.vault_read_audit TO iori_runtime;
GRANT INSERT ON iori.vault_items, iori.vault_intents, iori.vault_versions, iori.vault_read_audit TO iori_runtime;
GRANT UPDATE (created_at, last_version, current_version, deleted_at, abandoned) ON iori.vault_items TO iori_runtime;
GRANT UPDATE (state, committed_at, audit_id, request_id, close_operation_id, close_owner_account_id, close_subject_id,
    close_subject_kind, close_client_id, close_key, close_rule_version, close_hmac_key_id, close_mac, close_reason,
    close_ticket_id) ON iori.vault_intents TO iori_runtime;

CREATE POLICY vault_intent_pending_insert ON iori.vault_intents AS RESTRICTIVE FOR INSERT TO iori_runtime
    WITH CHECK (state = 'PENDING');
CREATE POLICY vault_intent_finish_once ON iori.vault_intents AS RESTRICTIVE FOR UPDATE TO iori_runtime
    USING (state = 'PENDING') WITH CHECK (state IN ('COMMITTED', 'CLOSED'));

-- +goose StatementBegin
CREATE FUNCTION iori.locate_vault_item(target_kind text, target_id text)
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
CREATE FUNCTION iori.locate_vault_receipt(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    owner_account_id text, subject_id text, subject_kind text, client_id text, kind text, item_id text, action text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT i.account_id, i.project_id, i.application_id, i.environment_id, i.owner_account_id,
        i.subject_id, i.subject_kind, i.client_id, i.kind, i.item_id, i.action
    FROM iori.vault_intents AS i WHERE i.operation_id = target_id AND i.state = 'COMMITTED';
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.locate_vault_item(text, text), iori.locate_vault_receipt(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_vault_item(text, text), iori.locate_vault_receipt(text) TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.require_live_vault_bindings() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    binding jsonb;
    target iori.vault_items%ROWTYPE;
    confirmed_environment boolean;
BEGIN
    FOR binding IN
        SELECT b.item FROM pg_catalog.jsonb_array_elements(NEW.spec -> 'components') AS c(component)
        CROSS JOIN LATERAL pg_catalog.jsonb_array_elements(c.component -> 'bindings') AS b(item)
        WHERE b.item ->> 'kind' IN ('secret', 'config')
    LOOP
        -- Older external binding authorities may supply references outside the local catalog.
        SELECT i.* INTO target FROM iori.vault_items AS i WHERE i.item_id = binding -> 'ref' ->> 'id';
        IF NOT FOUND THEN
            CONTINUE;
        END IF;
        SELECT l.confirmed INTO confirmed_environment
        FROM iori.lock_environment(NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id) AS l;
        SELECT i.* INTO STRICT target FROM iori.vault_items AS i WHERE i.item_id = binding -> 'ref' ->> 'id';
        IF confirmed_environment IS DISTINCT FROM true
            OR (target.account_id, target.project_id, target.application_id, target.environment_id, target.kind)
                IS DISTINCT FROM (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, binding ->> 'kind')
            OR target.current_version IS NULL OR target.deleted_at IS NOT NULL
            OR EXISTS (SELECT FROM iori.vault_intents AS i
                WHERE i.account_id = target.account_id AND i.project_id = target.project_id
                    AND i.application_id = target.application_id AND i.environment_id = target.environment_id
                    AND i.kind = target.kind AND i.item_id = target.item_id
                    AND i.state = 'PENDING' AND i.action = 'delete')
            OR NOT EXISTS (SELECT FROM iori.vault_versions AS v JOIN iori.vault_intents AS w
                USING (account_id, project_id, application_id, environment_id, kind, item_id, operation_id)
                WHERE v.account_id = target.account_id AND v.project_id = target.project_id
                    AND v.application_id = target.application_id AND v.environment_id = target.environment_id
                    AND v.kind = target.kind AND v.item_id = target.item_id AND w.state = 'COMMITTED'
                    AND v.version::text = binding -> 'ref' ->> 'version'
                    AND binding ->> 'key' = ANY(v.keys))
        THEN
            RAISE check_violation USING MESSAGE = 'Vault binding is unavailable', CONSTRAINT = 'vault_binding_available',
                DETAIL = pg_catalog.jsonb_build_array(binding ->> 'kind', binding -> 'ref' ->> 'id',
                    binding -> 'ref' ->> 'version', binding ->> 'key')::text;
        END IF;
    END LOOP;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.require_live_vault_bindings() FROM PUBLIC;
CREATE TRIGGER require_live_vault_bindings BEFORE INSERT ON iori.spec_revisions
    FOR EACH ROW EXECUTE FUNCTION iori.require_live_vault_bindings();

-- +goose Down
SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.vault_intents) THEN
        RAISE feature_not_supported USING MESSAGE = 'Vault intents and their durable reservations prevent migration rollback';
    END IF;
END;
$guard$;
-- +goose StatementEnd

LOCK TABLE iori.spec_revisions IN ACCESS EXCLUSIVE MODE NOWAIT;
DROP TRIGGER require_live_vault_bindings ON iori.spec_revisions;
DROP FUNCTION iori.require_live_vault_bindings();
DROP FUNCTION iori.locate_vault_item(text, text);
DROP FUNCTION iori.locate_vault_receipt(text);
DROP TABLE iori.vault_read_audit;
ALTER TABLE iori.vault_items DROP CONSTRAINT vault_item_head;
ALTER TABLE iori.vault_intents DROP CONSTRAINT vault_intent_publication;
DROP TABLE iori.vault_versions, iori.vault_intents, iori.vault_items;
