-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.applications
    ADD COLUMN creator_id text,
    ADD COLUMN creator_kind text,
    ADD COLUMN creator_client_id text,
    ADD CONSTRAINT application_creator_complete CHECK (
        (creator_id IS NULL AND creator_kind IS NULL AND creator_client_id IS NULL)
        OR (creator_id IS NOT NULL AND creator_id <> '' AND creator_kind IS NOT NULL AND creator_kind <> ''
            AND creator_client_id IS NOT NULL AND creator_client_id <> '')
    );

ALTER TABLE iori.environments
    ADD COLUMN creator_id text,
    ADD COLUMN creator_kind text,
    ADD COLUMN creator_client_id text,
    ADD CONSTRAINT environment_creator_complete CHECK (
        (creator_id IS NULL AND creator_kind IS NULL AND creator_client_id IS NULL)
        OR (creator_id IS NOT NULL AND creator_id <> '' AND creator_kind IS NOT NULL AND creator_kind <> ''
            AND creator_client_id IS NOT NULL AND creator_client_id <> '')
    );

ALTER TABLE iori.operation_receipts ADD COLUMN owner_account_id text;
UPDATE iori.operation_receipts SET owner_account_id = account_id;

ALTER TABLE iori.operation_receipts
    ALTER COLUMN owner_account_id SET NOT NULL,
    ADD CONSTRAINT operation_receipt_owner_account_nonempty CHECK (owner_account_id <> ''),
    ALTER COLUMN revision DROP NOT NULL,
    DROP CONSTRAINT operation_receipts_result_check,
    ADD CONSTRAINT operation_receipt_result_shape CHECK (
        (rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec'
            AND result IN ('saved', 'already_current') AND revision IS NOT NULL)
        OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
            AND result = 'reserved' AND revision IS NULL)
    ),
    ADD CONSTRAINT operation_receipt_environment_fk FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE RESTRICT;

CREATE UNIQUE INDEX create_application_receipt_key_idx ON iori.operation_receipts
    (account_id, project_id, subject_id, idempotency_key)
    WHERE rpc = 'kacho.cloud.iori.v1.ApplicationService.Create';

CREATE UNIQUE INDEX create_environment_receipt_key_idx ON iori.operation_receipts
    (account_id, project_id, application_id, subject_id, idempotency_key)
    WHERE rpc = 'kacho.cloud.iori.v1.EnvironmentService.Create';

-- +goose StatementBegin
CREATE FUNCTION iori.lock_project(target_account text, target_project text) RETURNS void
LANGUAGE sql STRICT SET search_path = pg_catalog
AS $function$
    SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext(target_account), pg_catalog.hashtext(target_project));
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.lock_application(target_account text, target_project text, target_application text)
RETURNS TABLE (confirmed boolean)
LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT a.confirmed FROM iori.applications AS a
    WHERE (a.account_id, a.project_id, a.application_id) = (target_account, target_project, target_application)
        AND target_account = pg_catalog.current_setting('iori.account_id', true)
        AND target_project = pg_catalog.current_setting('iori.project_id', true)
    FOR NO KEY UPDATE;
$function$;
-- +goose StatementEnd

-- Enforce the resource ceiling under the same locks as the READ COMMITTED reservation paths.
-- +goose StatementBegin
CREATE FUNCTION iori.enforce_reservation_limit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    -- BEFORE INSERT triggers run ahead of the row's RLS WITH CHECK.
    IF NOT pg_catalog.pg_has_role(session_user, 'iori_owner', 'USAGE') THEN
        IF NEW.account_id IS DISTINCT FROM pg_catalog.current_setting('iori.account_id', true)
            OR NEW.project_id IS DISTINCT FROM pg_catalog.current_setting('iori.project_id', true) THEN
            RAISE insufficient_privilege USING MESSAGE = 'reservation is outside the active tenant scope';
        END IF;
        IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE invalid_transaction_state USING MESSAGE = 'resource reservation requires READ COMMITTED';
        END IF;
    END IF;
    IF TG_TABLE_NAME = 'applications' THEN
        PERFORM iori.lock_project(NEW.account_id, NEW.project_id);
        IF (SELECT count(*) FROM iori.applications AS a
            WHERE (a.account_id, a.project_id) = (NEW.account_id, NEW.project_id)) >= 500 THEN
            RAISE check_violation USING CONSTRAINT = 'application_reservation_limit', MESSAGE = 'application limit exceeded';
        END IF;
    ELSE
        PERFORM 1 FROM iori.applications AS a
        WHERE (a.account_id, a.project_id, a.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)
        FOR NO KEY UPDATE;
        IF (SELECT count(*) FROM iori.environments AS e
            WHERE (e.account_id, e.project_id, e.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)) >= 100 THEN
            RAISE check_violation USING CONSTRAINT = 'environment_reservation_limit', MESSAGE = 'environment limit exceeded';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

CREATE TRIGGER application_reservation_limit BEFORE INSERT ON iori.applications
    FOR EACH ROW EXECUTE FUNCTION iori.enforce_reservation_limit();
CREATE TRIGGER environment_reservation_limit BEFORE INSERT ON iori.environments
    FOR EACH ROW EXECUTE FUNCTION iori.enforce_reservation_limit();

CREATE POLICY application_creator_required ON iori.applications AS RESTRICTIVE FOR INSERT TO iori_runtime
    WITH CHECK (creator_id IS NOT NULL);
CREATE POLICY environment_creator_required ON iori.environments AS RESTRICTIVE FOR INSERT TO iori_runtime
    WITH CHECK (creator_id IS NOT NULL);

GRANT INSERT (account_id, project_id, application_id, name, created_at, creator_id, creator_kind, creator_client_id)
    ON iori.applications TO iori_runtime;
GRANT INSERT (account_id, project_id, application_id, environment_id, name, created_at, creator_id, creator_kind, creator_client_id)
    ON iori.environments TO iori_runtime;

GRANT SELECT (name, created_at, creator_id, creator_kind, creator_client_id) ON iori.applications TO iori_resolver;
GRANT SELECT (creator_id, creator_kind, creator_client_id) ON iori.environments TO iori_resolver;
GRANT SELECT (owner_account_id) ON iori.operation_receipts TO iori_resolver;

REVOKE EXECUTE ON FUNCTION iori.lock_project(text, text), iori.lock_application(text, text, text),
    iori.enforce_reservation_limit() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.lock_project(text, text), iori.lock_application(text, text, text) TO iori_runtime;

RESET ROLE;
DROP FUNCTION iori.locate_environment(text);
DROP FUNCTION iori.locate_receipt(text);

SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
CREATE FUNCTION iori.locate_application(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, name text, created_at timestamptz,
    confirmed boolean, creator_id text, creator_kind text, creator_client_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT a.account_id, a.project_id, a.application_id, a.name, a.created_at, a.confirmed,
        a.creator_id, a.creator_kind, a.creator_client_id
    FROM iori.applications AS a WHERE a.application_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    name text, created_at timestamptz, confirmed boolean, required_platforms text[],
    creator_id text, creator_kind text, creator_client_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
        e.name, e.created_at, e.confirmed AND a.confirmed, e.required_platforms,
        e.creator_id, e.creator_kind, e.creator_client_id
    FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
    WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_receipt(target_id text)
RETURNS TABLE (operation_id text, subject_id text, subject_kind text, client_id text, rpc text, audience text,
    account_id text, project_id text, application_id text, environment_id text, owner_account_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT r.operation_id, r.subject_id, r.subject_kind, r.client_id, r.rpc, r.audience,
        r.account_id, r.project_id, r.application_id, r.environment_id, r.owner_account_id
    FROM iori.operation_receipts AS r WHERE r.operation_id = target_id;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.locate_application(text), iori.locate_environment(text), iori.locate_receipt(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_application(text), iori.locate_environment(text), iori.locate_receipt(text) TO iori_runtime;

RESET ROLE;
ALTER FUNCTION iori.locate_application(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_environment(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_receipt(text) OWNER TO iori_resolver;

-- +goose Down
DROP FUNCTION iori.locate_application(text);
DROP FUNCTION iori.locate_environment(text);
DROP FUNCTION iori.locate_receipt(text);

SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    name text, created_at timestamptz, confirmed boolean, required_platforms text[])
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
        e.name, e.created_at, e.confirmed AND a.confirmed, e.required_platforms
    FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
    WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_receipt(target_id text)
RETURNS TABLE (operation_id text, subject_id text, subject_kind text, client_id text, rpc text, audience text,
    account_id text, project_id text, application_id text, environment_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT r.operation_id, r.subject_id, r.subject_kind, r.client_id, r.rpc, r.audience,
        r.account_id, r.project_id, r.application_id, r.environment_id
    FROM iori.operation_receipts AS r WHERE r.operation_id = target_id;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.locate_environment(text), iori.locate_receipt(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_environment(text), iori.locate_receipt(text) TO iori_runtime;
REVOKE SELECT (name, created_at) ON iori.applications FROM iori_resolver;

DROP POLICY application_creator_required ON iori.applications;
DROP POLICY environment_creator_required ON iori.environments;
REVOKE INSERT (account_id, project_id, application_id, name, created_at, creator_id, creator_kind, creator_client_id)
    ON iori.applications FROM iori_runtime;
REVOKE INSERT (account_id, project_id, application_id, environment_id, name, created_at, creator_id, creator_kind, creator_client_id)
    ON iori.environments FROM iori_runtime;

DROP TRIGGER application_reservation_limit ON iori.applications;
DROP TRIGGER environment_reservation_limit ON iori.environments;
DROP FUNCTION iori.enforce_reservation_limit();
DROP FUNCTION iori.lock_application(text, text, text);
DROP FUNCTION iori.lock_project(text, text);

DROP INDEX iori.create_application_receipt_key_idx;
DROP INDEX iori.create_environment_receipt_key_idx;

DELETE FROM iori.audit_events AS a USING iori.operation_receipts AS r
    WHERE a.operation_id = r.operation_id AND r.result = 'reserved';
DELETE FROM iori.operation_receipts WHERE result = 'reserved';
SET CONSTRAINTS ALL IMMEDIATE;

ALTER TABLE iori.operation_receipts
    DROP COLUMN owner_account_id,
    DROP CONSTRAINT operation_receipt_environment_fk,
    DROP CONSTRAINT operation_receipt_result_shape,
    ALTER COLUMN revision SET NOT NULL,
    ADD CONSTRAINT operation_receipts_result_check CHECK (result IN ('saved', 'already_current'));

ALTER TABLE iori.environments
    DROP COLUMN creator_client_id, DROP COLUMN creator_kind, DROP COLUMN creator_id;
ALTER TABLE iori.applications
    DROP COLUMN creator_client_id, DROP COLUMN creator_kind, DROP COLUMN creator_id;

RESET ROLE;
ALTER FUNCTION iori.locate_environment(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_receipt(text) OWNER TO iori_resolver;
