-- +goose Up
SET LOCAL ROLE iori_owner;

-- The installation operator binds the policy. As for required_platforms, the
-- restricted runtime can read these columns and cannot set them during reservation.
ALTER TABLE iori.environments
    ADD COLUMN trusted_build_policy_id text NOT NULL DEFAULT '',
    ADD COLUMN trusted_build_policy_revision text NOT NULL DEFAULT '',
    ADD COLUMN trusted_build_generation bigint NOT NULL DEFAULT 0 CHECK (trusted_build_generation >= 0),
    ADD CONSTRAINT trusted_build_policy_shape CHECK (
        (trusted_build_policy_id = '' AND trusted_build_policy_revision = '')
        OR (trusted_build_policy_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
            AND trusted_build_policy_revision COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
    );

GRANT SELECT (trusted_build_policy_id, trusted_build_policy_revision, trusted_build_generation)
    ON iori.environments TO iori_resolver;

-- +goose StatementBegin
CREATE FUNCTION iori.advance_trusted_build_generation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.trusted_build_generation := CASE WHEN NEW.trusted_build_policy_id = '' THEN 0 ELSE 1 END;
    ELSE
        NEW.trusted_build_generation := OLD.trusted_build_generation;
        IF (NEW.trusted_build_policy_id, NEW.trusted_build_policy_revision)
            IS DISTINCT FROM (OLD.trusted_build_policy_id, OLD.trusted_build_policy_revision) THEN
            NEW.trusted_build_generation := NEW.trusted_build_generation + 1;
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.advance_trusted_build_generation() FROM PUBLIC;

CREATE TRIGGER advance_trusted_build_generation BEFORE INSERT OR UPDATE OF
    trusted_build_policy_id, trusted_build_policy_revision, trusted_build_generation ON iori.environments
    FOR EACH ROW EXECUTE FUNCTION iori.advance_trusted_build_generation();

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment_trusted_build(target_id text)
RETURNS TABLE (trusted_build_policy_id text, trusted_build_policy_revision text, trusted_build_generation bigint)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.trusted_build_policy_id, e.trusted_build_policy_revision, e.trusted_build_generation
    FROM iori.environments AS e WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.locate_environment_trusted_build(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_environment_trusted_build(text) TO iori_runtime;

-- The receipt is the common commit boundary for saved and already_current.
-- Deferring this check also rolls back the revision and audit if evidence
-- expires after the application prepares the write.
-- +goose StatementBegin
CREATE FUNCTION iori.require_current_trusted_build_evidence() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    active_id text;
    active_revision text;
    active_generation bigint;
    usable_until timestamptz;
BEGIN
    SELECT e.trusted_build_policy_id, e.trusted_build_policy_revision, e.trusted_build_generation
    INTO STRICT active_id, active_revision, active_generation
    FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
        = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;

    IF active_generation = 0 THEN
        RETURN NULL;
    END IF;
    IF (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id) IS DISTINCT FROM
        (current_setting('iori.account_id', true), current_setting('iori.project_id', true),
            current_setting('iori.application_id', true), current_setting('iori.environment_id', true))
        OR current_setting('iori.trusted_build_operation', true) IS DISTINCT FROM NEW.operation_id
        OR current_setting('iori.trusted_build_policy_id', true) IS DISTINCT FROM active_id
        OR current_setting('iori.trusted_build_policy_revision', true) IS DISTINCT FROM active_revision
        OR current_setting('iori.trusted_build_generation', true) IS DISTINCT FROM active_generation::text THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_policy_current', MESSAGE = 'manifest evidence has no current policy binding';
    END IF;
    IF active_id = '' THEN
        RETURN NULL;
    END IF;

    usable_until := NULLIF(current_setting('iori.trusted_build_usable_until', true), '')::timestamptz;
    IF usable_until IS NULL OR NOT isfinite(usable_until) OR usable_until <= clock_timestamp() THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_evidence_current', MESSAGE = 'manifest evidence has expired';
    END IF;
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.require_current_trusted_build_evidence() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER require_current_trusted_build_evidence
    AFTER INSERT ON iori.operation_receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (NEW.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec')
    EXECUTE FUNCTION iori.require_current_trusted_build_evidence();

RESET ROLE;
ALTER FUNCTION iori.locate_environment_trusted_build(text) OWNER TO iori_resolver;

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.environments, iori.operation_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.environments WHERE trusted_build_policy_id <> '') THEN
        RAISE feature_not_supported USING MESSAGE = 'trusted-build rollback requires READ COMMITTED and no active image policies';
    END IF;
END;
$guard$;
-- +goose StatementEnd

RESET ROLE;
DROP FUNCTION iori.locate_environment_trusted_build(text);
SET LOCAL ROLE iori_owner;

DROP TRIGGER require_current_trusted_build_evidence ON iori.operation_receipts;
DROP FUNCTION iori.require_current_trusted_build_evidence();
DROP TRIGGER advance_trusted_build_generation ON iori.environments;
DROP FUNCTION iori.advance_trusted_build_generation();
ALTER TABLE iori.environments
    DROP COLUMN trusted_build_generation, DROP COLUMN trusted_build_policy_revision, DROP COLUMN trusted_build_policy_id;

RESET ROLE;
