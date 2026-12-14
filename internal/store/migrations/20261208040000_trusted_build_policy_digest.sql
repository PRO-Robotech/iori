-- +goose Up
SET LOCAL ROLE iori_owner;

-- Keep the three-column lookup callable by older binaries on a mixed deployment.
-- The successor authenticates the digest carried by the exact Environment epoch.
-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment_trusted_build_epoch(target_id text)
RETURNS TABLE (trusted_build_policy_id text, trusted_build_policy_revision text, trusted_build_generation bigint,
    trusted_build_policy_digest text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.trusted_build_policy_id, e.trusted_build_policy_revision, e.trusted_build_generation, e.trusted_build_policy_digest
    FROM iori.environments AS e WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.locate_environment_trusted_build_epoch(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_environment_trusted_build_epoch(text) TO iori_runtime;

-- The existing deferred policy check binds the operation and checks the lease.
-- A separate check preserves that function when rolling back an inactive profile.
-- +goose StatementBegin
CREATE FUNCTION iori.require_current_trusted_build_policy_digest() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    active_digest text;
BEGIN
    SELECT e.trusted_build_policy_digest INTO STRICT active_digest
    FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
        = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;

    IF active_digest <> ''
        AND pg_catalog.current_setting('iori.trusted_build_policy_digest', true) IS DISTINCT FROM active_digest THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_policy_current',
            MESSAGE = 'manifest evidence has no current policy digest';
    END IF;
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.require_current_trusted_build_policy_digest() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER require_current_trusted_build_policy_digest
    AFTER INSERT ON iori.operation_receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (NEW.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec')
    EXECUTE FUNCTION iori.require_current_trusted_build_policy_digest();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

LOCK TABLE iori.environments, iori.operation_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.environments WHERE trusted_build_policy_digest <> '') THEN
        RAISE feature_not_supported USING MESSAGE = 'policy digest rollback requires READ COMMITTED and no published trusted-build digest';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP TRIGGER require_current_trusted_build_policy_digest ON iori.operation_receipts;
DROP FUNCTION iori.require_current_trusted_build_policy_digest();
DROP FUNCTION iori.locate_environment_trusted_build_epoch(text);

RESET ROLE;
