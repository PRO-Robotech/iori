-- +goose Up
SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
CREATE FUNCTION iori.guard_database_requests() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    next_rules bigint;
    next_schema jsonb;
    next_requests jsonb;
    prior_requests jsonb;
BEGIN
    SELECT normalization_version, spec -> 'schemaVersion', spec -> 'databaseRequests'
    INTO STRICT next_rules, next_schema, next_requests
    FROM iori.spec_revisions
    WHERE (account_id, project_id, application_id, environment_id, revision) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.revision);

    IF TG_OP = 'UPDATE' THEN
        SELECT spec -> 'databaseRequests' INTO STRICT prior_requests
        FROM iori.spec_revisions
        WHERE (account_id, project_id, application_id, environment_id, revision) =
            (OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id, OLD.revision);
    END IF;

    IF prior_requests IS NOT NULL AND (next_requests IS NULL OR NOT (next_requests @> prior_requests)) THEN
        RAISE check_violation USING CONSTRAINT = 'database_requests_immutable',
            MESSAGE = 'database requests cannot be removed or reassigned';
    END IF;

    IF next_rules < 4 AND next_requests IS NULL THEN
        RETURN NEW;
    END IF;

    IF next_rules <> 4 OR next_schema IS DISTINCT FROM '"2"'::jsonb
        OR pg_catalog.jsonb_typeof(next_requests) IS DISTINCT FROM 'array' THEN
        RAISE check_violation USING MESSAGE = 'saved database requests have invalid declaration rules';
    END IF;

    IF pg_catalog.jsonb_array_length(next_requests) NOT BETWEEN 1 AND 8 OR EXISTS (
        SELECT FROM pg_catalog.jsonb_array_elements(next_requests) AS requests(entry)
        WHERE entry IS DISTINCT FROM pg_catalog.jsonb_build_object('id', entry -> 'id', 'class', entry -> 'class')
            OR pg_catalog.jsonb_typeof(entry -> 'id') IS DISTINCT FROM 'string'
            OR (entry ->> 'id') COLLATE pg_catalog."C" !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
            OR entry -> 'class' IS DISTINCT FROM '"postgres-small"'::jsonb
    ) OR EXISTS (
        SELECT FROM pg_catalog.jsonb_array_elements(next_requests) AS requests(entry)
        GROUP BY (entry ->> 'id') COLLATE pg_catalog."C" HAVING COUNT(*) > 1
    ) THEN
        RAISE check_violation USING MESSAGE = 'saved database requests are inconsistent';
    END IF;

    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.guard_database_requests() FROM PUBLIC;
CREATE TRIGGER guard_database_requests AFTER INSERT OR UPDATE OF revision ON iori.spec_heads
    FOR EACH ROW EXECUTE FUNCTION iori.guard_database_requests();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

LOCK TABLE iori.spec_heads, iori.spec_revisions, iori.operation_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.spec_revisions WHERE normalization_version >= 4 OR spec ? 'databaseRequests')
        OR EXISTS (SELECT FROM iori.operation_receipts
            WHERE rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec' AND rule_version >= 4) THEN
        RAISE feature_not_supported USING MESSAGE =
            'database request migration requires READ COMMITTED and pre-order data for rollback';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP TRIGGER guard_database_requests ON iori.spec_heads;
DROP FUNCTION iori.guard_database_requests();

RESET ROLE;
