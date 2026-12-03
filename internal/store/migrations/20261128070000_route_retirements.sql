-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.route_retirements (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    route_id text COLLATE pg_catalog."C" NOT NULL CHECK (route_id <> ''),
    route_version text COLLATE pg_catalog."C" NOT NULL CHECK (route_version <> ''),
    removed_at_revision bigint NOT NULL,
    restored_at_revision bigint CHECK (restored_at_revision > removed_at_revision),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, removed_at_revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, restored_at_revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX route_retirement_one_open_ref ON iori.route_retirements
    (account_id, project_id, application_id, environment_id, route_id, route_version)
    WHERE restored_at_revision IS NULL;

ALTER TABLE iori.route_retirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.route_retirements FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON iori.route_retirements FOR SELECT TO iori_runtime USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true)
);
CREATE POLICY schema_owner ON iori.route_retirements TO iori_owner USING (true);
GRANT SELECT ON iori.route_retirements TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.spec_route_refs(declaration jsonb) RETURNS TABLE (route_id text, route_version text)
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog
AS $function$
    SELECT DISTINCT (c.route ->> 'id') COLLATE pg_catalog."C", (c.route ->> 'version') COLLATE pg_catalog."C"
    FROM pg_catalog.jsonb_to_recordset(declaration -> 'components') AS c(route jsonb)
    WHERE c.route IS NOT NULL
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.track_route_retirements() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    previous_spec jsonb;
    current_spec jsonb;
BEGIN
    -- The spec head write is already subject to RLS. Lock the same Environment
    -- row as ReplaceSpec and scope all ledger work to the changed head.
    PERFORM 1 FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;

    SELECT r.spec INTO STRICT current_spec FROM iori.spec_revisions AS r
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.revision);

    IF TG_OP = 'UPDATE' THEN
        SELECT r.spec INTO STRICT previous_spec FROM iori.spec_revisions AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
            (OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id, OLD.revision);
    END IF;

    UPDATE iori.route_retirements AS retirement SET restored_at_revision = NEW.revision
    FROM iori.spec_route_refs(current_spec) AS included
    WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        AND retirement.restored_at_revision IS NULL
        AND (retirement.route_id, retirement.route_version) = (included.route_id, included.route_version);

    INSERT INTO iori.route_retirements
        (account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision)
    SELECT NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, missing.route_id, missing.route_version, NEW.revision
    FROM (
        SELECT route_id COLLATE pg_catalog."C", route_version COLLATE pg_catalog."C"
        FROM iori.spec_route_refs(previous_spec)
        EXCEPT
        SELECT route_id COLLATE pg_catalog."C", route_version COLLATE pg_catalog."C"
        FROM iori.spec_route_refs(current_spec)
    ) AS missing;

    IF (SELECT count(*) FROM iori.route_retirements AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND r.restored_at_revision IS NULL) > 128 THEN
        RAISE check_violation USING CONSTRAINT = 'route_retirement_limit',
            MESSAGE = 'environment route retirement limit reached';
    END IF;

    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.spec_route_refs(jsonb), iori.track_route_retirements() FROM PUBLIC;
CREATE TRIGGER track_route_retirements AFTER INSERT OR UPDATE OF revision ON iori.spec_heads
    FOR EACH ROW EXECUTE FUNCTION iori.track_route_retirements();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

-- Exclude head and ledger writes between the guard and trigger removal.
LOCK TABLE iori.spec_heads, iori.route_retirements IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.route_retirements)
        OR EXISTS (
            SELECT FROM iori.spec_heads AS h JOIN iori.spec_revisions AS r
                USING (account_id, project_id, application_id, environment_id, revision)
            CROSS JOIN LATERAL iori.spec_route_refs(r.spec)
        ) THEN
        RAISE feature_not_supported USING MESSAGE =
            'route retirement migration requires READ COMMITTED and no route heads or retirements for rollback';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP TRIGGER track_route_retirements ON iori.spec_heads;
DROP FUNCTION iori.track_route_retirements();
DROP FUNCTION iori.spec_route_refs(jsonb);
DROP TABLE iori.route_retirements;

RESET ROLE;
