-- +goose Up
SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE feature_not_supported USING MESSAGE = 'workload retirement backfill requires READ COMMITTED';
    END IF;
END;
$guard$;
-- +goose StatementEnd

-- Writers lock the Environment before reading either head or corresponding
-- observations. Take the locks in the same order during the upgrade.
LOCK TABLE iori.environments IN EXCLUSIVE MODE;
LOCK TABLE iori.spec_heads, iori.status_observations IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE iori.workload_retirements (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    component_id text COLLATE pg_catalog."C" NOT NULL CHECK (component_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    component_kind text NOT NULL CHECK (component_kind IN ('web', 'worker')),
    removed_at_revision bigint NOT NULL CHECK (removed_at_revision > 1),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, removed_at_revision, component_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, removed_at_revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT
);

ALTER TABLE iori.workload_retirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.workload_retirements FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.workload_retirements TO iori_owner USING (true);
CREATE POLICY tenant_scope ON iori.workload_retirements FOR SELECT TO iori_runtime USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true)
);
GRANT SELECT ON iori.workload_retirements TO iori_runtime;

-- A replacement of the same ID with a different kind can own a different
-- slot. It needs the same proof of retirement as a component omitted entirely.
-- +goose StatementBegin
CREATE FUNCTION iori.removed_workloads(previous_spec jsonb, next_spec jsonb)
RETURNS TABLE(component_id text, component_kind text)
LANGUAGE sql STRICT IMMUTABLE SET search_path = pg_catalog
AS $function$
    SELECT c."componentId" COLLATE pg_catalog."C", c.kind
    FROM pg_catalog.jsonb_to_recordset(previous_spec -> 'components') AS c("componentId" text, kind text)
    WHERE c.kind IN ('web', 'worker') AND NOT EXISTS (
        SELECT 1
        FROM pg_catalog.jsonb_to_recordset(next_spec -> 'components') AS successor("componentId" text, kind text)
        WHERE (successor."componentId" COLLATE pg_catalog."C", successor.kind) = (c."componentId" COLLATE pg_catalog."C", c.kind)
    )
$function$;
-- +goose StatementEnd

-- Existing Iori reports contain no historical placement proof for a removed
-- workload. Recover every episode, including remove/add/remove of one ID.
INSERT INTO iori.workload_retirements
    (account_id, project_id, application_id, environment_id, component_id, component_kind, removed_at_revision)
SELECT successor.account_id, successor.project_id, successor.application_id, successor.environment_id,
    removed.component_id, removed.component_kind, successor.revision
FROM iori.spec_revisions AS successor
JOIN iori.spec_revisions AS previous USING (account_id, project_id, application_id, environment_id)
JOIN iori.spec_heads AS head USING (account_id, project_id, application_id, environment_id)
CROSS JOIN LATERAL iori.removed_workloads(previous.spec, successor.spec) AS removed
WHERE previous.revision = successor.revision - 1 AND successor.revision <= head.revision;

-- Preserve observations and receipts. Their derived completeness must agree
-- with the new gate even when an API using the prior schema still serves reads.
UPDATE iori.status_observations AS observation SET complete = false
WHERE observation.complete AND EXISTS (
    SELECT 1 FROM iori.workload_retirements AS retirement
    WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
        (observation.account_id, observation.project_id, observation.application_id, observation.environment_id)
        AND retirement.removed_at_revision <= observation.revision
);

-- +goose StatementBegin
CREATE FUNCTION iori.track_workload_retirements() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    INSERT INTO iori.workload_retirements
        (account_id, project_id, application_id, environment_id, component_id, component_kind, removed_at_revision)
    SELECT NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id,
        removed.component_id, removed.component_kind, NEW.revision
    FROM iori.spec_revisions AS previous
    JOIN iori.spec_revisions AS successor USING (account_id, project_id, application_id, environment_id)
    CROSS JOIN LATERAL iori.removed_workloads(previous.spec, successor.spec) AS removed
    WHERE (previous.account_id, previous.project_id, previous.application_id, previous.environment_id, previous.revision) =
        (OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id, OLD.revision)
        AND successor.revision = NEW.revision;
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.guard_workload_retirement_readiness() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF NEW.complete AND EXISTS (
        SELECT 1 FROM iori.workload_retirements AS retirement
        WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND retirement.removed_at_revision <= NEW.revision
    ) THEN
        NEW.complete := false;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.removed_workloads(jsonb, jsonb), iori.track_workload_retirements(),
    iori.guard_workload_retirement_readiness() FROM PUBLIC;

CREATE TRIGGER track_workload_retirements AFTER UPDATE OF revision ON iori.spec_heads
    FOR EACH ROW WHEN (OLD.revision IS DISTINCT FROM NEW.revision) EXECUTE FUNCTION iori.track_workload_retirements();
CREATE TRIGGER guard_workload_retirement_readiness BEFORE INSERT OR UPDATE OF complete ON iori.status_observations
    FOR EACH ROW WHEN (NEW.complete) EXECUTE FUNCTION iori.guard_workload_retirement_readiness();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

LOCK TABLE iori.environments IN EXCLUSIVE MODE NOWAIT;
-- Dropping the retirement table also removes its FK triggers on spec history.
LOCK TABLE iori.spec_heads, iori.status_observations, iori.workload_retirements, iori.spec_revisions IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE feature_not_supported USING MESSAGE = 'workload retirement rollback requires READ COMMITTED';
    END IF;
    IF EXISTS (SELECT 1 FROM iori.workload_retirements) THEN
        RAISE feature_not_supported USING MESSAGE = 'workload retirement requirements exist';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP TRIGGER guard_workload_retirement_readiness ON iori.status_observations;
DROP TRIGGER track_workload_retirements ON iori.spec_heads;
DROP FUNCTION iori.guard_workload_retirement_readiness(), iori.track_workload_retirements(), iori.removed_workloads(jsonb, jsonb);
DROP TABLE iori.workload_retirements;

RESET ROLE;
