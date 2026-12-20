-- +goose Up
SET LOCAL ROLE iori_owner;

-- This private projection is append-only. Older status readers see the same
-- public view in status_observations, including during rolling upgrades.
CREATE TABLE iori.status_usage_observations (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    generation bigint NOT NULL,
    sequence bigint NOT NULL,
    revision bigint NOT NULL,
    operation_id text NOT NULL,
    cohorts jsonb NOT NULL CHECK (pg_catalog.jsonb_typeof(cohorts) = 'array'
        AND pg_catalog.jsonb_array_length(cohorts) BETWEEN 1 AND 32
        AND pg_catalog.octet_length(cohorts::text) <= 131072),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, generation, sequence),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, generation, sequence, revision, operation_id)
        REFERENCES iori.status_observations (account_id, project_id, application_id, environment_id, generation, sequence, revision, operation_id)
        ON DELETE RESTRICT
);

ALTER TABLE iori.status_usage_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.status_usage_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.status_usage_observations TO iori_owner USING (true);
CREATE POLICY usage_scope ON iori.status_usage_observations TO iori_runtime USING (
    account_id = current_setting('iori.account_id', true)
    AND project_id = current_setting('iori.project_id', true)
    AND application_id = current_setting('iori.application_id', true)
    AND environment_id = current_setting('iori.environment_id', true)
);
GRANT SELECT, INSERT ON iori.status_usage_observations TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP TABLE iori.status_usage_observations;
