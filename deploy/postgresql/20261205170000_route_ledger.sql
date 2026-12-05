-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the ledger schema owner in a dedicated UTF-8 database. Provision
-- the restricted NOLOGIN group and a separate inheriting login first. The
-- database administrator also grants EXECUTE on pg_catalog.pg_control_system()
-- to the group for WAL sampling on the serving session.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles
        WHERE rolname = 'iori_route_runtime'
          AND NOT (rolcanlogin OR rolsuper OR rolbypassrls
                   OR rolcreaterole OR rolcreatedb OR rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_route_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_route;

CREATE TABLE IF NOT EXISTS iori_route.routes (
    scope_key text COLLATE "C" PRIMARY KEY CHECK (scope_key ~ '^sha256:[0-9a-f]{64}$'),
    target_key text COLLATE "C" NOT NULL UNIQUE CHECK (target_key ~ '^sha256:[0-9a-f]{64}$'),
    scope jsonb NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    generation bigint NOT NULL CHECK (generation > 0),
    revision bigint NOT NULL CHECK (revision >= 0),
    targets_digest text COLLATE "C" NOT NULL CHECK (targets_digest ~ '^sha256:[0-9a-f]{64}$'),
    controller_id text COLLATE "C" NOT NULL CHECK (controller_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    opened boolean NOT NULL,
    barrier_digest text COLLATE "C",
    edge_version bigint NOT NULL CHECK (edge_version > 0),
    pool jsonb NOT NULL CHECK (
        CASE WHEN jsonb_typeof(pool) = 'array' THEN jsonb_array_length(pool) <= 100 ELSE false END
    ),
    CONSTRAINT routes_opening_evidence CHECK (
        (NOT opened AND barrier_digest IS NULL)
        OR (opened AND barrier_digest IS NOT NULL AND barrier_digest ~ '^sha256:[0-9a-f]{64}$')
    ),
    CONSTRAINT routes_bootstrap_pool CHECK (revision > 0 OR pool = '[]'::jsonb)
);

ALTER TABLE iori_route.routes
    ADD COLUMN IF NOT EXISTS removed_at_revision bigint,
    ADD COLUMN IF NOT EXISTS withdrawn_fence_revision bigint
        CONSTRAINT routes_withdrawal_evidence CHECK (
            (removed_at_revision IS NULL AND withdrawn_fence_revision IS NULL)
            OR (removed_at_revision IS NOT NULL AND withdrawn_fence_revision IS NOT NULL
                AND removed_at_revision >= 2 AND removed_at_revision <= withdrawn_fence_revision
                AND withdrawn_fence_revision <= revision AND pool = '[]'::jsonb)
        );

CREATE TABLE IF NOT EXISTS iori_route.commands (
    scope_key text COLLATE "C" NOT NULL REFERENCES iori_route.routes (scope_key),
    command_id text COLLATE "C" NOT NULL CHECK (command_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    intent_digest text COLLATE "C" NOT NULL CHECK (intent_digest ~ '^sha256:[0-9a-f]{64}$'),
    edge_version bigint NOT NULL CHECK (edge_version > 0),
    PRIMARY KEY (scope_key, command_id)
);

CREATE TABLE IF NOT EXISTS iori_route.requests (
    scope_key text COLLATE "C" NOT NULL REFERENCES iori_route.routes (scope_key),
    request_id text COLLATE "C" NOT NULL CHECK (request_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    backend jsonb NOT NULL CHECK (jsonb_typeof(backend) = 'object'),
    dispatch jsonb NOT NULL CHECK ((
        jsonb_typeof(dispatch) = 'object'
        AND dispatch->'Backend' = backend
        AND dispatch->>'RequestID' = request_id
        AND dispatch->'Scope' <> 'null'::jsonb
        AND dispatch->'Fence' <> 'null'::jsonb
        AND dispatch->'EdgeVersion' <> 'null'::jsonb
    ) IS TRUE),
    completed boolean NOT NULL,
    PRIMARY KEY (scope_key, request_id)
);

ALTER TABLE iori_route.requests ADD COLUMN IF NOT EXISTS http_outcome jsonb
    CHECK (http_outcome IS NULL OR (completed AND jsonb_typeof(http_outcome) = 'object'));

CREATE TABLE IF NOT EXISTS iori_route.retired_snapshots (
    scope_key text COLLATE "C" NOT NULL REFERENCES iori_route.routes (scope_key),
    snapshot_id text COLLATE "C" NOT NULL CHECK (snapshot_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    PRIMARY KEY (scope_key, snapshot_id)
);

CREATE INDEX IF NOT EXISTS requests_pending_backend ON iori_route.requests (scope_key, backend)
    WHERE NOT completed;

CREATE OR REPLACE FUNCTION iori_route.require_durable_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $durable$
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'route ledger requires a durable PostgreSQL primary';
    END IF;
    RETURN NEW;
END
$durable$;

CREATE OR REPLACE FUNCTION iori_route.guard_request_completion()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $completion$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.completed OR NEW.http_outcome IS NOT NULL THEN
            RAISE EXCEPTION 'route requests must start pending' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NOT NEW.completed OR (OLD.completed AND NEW IS DISTINCT FROM OLD) THEN
        RAISE EXCEPTION 'route request updates must record immutable completion' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$completion$;

CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_route.routes
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.commands
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_route.requests
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.retired_snapshots
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER guard_request_completion BEFORE INSERT OR UPDATE ON iori_route.requests
    FOR EACH ROW EXECUTE FUNCTION iori_route.guard_request_completion();

ALTER TABLE iori_route.routes ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.commands ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.requests ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.retired_snapshots ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.requests ENABLE ALWAYS TRIGGER guard_request_completion;

REVOKE ALL ON SCHEMA iori_route FROM PUBLIC, iori_route_runtime;
REVOKE ALL ON iori_route.routes, iori_route.commands, iori_route.requests, iori_route.retired_snapshots
    FROM PUBLIC, iori_route_runtime;
REVOKE ALL ON FUNCTION iori_route.require_durable_write(), iori_route.guard_request_completion()
    FROM PUBLIC, iori_route_runtime;
GRANT USAGE ON SCHEMA iori_route TO iori_route_runtime;
GRANT SELECT, INSERT ON iori_route.routes, iori_route.commands, iori_route.requests, iori_route.retired_snapshots
    TO iori_route_runtime;
GRANT UPDATE (generation, revision, targets_digest, controller_id, opened, barrier_digest, edge_version, pool,
    removed_at_revision, withdrawn_fence_revision)
    ON iori_route.routes TO iori_route_runtime;
GRANT UPDATE (completed, http_outcome) ON iori_route.requests TO iori_route_runtime;

COMMIT;
