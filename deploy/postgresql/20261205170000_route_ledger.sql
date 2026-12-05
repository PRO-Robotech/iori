-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the database and ledger schema owner in a dedicated UTF-8 database.
-- Provision the restricted NOLOGIN groups and their separate inheriting logins
-- first. The database administrator grants EXECUTE on pg_catalog.pg_control_system()
-- to each group for WAL sampling and binds each observer login in snapshot_access.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
DECLARE
    group_name name;
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_database AS db
        JOIN pg_catalog.pg_roles AS owner ON owner.oid = db.datdba
        WHERE db.datname = pg_catalog.current_database() AND owner.rolname = current_user
    ) THEN
        RAISE EXCEPTION 'the route ledger must be installed by its database owner';
    END IF;

    FOREACH group_name IN ARRAY ARRAY[
        'iori_route_runtime', 'iori_route_snapshot_reader', 'iori_route_snapshot_collector'
    ] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_catalog.pg_roles
            WHERE rolname = group_name
              AND NOT (rolcanlogin OR rolsuper OR rolbypassrls
                       OR rolcreaterole OR rolcreatedb OR rolreplication)
        ) THEN
            RAISE EXCEPTION 'a restricted % group is required', group_name;
        END IF;
    END LOOP;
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
    ADD COLUMN IF NOT EXISTS closed_at timestamptz,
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

CREATE TABLE IF NOT EXISTS iori_route.snapshot_access (
    login_oid oid PRIMARY KEY,
    scope jsonb NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    controller_id text COLLATE "C" CHECK (controller_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$')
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

CREATE OR REPLACE FUNCTION iori_route.stamp_closed_fence()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $checkpoint$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.closed_at := CASE WHEN NOT NEW.opened THEN pg_catalog.clock_timestamp() END;
    ELSIF (NEW.generation, NEW.revision, NEW.targets_digest, NEW.controller_id) IS DISTINCT FROM
          (OLD.generation, OLD.revision, OLD.targets_digest, OLD.controller_id)
          OR (OLD.opened AND NOT NEW.opened) THEN
        NEW.closed_at := CASE WHEN NOT NEW.opened THEN pg_catalog.clock_timestamp() END;
    ELSIF NOT NEW.opened AND OLD.closed_at IS NULL AND NEW.closed_at IS NOT NULL THEN
        NEW.closed_at := pg_catalog.clock_timestamp();
    ELSE
        NEW.closed_at := OLD.closed_at;
    END IF;
    RETURN NEW;
END
$checkpoint$;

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

CREATE OR REPLACE FUNCTION iori_route.snapshot_profile(p_scope jsonb, p_controller_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $snapshot_profile$
    SELECT EXISTS (
        SELECT FROM ONLY iori_route.snapshot_access AS binding
        JOIN pg_catalog.pg_roles AS login ON login.oid = binding.login_oid
        WHERE login.rolname = session_user AND login.rolcanlogin
          AND binding.scope = p_scope AND binding.controller_id IS NOT DISTINCT FROM p_controller_id
          AND pg_catalog.pg_has_role(login.oid, CASE WHEN p_controller_id IS NULL
              THEN 'iori_route_snapshot_reader'::name ELSE 'iori_route_snapshot_collector'::name END, 'USAGE')
    );
$snapshot_profile$;

CREATE OR REPLACE FUNCTION iori_route.read_retired(p_scope_key text, p_scope jsonb, p_snapshot_ids text[])
RETURNS TABLE (snapshot_id text, snapshot jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $read_retired$
BEGIN
    IF NOT iori_route.snapshot_profile(p_scope, NULL::text) THEN
        RAISE EXCEPTION 'retired route snapshot scope denied' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (p_scope_key COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND pg_catalog.cardinality(p_snapshot_ids) BETWEEN 1 AND 256
        AND pg_catalog.array_ndims(p_snapshot_ids) = 1) IS NOT TRUE
        OR EXISTS (
            SELECT FROM pg_catalog.unnest(p_snapshot_ids) AS ids(id)
            WHERE (ids.id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$') IS NOT TRUE
        ) THEN
        RAISE EXCEPTION 'invalid retired route snapshot selector' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    FOR snapshot_id, snapshot IN
        SELECT saved.snapshot_id, saved.snapshot
        FROM ONLY iori_route.retired_snapshots AS saved
        JOIN ONLY iori_route.routes AS route USING (scope_key)
        WHERE saved.scope_key = p_scope_key AND route.scope = p_scope AND saved.snapshot_id = ANY (p_snapshot_ids)
    LOOP
        IF snapshot->'Query'->'Scope' IS DISTINCT FROM p_scope
            OR snapshot->'SnapshotID' IS DISTINCT FROM pg_catalog.to_jsonb(snapshot_id) THEN
            RAISE EXCEPTION 'invalid stored retired route snapshot' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEXT;
    END LOOP;
END
$read_retired$;

CREATE OR REPLACE FUNCTION iori_route.capture_retired(
    p_scope_key text, p_scope jsonb, p_generation bigint, p_revision bigint,
    p_removed_at_revision bigint, p_targets_digest text, p_snapshot_id text, p_controller_id text
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $capture_retired$
DECLARE
    current_edge_version bigint;
    query_scope jsonb;
    stored_snapshot jsonb;
    persisted_snapshot jsonb;
    destination_count bigint;
    valid_destinations boolean;
    destinations jsonb;
    measured_at timestamptz;
BEGIN
    IF p_controller_id IS NULL OR NOT iori_route.snapshot_profile(p_scope, p_controller_id) THEN
        RAISE EXCEPTION 'retired route snapshot scope denied' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (p_scope_key COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND p_generation > 0 AND p_removed_at_revision BETWEEN 2 AND p_revision
        AND p_targets_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND p_snapshot_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$') IS NOT TRUE
        OR pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'invalid retired route snapshot capture' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT route.edge_version INTO current_edge_version
    FROM ONLY iori_route.routes AS route
    WHERE route.scope_key = p_scope_key AND route.scope = p_scope
      AND route.generation = p_generation AND route.revision = p_revision
      AND route.targets_digest = p_targets_digest AND route.controller_id = p_controller_id
      AND route.opened AND route.removed_at_revision = p_removed_at_revision
      AND route.withdrawn_fence_revision BETWEEN p_removed_at_revision AND p_revision
      AND route.pool = '[]'::jsonb
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    IF NOT iori_route.snapshot_profile(p_scope, p_controller_id) THEN
        RAISE EXCEPTION 'retired route snapshot scope denied' USING ERRCODE = 'insufficient_privilege';
    END IF;
    query_scope := pg_catalog.jsonb_build_object('Scope', p_scope, 'Generation', p_generation, 'Revision', p_revision,
        'RemovedAtRevision', p_removed_at_revision, 'TargetsDigest', p_targets_digest);

    SELECT saved.snapshot INTO stored_snapshot
    FROM ONLY iori_route.retired_snapshots AS saved
    WHERE saved.scope_key = p_scope_key AND saved.snapshot_id = p_snapshot_id;
    IF FOUND THEN
        IF stored_snapshot->'Query'->'Scope' IS DISTINCT FROM p_scope
            OR stored_snapshot->'SnapshotID' IS DISTINCT FROM pg_catalog.to_jsonb(p_snapshot_id) THEN
            RAISE EXCEPTION 'invalid stored retired route snapshot' USING ERRCODE = 'check_violation';
        END IF;
        IF stored_snapshot->'Query' IS DISTINCT FROM query_scope THEN
            RAISE EXCEPTION 'retired route snapshot ID refers to a different report' USING ERRCODE = 'unique_violation';
        END IF;
        RETURN stored_snapshot;
    END IF;

    -- A separate statement at READ COMMITTED sees completions committed by
    -- the previous route-lock holder even if this function waited for it.
    WITH pending AS (
        SELECT request.backend, pg_catalog.count(*) AS in_flight
        FROM ONLY iori_route.requests AS request
        WHERE request.scope_key = p_scope_key AND NOT request.completed
        GROUP BY request.backend
        LIMIT 101
    ), backends AS (
        SELECT backend, in_flight, backend->>'ClusterID' AS cluster_id,
            backend->>'NamespaceUID' AS namespace_uid, backend->>'PodUID' AS pod_uid
        FROM pending
    )
    SELECT pg_catalog.count(*), COALESCE(pg_catalog.bool_and((
            cluster_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND namespace_uid COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND pod_uid COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND backend = pg_catalog.jsonb_build_object('ClusterID', cluster_id, 'NamespaceUID', namespace_uid, 'PodUID', pod_uid)
        ) IS TRUE), true),
        COALESCE(pg_catalog.jsonb_agg(
            pg_catalog.jsonb_build_object('Backend', backend, 'Accepting', false, 'InFlight', in_flight)
            ORDER BY cluster_id COLLATE "C", namespace_uid COLLATE "C", pod_uid COLLATE "C"
        ), '[]'::jsonb)
    INTO destination_count, valid_destinations, destinations
    FROM backends;
    IF NOT valid_destinations OR destination_count > 100 THEN
        RAISE EXCEPTION 'invalid retired route snapshot destinations' USING ERRCODE = 'check_violation';
    END IF;

    measured_at := pg_catalog.clock_timestamp();
    IF measured_at < '1970-01-01 00:00:01+00'::timestamptz OR measured_at >= '10000-01-01 00:00:00+00'::timestamptz THEN
        RAISE EXCEPTION 'invalid retired route snapshot measurement time' USING ERRCODE = 'check_violation';
    END IF;
    stored_snapshot := pg_catalog.jsonb_build_object(
        'Query', query_scope,
        'SnapshotID', p_snapshot_id, 'EdgeVersion', current_edge_version,
        'MeasuredAt', pg_catalog.rtrim(pg_catalog.rtrim(pg_catalog.to_char(measured_at, 'YYYY-MM-DD"T"HH24:MI:SS.US'), '0'), '.') || 'Z',
        'Destinations', destinations
    );

    INSERT INTO iori_route.retired_snapshots (scope_key, snapshot_id, snapshot)
    VALUES (p_scope_key, p_snapshot_id, stored_snapshot)
    RETURNING snapshot INTO persisted_snapshot;
    IF NOT FOUND OR persisted_snapshot IS DISTINCT FROM stored_snapshot THEN
        RAISE EXCEPTION 'retired route snapshot was not persisted unchanged' USING ERRCODE = 'check_violation';
    END IF;
    RETURN persisted_snapshot;
END
$capture_retired$;

CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_route.routes
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER stamp_closed_fence BEFORE INSERT OR UPDATE ON iori_route.routes
    FOR EACH ROW EXECUTE FUNCTION iori_route.stamp_closed_fence();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.commands
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_route.requests
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.retired_snapshots
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER guard_request_completion BEFORE INSERT OR UPDATE ON iori_route.requests
    FOR EACH ROW EXECUTE FUNCTION iori_route.guard_request_completion();

ALTER TABLE iori_route.routes ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.routes ENABLE ALWAYS TRIGGER stamp_closed_fence;
ALTER TABLE iori_route.commands ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.requests ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.retired_snapshots ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.requests ENABLE ALWAYS TRIGGER guard_request_completion;

REVOKE ALL ON SCHEMA iori_route FROM PUBLIC, iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL ON iori_route.routes, iori_route.commands, iori_route.requests
    FROM PUBLIC, iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL ON FUNCTION iori_route.require_durable_write(), iori_route.guard_request_completion(), iori_route.stamp_closed_fence()
    FROM PUBLIC, iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL ON FUNCTION iori_route.snapshot_profile(jsonb, text), iori_route.read_retired(text, jsonb, text[]),
    iori_route.capture_retired(text, jsonb, bigint, bigint, bigint, text, text, text) FROM PUBLIC CASCADE;

-- Reapplication removes earlier grants and DBA default privileges from the
-- protected objects, including column grants which survive a table-level revoke.
DO $snapshot_acl$
DECLARE
    ledger_owner oid;
    grant_entry record;
BEGIN
    SELECT nspowner INTO STRICT ledger_owner FROM pg_catalog.pg_namespace WHERE nspname = 'iori_route';
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid = ledger_owner AND rolname = current_user)
        OR EXISTS (
            SELECT FROM pg_catalog.pg_class AS relation
            WHERE relation.oid IN ('iori_route.retired_snapshots'::regclass, 'iori_route.snapshot_access'::regclass)
              AND relation.relowner <> ledger_owner
        ) OR EXISTS (
            SELECT FROM pg_catalog.pg_proc AS routine
            WHERE routine.oid IN ('iori_route.snapshot_profile(jsonb,text)'::regprocedure,
                'iori_route.read_retired(text,jsonb,text[])'::regprocedure,
                'iori_route.capture_retired(text,jsonb,bigint,bigint,bigint,text,text,text)'::regprocedure)
              AND routine.proowner <> ledger_owner
        ) THEN
        RAISE EXCEPTION 'the route snapshot objects must belong to the ledger schema owner';
    END IF;

    FOR grant_entry IN
        WITH relations AS (
            SELECT oid, relacl FROM pg_catalog.pg_class
            WHERE oid IN ('iori_route.retired_snapshots'::regclass, 'iori_route.snapshot_access'::regclass)
        )
        SELECT 'TABLE' AS object_type, relation.oid::regclass::text AS object_name,
            '' AS columns, acl.grantee
        FROM relations AS relation CROSS JOIN LATERAL pg_catalog.aclexplode(relation.relacl) AS acl
        WHERE acl.grantee <> ledger_owner
        UNION
        SELECT 'TABLE', relation.oid::regclass::text, pg_catalog.format(' (%I)', col.attname), acl.grantee
        FROM relations AS relation JOIN pg_catalog.pg_attribute AS col ON col.attrelid = relation.oid
        CROSS JOIN LATERAL pg_catalog.aclexplode(col.attacl) AS acl
        WHERE col.attnum > 0 AND NOT col.attisdropped AND acl.grantee <> ledger_owner
        UNION
        SELECT 'FUNCTION', routine.oid::regprocedure::text, '', acl.grantee
        FROM pg_catalog.pg_proc AS routine CROSS JOIN LATERAL pg_catalog.aclexplode(routine.proacl) AS acl
        WHERE routine.oid IN ('iori_route.snapshot_profile(jsonb,text)'::regprocedure,
            'iori_route.read_retired(text,jsonb,text[])'::regprocedure,
            'iori_route.capture_retired(text,jsonb,bigint,bigint,bigint,text,text,text)'::regprocedure)
          AND acl.grantee <> ledger_owner
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL%s ON %s %s FROM %s CASCADE', grant_entry.columns,
            grant_entry.object_type, grant_entry.object_name,
            CASE WHEN grant_entry.grantee = 0 THEN 'PUBLIC'
                ELSE pg_catalog.format('%I', pg_catalog.pg_get_userbyid(grant_entry.grantee)) END);
    END LOOP;
END
$snapshot_acl$;

REVOKE ALL (scope_key, target_key, scope, generation, revision, targets_digest, controller_id, opened,
    barrier_digest, edge_version, pool, removed_at_revision, withdrawn_fence_revision, closed_at) ON iori_route.routes
    FROM iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL (closed_at) ON iori_route.routes FROM PUBLIC, iori_route_runtime CASCADE;
REVOKE ALL (scope_key, command_id, intent_digest, edge_version) ON iori_route.commands
    FROM iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL (scope_key, request_id, backend, dispatch, completed, http_outcome) ON iori_route.requests
    FROM iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;

GRANT USAGE ON SCHEMA iori_route TO iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector;
GRANT SELECT, INSERT ON iori_route.routes, iori_route.commands, iori_route.requests
    TO iori_route_runtime;
GRANT UPDATE (generation, revision, targets_digest, controller_id, opened, barrier_digest, edge_version, pool,
    removed_at_revision, withdrawn_fence_revision, closed_at)
    ON iori_route.routes TO iori_route_runtime;
GRANT UPDATE (completed, http_outcome) ON iori_route.requests TO iori_route_runtime;
GRANT EXECUTE ON FUNCTION iori_route.snapshot_profile(jsonb, text)
    TO iori_route_snapshot_reader, iori_route_snapshot_collector;
GRANT EXECUTE ON FUNCTION iori_route.read_retired(text, jsonb, text[]) TO iori_route_snapshot_reader;
GRANT EXECUTE ON FUNCTION iori_route.capture_retired(text, jsonb, bigint, bigint, bigint, text, text, text)
    TO iori_route_snapshot_collector;

COMMIT;
