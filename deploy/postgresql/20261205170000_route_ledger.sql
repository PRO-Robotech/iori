-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the database and ledger schema owner in a dedicated UTF-8 database.
-- Provision the restricted NOLOGIN groups and their separate inheriting logins
-- first. Provision iori_route_active_reader and iori_route_active_collector
-- together to enable active snapshots. Grant EXECUTE on pg_catalog.pg_control_system()
-- to each group for WAL sampling and bind each observer login in snapshot_access.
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

    IF EXISTS (SELECT FROM pg_catalog.pg_roles
        WHERE rolname IN ('iori_route_active_reader', 'iori_route_active_collector')) THEN
        FOREACH group_name IN ARRAY ARRAY['iori_route_active_reader', 'iori_route_active_collector'] LOOP
            IF NOT EXISTS (
                SELECT FROM pg_catalog.pg_roles
                WHERE rolname = group_name
                  AND NOT (rolcanlogin OR rolsuper OR rolbypassrls
                           OR rolcreaterole OR rolcreatedb OR rolreplication)
            ) THEN
                RAISE EXCEPTION 'a restricted % group is required', group_name;
            END IF;
        END LOOP;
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

ALTER TABLE iori_route.commands ADD COLUMN IF NOT EXISTS workload_provenance jsonb
    CONSTRAINT commands_workload_provenance CHECK (workload_provenance IS NULL OR (
        jsonb_typeof(workload_provenance) = 'object'
        AND CASE WHEN jsonb_typeof(workload_provenance->'Instances') = 'array'
            THEN jsonb_array_length(workload_provenance->'Instances') BETWEEN 1 AND 50 ELSE false END
    ));

-- An expired, unapplied attempt occupies the original command key without
-- creating an edge version. Version-based readers only see applied receipts.
-- Keeping that key blocks delayed writers, including
-- processes that predate this outcome and only understand applied receipts.
ALTER TABLE iori_route.commands
    ADD COLUMN IF NOT EXISTS expired_unapplied_at timestamptz,
    ALTER COLUMN edge_version DROP NOT NULL;

DO $command_outcome$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_route.commands'::regclass AND conname = 'commands_outcome') THEN
        ALTER TABLE iori_route.commands ADD CONSTRAINT commands_outcome CHECK (
            (edge_version IS NOT NULL AND expired_unapplied_at IS NULL)
            OR (edge_version IS NULL AND workload_provenance IS NULL
                AND expired_unapplied_at IS NOT NULL AND pg_catalog.isfinite(expired_unapplied_at))
        );
    END IF;
END
$command_outcome$;

ALTER TABLE iori_route.routes ADD COLUMN IF NOT EXISTS pool_command_id text COLLATE "C";
ALTER TABLE iori_route.requests ADD COLUMN IF NOT EXISTS pool_command_id text COLLATE "C";

DO $pool_links$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_route.routes'::regclass AND conname = 'routes_pool_command') THEN
        ALTER TABLE iori_route.routes ADD CONSTRAINT routes_pool_command
            FOREIGN KEY (scope_key, pool_command_id) REFERENCES iori_route.commands (scope_key, command_id);
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_route.requests'::regclass AND conname = 'requests_pool_command') THEN
        ALTER TABLE iori_route.requests ADD CONSTRAINT requests_pool_command
            FOREIGN KEY (scope_key, pool_command_id) REFERENCES iori_route.commands (scope_key, command_id);
    END IF;
END
$pool_links$;

CREATE INDEX IF NOT EXISTS commands_scope_edge_version ON iori_route.commands (scope_key, edge_version);

CREATE TABLE IF NOT EXISTS iori_route.rollout_slots (
    scope_key text COLLATE "C" NOT NULL CONSTRAINT rollout_slots_scope_fk REFERENCES iori_route.routes (scope_key),
    target_id text COLLATE "C" NOT NULL CHECK (target_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    position smallint NOT NULL CHECK (position IN (1, 2)),
    cluster_id text COLLATE "C" NOT NULL CHECK (cluster_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    namespace_uid text COLLATE "C" NOT NULL CHECK (namespace_uid ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    deployment_uid text COLLATE "C" NOT NULL CHECK (deployment_uid ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    epoch bigint NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    edit jsonb CHECK (pg_catalog.jsonb_typeof(edit) = 'object'),
    result text COLLATE "C" CONSTRAINT rollout_slots_result_values CHECK (result IN ('applied', 'deactivated', 'stopped')),
    settled_at timestamptz CHECK (settled_at >= '1970-01-01 00:00:01+00'::timestamptz
        AND settled_at < '10000-01-01 00:00:00+00'::timestamptz),
    CONSTRAINT rollout_slots_pkey PRIMARY KEY (scope_key, target_id),
    CONSTRAINT rollout_slots_position_key UNIQUE (scope_key, position),
    CONSTRAINT rollout_slots_deployment_key UNIQUE (cluster_id, namespace_uid, deployment_uid),
    CONSTRAINT rollout_slots_scope_uid_key UNIQUE (scope_key, deployment_uid),
    CONSTRAINT rollout_slots_edit_state CHECK ((epoch = 0) = (edit IS NULL)
        AND (result IS NULL) = (settled_at IS NULL) AND (edit IS NOT NULL OR result IS NULL))
);

DO $rollout_slot_results$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_route.rollout_slots'::regclass AND conname = 'rollout_slots_result_values') THEN
        ALTER TABLE iori_route.rollout_slots ADD CONSTRAINT rollout_slots_result_values
            CHECK (result IN ('applied', 'deactivated', 'stopped'));
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_route.rollout_slots'::regclass AND conname = 'rollout_slots_result_check') THEN
        ALTER TABLE iori_route.rollout_slots DROP CONSTRAINT rollout_slots_result_check;
    END IF;
END
$rollout_slot_results$;

CREATE TABLE IF NOT EXISTS iori_route.retired_snapshots (
    scope_key text COLLATE "C" NOT NULL REFERENCES iori_route.routes (scope_key),
    snapshot_id text COLLATE "C" NOT NULL CHECK (snapshot_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    PRIMARY KEY (scope_key, snapshot_id)
);

CREATE TABLE IF NOT EXISTS iori_route.active_starts (
    scope_key text COLLATE "C" NOT NULL REFERENCES iori_route.routes (scope_key),
    snapshot_id text COLLATE "C" NOT NULL CHECK (snapshot_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    query_scope jsonb NOT NULL CHECK (jsonb_typeof(query_scope) = 'object'),
    endpoint text COLLATE "C" NOT NULL,
    edge_version bigint NOT NULL CHECK (edge_version > 0),
    closed_at timestamptz NOT NULL,
    barrier_digest text COLLATE "C" NOT NULL CHECK (barrier_digest ~ '^sha256:[0-9a-f]{64}$'),
    wal_approval_digest text COLLATE "C" NOT NULL CHECK (wal_approval_digest ~ '^sha256:[0-9a-f]{64}$'),
    valid_from timestamptz NOT NULL CHECK (valid_from >= closed_at),
    PRIMARY KEY (scope_key, snapshot_id)
);

CREATE TABLE IF NOT EXISTS iori_route.active_snapshots (
    scope_key text COLLATE "C" NOT NULL REFERENCES iori_route.routes (scope_key),
    snapshot_id text COLLATE "C" NOT NULL CHECK (snapshot_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    probe_request_id text COLLATE "C" NOT NULL,
    closed_at timestamptz NOT NULL,
    barrier_digest text COLLATE "C" NOT NULL CHECK (barrier_digest ~ '^sha256:[0-9a-f]{64}$'),
    snapshot jsonb NOT NULL CHECK ((jsonb_typeof(snapshot) = 'object'
        AND snapshot->>'SnapshotID' = snapshot_id AND snapshot #>> '{Probe,Claim,RequestID}' = probe_request_id) IS TRUE),
    PRIMARY KEY (scope_key, snapshot_id),
    UNIQUE (scope_key, probe_request_id),
    FOREIGN KEY (scope_key, probe_request_id) REFERENCES iori_route.requests (scope_key, request_id)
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

CREATE OR REPLACE FUNCTION iori_route.clear_legacy_pool_provenance()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $clear_legacy_pool_provenance$
BEGIN
    IF NEW.pool_command_id IS NOT DISTINCT FROM OLD.pool_command_id THEN
        NEW.pool_command_id := NULL;
    END IF;
    IF NEW.pool <> '[]'::jsonb THEN
        IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'route pool publication requires read committed isolation' USING ERRCODE = 'check_violation';
        END IF;
        -- Registration takes this lock exclusively after locking its route row.
        -- A fresh snapshot after the shared lock sees any preceding registration.
        PERFORM pg_catalog.pg_advisory_xact_lock_shared(20261205170001::bigint);
    END IF;
    IF NOT EXISTS (
        SELECT FROM ONLY iori_route.rollout_slots AS enrolled WHERE enrolled.scope_key = NEW.scope_key
    ) THEN
        IF NEW.pool <> '[]'::jsonb AND EXISTS (SELECT FROM ONLY iori_route.rollout_slots) THEN
            RAISE EXCEPTION 'nonempty route publication requires registration in this rollout ledger' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT OLD.opened OR NEW.opened IS DISTINCT FROM OLD.opened
        OR (NEW.generation, NEW.revision, NEW.targets_digest, NEW.controller_id, NEW.barrier_digest) IS DISTINCT FROM
            (OLD.generation, OLD.revision, OLD.targets_digest, OLD.controller_id, OLD.barrier_digest)
        OR NEW.edge_version::numeric IS DISTINCT FROM OLD.edge_version::numeric + 1 THEN
        RAISE EXCEPTION 'route pool changes require the current open fence and next edge version' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.pool = '[]'::jsonb THEN
        IF (NEW.pool_command_id IS NULL AND NEW.withdrawn_fence_revision = NEW.revision
            AND NEW.removed_at_revision BETWEEN 2 AND NEW.revision) IS NOT TRUE THEN
            RAISE EXCEPTION 'a rollout route requires an exact withdrawal to empty the pool' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT EXISTS (
        SELECT FROM ONLY iori_route.commands AS publication
        JOIN ONLY iori_route.rollout_slots AS slot ON slot.scope_key = publication.scope_key
            AND slot.deployment_uid = publication.workload_provenance->>'WorkloadUID'
        WHERE publication.scope_key = NEW.scope_key AND publication.command_id = NEW.pool_command_id
            AND publication.edge_version = NEW.edge_version AND slot.result = 'applied'
            AND slot.edit #> '{Fence,Generation}' = pg_catalog.to_jsonb(NEW.generation)
            AND slot.edit #> '{Fence,Revision}' = pg_catalog.to_jsonb(NEW.revision)
            AND slot.edit #> '{Fence,TargetsDigest}' = pg_catalog.to_jsonb(NEW.targets_digest)
            AND slot.edit #> '{Fence,ControllerID}' = pg_catalog.to_jsonb(NEW.controller_id)
            AND pg_catalog.jsonb_typeof(publication.workload_provenance->'WorkloadUID') = 'string'
            AND CASE WHEN pg_catalog.jsonb_typeof(publication.workload_provenance->'SlotEpoch') = 'number'
                AND (publication.workload_provenance->>'SlotEpoch') COLLATE "C" ~ '^[1-9][0-9]{0,18}$'
                THEN (publication.workload_provenance->>'SlotEpoch')::numeric = slot.epoch ELSE false END
            AND CASE WHEN (publication.workload_provenance->>'ValidFrom') COLLATE "C" ~
                    '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
                AND pg_catalog.pg_input_is_valid(publication.workload_provenance->>'ValidFrom', 'timestamptz')
                THEN (publication.workload_provenance->>'ValidFrom')::timestamptz > slot.settled_at ELSE false END
            AND pg_catalog.jsonb_array_length(publication.workload_provenance->'Instances') = pg_catalog.jsonb_array_length(NEW.pool)
            AND NOT EXISTS (
                SELECT FROM pg_catalog.jsonb_array_elements(NEW.pool) AS backend(value)
                WHERE backend.value->>'ClusterID' IS DISTINCT FROM slot.cluster_id
                    OR backend.value->>'NamespaceUID' IS DISTINCT FROM slot.namespace_uid
                    OR (SELECT pg_catalog.count(*) FROM pg_catalog.jsonb_array_elements(publication.workload_provenance->'Instances') AS instance(value)
                        WHERE instance.value->'Backend' = backend.value) <> 1
            )
    ) THEN
        RAISE EXCEPTION 'route pool requires provenance from the settled rollout slot' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$clear_legacy_pool_provenance$;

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

CREATE OR REPLACE FUNCTION iori_route.active_profile(p_scope jsonb, p_controller_id text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $active_profile$
    SELECT EXISTS (
        SELECT FROM ONLY iori_route.snapshot_access AS binding
        JOIN pg_catalog.pg_roles AS login ON login.oid = binding.login_oid
        JOIN pg_catalog.pg_roles AS profile ON profile.rolname = CASE WHEN p_controller_id IS NULL
            THEN 'iori_route_active_reader'::name ELSE 'iori_route_active_collector'::name END
        WHERE login.rolname = session_user AND login.rolcanlogin
          AND binding.scope = p_scope AND binding.controller_id IS NOT DISTINCT FROM p_controller_id
          AND NOT (profile.rolcanlogin OR profile.rolsuper OR profile.rolbypassrls
                   OR profile.rolcreaterole OR profile.rolcreatedb OR profile.rolreplication)
          AND pg_catalog.pg_has_role(login.oid, profile.oid, 'USAGE')
    );
$active_profile$;

CREATE OR REPLACE FUNCTION iori_route.lock_active_route(
    p_scope_key text, p_scope jsonb, p_generation bigint, p_revision bigint, p_targets_digest text,
    p_component_id text, p_snapshot_id text, p_controller_id text, p_endpoint text
)
RETURNS iori_route.routes
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, pg_temp
AS $lock_active_route$
DECLARE
    current_route iori_route.routes%ROWTYPE;
BEGIN
    IF p_controller_id IS NULL OR NOT iori_route.active_profile(p_scope, p_controller_id) THEN
        RAISE EXCEPTION 'active route snapshot scope denied' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (p_scope_key COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND p_generation > 0 AND p_revision > 0
        AND p_targets_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND p_component_id COLLATE "C" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
        AND p_snapshot_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        AND pg_catalog.octet_length(p_endpoint) BETWEEN 9 AND 512
        AND p_endpoint COLLATE "C" ~ '^https://[^/?#[:space:]@]+(/[^?#[:space:]]*)?$'
        AND pg_catalog.current_setting('transaction_isolation') = 'read committed') IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid active route snapshot selector' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT route.* INTO current_route
    FROM ONLY iori_route.routes AS route
    WHERE route.scope_key = p_scope_key AND route.scope = p_scope
      AND route.generation = p_generation AND route.revision = p_revision
      AND route.targets_digest = p_targets_digest AND route.controller_id = p_controller_id
      AND route.opened AND route.barrier_digest IS NOT NULL AND route.removed_at_revision IS NULL
      AND route.closed_at >= '1970-01-01 00:00:01+00'::timestamptz
    FOR UPDATE;

    IF NOT iori_route.active_profile(p_scope, p_controller_id) THEN
        RAISE EXCEPTION 'active route snapshot scope denied' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN current_route;
END
$lock_active_route$;

CREATE OR REPLACE FUNCTION iori_route.read_active(p_scope_key text, p_scope jsonb, p_snapshot_ids text[])
RETURNS TABLE (snapshot_id text, snapshot jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $read_active$
BEGIN
    IF NOT iori_route.active_profile(p_scope, NULL::text) THEN
        RAISE EXCEPTION 'active route snapshot scope denied' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (p_scope_key COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
        AND pg_catalog.cardinality(p_snapshot_ids) BETWEEN 1 AND 256
        AND pg_catalog.array_ndims(p_snapshot_ids) = 1) IS NOT TRUE
        OR EXISTS (
            SELECT FROM pg_catalog.unnest(p_snapshot_ids) AS ids(id)
            WHERE (ids.id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$') IS NOT TRUE
        ) THEN
        RAISE EXCEPTION 'invalid active route snapshot selector' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    FOR snapshot_id, snapshot IN
        SELECT saved.snapshot_id, saved.snapshot
        FROM ONLY iori_route.active_snapshots AS saved
        JOIN ONLY iori_route.routes AS route USING (scope_key)
        WHERE saved.scope_key = p_scope_key AND route.scope = p_scope AND saved.snapshot_id = ANY (p_snapshot_ids)
    LOOP
        IF snapshot->'Query'->'Scope' IS DISTINCT FROM p_scope
            OR snapshot->'SnapshotID' IS DISTINCT FROM pg_catalog.to_jsonb(snapshot_id) THEN
            RAISE EXCEPTION 'invalid stored active route snapshot' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEXT;
    END LOOP;
END
$read_active$;

CREATE OR REPLACE FUNCTION iori_route.begin_active(
    p_scope_key text, p_scope jsonb, p_generation bigint, p_revision bigint, p_targets_digest text,
    p_component_id text, p_snapshot_id text, p_controller_id text, p_endpoint text, p_wal_approval_digest text
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $begin_active$
DECLARE
    current_route iori_route.routes%ROWTYPE;
    saved iori_route.active_snapshots%ROWTYPE;
    started iori_route.active_starts%ROWTYPE;
    query_scope jsonb;
    sampled_at timestamptz;
    valid_from timestamptz;
BEGIN
    current_route := iori_route.lock_active_route(p_scope_key, p_scope, p_generation, p_revision, p_targets_digest,
        p_component_id, p_snapshot_id, p_controller_id, p_endpoint);
    IF (p_wal_approval_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$') IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid active route WAL approval' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF current_route.scope_key IS NULL THEN
        RETURN NULL;
    END IF;

    query_scope := pg_catalog.jsonb_build_object('Scope', p_scope, 'Generation', p_generation, 'Revision', p_revision,
        'TargetsDigest', p_targets_digest, 'ComponentID', p_component_id);

    SELECT existing.* INTO saved
    FROM ONLY iori_route.active_snapshots AS existing
    WHERE existing.scope_key = p_scope_key AND existing.snapshot_id = p_snapshot_id;
    IF FOUND THEN
        IF saved.snapshot->'Query' IS DISTINCT FROM query_scope
            OR saved.snapshot->>'Endpoint' IS DISTINCT FROM p_endpoint THEN
            RAISE EXCEPTION 'active route snapshot ID refers to a different report' USING ERRCODE = 'unique_violation';
        END IF;
        IF saved.closed_at IS DISTINCT FROM current_route.closed_at
            OR saved.barrier_digest IS DISTINCT FROM current_route.barrier_digest THEN
            RETURN NULL;
        END IF;
        RETURN pg_catalog.jsonb_build_object('EdgeVersion', saved.snapshot->'EdgeVersion',
            'ValidFrom', saved.snapshot->'ValidFrom', 'Snapshot', saved.snapshot);
    END IF;

    -- A newer pool command installed by a legacy writer may leave the
    -- provenance column unchanged. A drain-only edge update has no command.
    PERFORM FROM ONLY iori_route.commands AS publication
    WHERE publication.scope_key = p_scope_key AND publication.command_id = current_route.pool_command_id
      AND publication.edge_version <= current_route.edge_version AND current_route.pool <> '[]'::jsonb
      AND (publication.workload_provenance->>'ComponentID') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
      AND pg_catalog.jsonb_array_length(publication.workload_provenance->'Instances')
          = pg_catalog.jsonb_array_length(current_route.pool)
      AND NOT EXISTS (SELECT FROM ONLY iori_route.commands AS newer
          WHERE newer.scope_key = p_scope_key AND newer.edge_version >= publication.edge_version
            AND newer.command_id <> publication.command_id);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'active route pool provenance unavailable' USING ERRCODE = 'check_violation';
    END IF;

    sampled_at := pg_catalog.clock_timestamp();
    IF sampled_at < current_route.closed_at OR sampled_at >= '10000-01-01 00:00:00+00'::timestamptz THEN
        RAISE EXCEPTION 'invalid active route snapshot start time' USING ERRCODE = 'check_violation';
    END IF;

    SELECT existing.* INTO started
    FROM ONLY iori_route.active_starts AS existing
    WHERE existing.scope_key = p_scope_key AND existing.snapshot_id = p_snapshot_id;
    IF FOUND AND started.valid_from > sampled_at - interval '15 seconds' THEN
        IF started.query_scope IS DISTINCT FROM query_scope OR started.endpoint IS DISTINCT FROM p_endpoint THEN
            RAISE EXCEPTION 'active route snapshot ID refers to a different attempt' USING ERRCODE = 'unique_violation';
        END IF;
        IF started.valid_from > sampled_at THEN
            RETURN NULL;
        END IF;
        IF (started.edge_version, started.closed_at, started.barrier_digest, started.wal_approval_digest) =
            (current_route.edge_version, current_route.closed_at, current_route.barrier_digest, p_wal_approval_digest) THEN
            valid_from := started.valid_from;
        ELSIF started.valid_from = sampled_at THEN
            RETURN NULL;
        END IF;
    END IF;

    IF valid_from IS NULL THEN
        DELETE FROM ONLY iori_route.active_starts AS existing
        WHERE existing.scope_key = p_scope_key
          AND (existing.valid_from <= sampled_at - interval '15 seconds' OR existing.snapshot_id = p_snapshot_id);
        IF (SELECT pg_catalog.count(*) FROM ONLY iori_route.active_starts AS pending
            WHERE pending.scope_key = p_scope_key) >= 256 THEN
            RAISE EXCEPTION 'active route snapshot starts exhausted' USING ERRCODE = 'check_violation';
        END IF;
        INSERT INTO iori_route.active_starts (scope_key, snapshot_id, query_scope, endpoint, edge_version,
            closed_at, barrier_digest, wal_approval_digest, valid_from)
        VALUES (p_scope_key, p_snapshot_id, query_scope, p_endpoint, current_route.edge_version,
            current_route.closed_at, current_route.barrier_digest, p_wal_approval_digest, sampled_at)
        RETURNING active_starts.valid_from INTO valid_from;
        IF NOT FOUND OR valid_from IS DISTINCT FROM sampled_at THEN
            RAISE EXCEPTION 'active route snapshot start was not persisted unchanged' USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    RETURN pg_catalog.jsonb_build_object('EdgeVersion', current_route.edge_version,
        'ValidFrom', pg_catalog.to_char(valid_from, 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'Snapshot', NULL);
END
$begin_active$;

CREATE OR REPLACE FUNCTION iori_route.capture_active(
    p_scope_key text, p_scope jsonb, p_generation bigint, p_revision bigint, p_targets_digest text,
    p_component_id text, p_snapshot_id text, p_controller_id text, p_endpoint text,
    p_edge_version bigint, p_valid_from timestamptz, p_probe_request_id text, p_probe_status integer,
    p_wal_approval_digest text, p_probe_nonce text, p_probe_path text
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $capture_active$
DECLARE
    current_route iori_route.routes%ROWTYPE;
    saved iori_route.active_snapshots%ROWTYPE;
    started iori_route.active_starts%ROWTYPE;
    probe iori_route.requests%ROWTYPE;
    query_scope jsonb;
    interval_start text;
    probe_started_at timestamptz;
    probe_completed_at timestamptz;
    destinations jsonb;
    valid_destinations boolean;
    measured_at timestamptz;
    stored_snapshot jsonb;
    persisted_snapshot jsonb;
    opaque_id constant text := '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$';
    digest constant text := '^sha256:[0-9a-f]{64}$';
    positive_integer constant text := '^[1-9][0-9]{0,18}$';
    utc_stamp constant text := '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$';
BEGIN
    current_route := iori_route.lock_active_route(p_scope_key, p_scope, p_generation, p_revision, p_targets_digest,
        p_component_id, p_snapshot_id, p_controller_id, p_endpoint);
    IF (p_edge_version > 0 AND p_probe_request_id COLLATE "C" ~ opaque_id AND p_probe_status BETWEEN 200 AND 299
        AND p_wal_approval_digest COLLATE "C" ~ digest
        AND p_probe_nonce COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND pg_catalog.octet_length(p_probe_path) BETWEEN 1 AND 512 AND p_probe_path COLLATE "C" ~ '^/[^?#[:space:]]*$'
        AND p_valid_from >= '1970-01-01 00:00:01+00'::timestamptz
        AND p_valid_from < '10000-01-01 00:00:00+00'::timestamptz) IS NOT TRUE THEN
        RAISE EXCEPTION 'invalid active route probe selector' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF current_route.scope_key IS NULL THEN
        RETURN NULL;
    END IF;

    query_scope := pg_catalog.jsonb_build_object('Scope', p_scope, 'Generation', p_generation, 'Revision', p_revision,
        'TargetsDigest', p_targets_digest, 'ComponentID', p_component_id);
    interval_start := pg_catalog.to_char(p_valid_from, 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');

    SELECT existing.* INTO saved
    FROM ONLY iori_route.active_snapshots AS existing
    WHERE existing.scope_key = p_scope_key AND existing.snapshot_id = p_snapshot_id;
    IF FOUND THEN
        IF saved.snapshot->'Query' IS DISTINCT FROM query_scope OR saved.snapshot->>'Endpoint' IS DISTINCT FROM p_endpoint THEN
            RAISE EXCEPTION 'active route snapshot ID refers to a different report' USING ERRCODE = 'unique_violation';
        END IF;
        IF saved.closed_at IS DISTINCT FROM current_route.closed_at
            OR saved.barrier_digest IS DISTINCT FROM current_route.barrier_digest
            OR saved.snapshot->'EdgeVersion' IS DISTINCT FROM pg_catalog.to_jsonb(p_edge_version)
            OR saved.snapshot->>'ValidFrom' IS DISTINCT FROM interval_start THEN
            RETURN NULL;
        END IF;
        RETURN saved.snapshot;
    END IF;

    SELECT existing.* INTO started
    FROM ONLY iori_route.active_starts AS existing
    WHERE existing.scope_key = p_scope_key AND existing.snapshot_id = p_snapshot_id;
    IF NOT FOUND OR current_route.edge_version <> p_edge_version
        OR (started.edge_version, started.closed_at, started.barrier_digest, started.valid_from, started.wal_approval_digest)
           IS DISTINCT FROM (p_edge_version, current_route.closed_at, current_route.barrier_digest, p_valid_from, p_wal_approval_digest)
        OR pg_catalog.clock_timestamp() >= p_valid_from + interval '15 seconds' THEN
        RETURN NULL;
    END IF;
    IF started.query_scope IS DISTINCT FROM query_scope OR started.endpoint IS DISTINCT FROM p_endpoint THEN
        RAISE EXCEPTION 'active route snapshot ID refers to a different attempt' USING ERRCODE = 'unique_violation';
    END IF;

    -- Read the request and destination records in fresh READ COMMITTED
    -- statements after the lock, including writes by the previous lock holder.
    SELECT request.* INTO probe
    FROM ONLY iori_route.requests AS request
    WHERE request.scope_key = p_scope_key AND request.request_id = p_probe_request_id;
    IF NOT FOUND OR (probe.completed AND probe.pool_command_id = current_route.pool_command_id
        AND current_route.pool @> pg_catalog.jsonb_build_array(probe.backend)
        AND probe.dispatch = pg_catalog.jsonb_build_object('Scope', p_scope, 'EdgeVersion', p_edge_version,
            'Fence', pg_catalog.jsonb_build_object('Generation', p_generation, 'Revision', p_revision,
                'TargetsDigest', p_targets_digest, 'ControllerID', p_controller_id),
            'RequestID', p_probe_request_id, 'Backend', probe.backend)
        AND probe.http_outcome->>'Status' = p_probe_status::text
        AND pg_catalog.jsonb_typeof(probe.http_outcome->'Status') = 'number'
        AND probe.http_outcome->>'ProbeNonce' = p_probe_nonce AND probe.http_outcome->>'ProbePath' = p_probe_path
        AND (probe.http_outcome->>'StartedAt') COLLATE "C" ~ utc_stamp
        AND (probe.http_outcome->>'CompletedAt') COLLATE "C" ~ utc_stamp
        AND (probe.http_outcome->>'SandboxID') COLLATE "C" ~ '^[0-9a-f]{64}$'
        AND (probe.http_outcome->>'ContainerID') COLLATE "C" ~ '^[0-9a-f]{64}$') IS NOT TRUE THEN
        RAISE EXCEPTION 'active route HTTP probe unavailable' USING ERRCODE = 'check_violation';
    END IF;
    probe_started_at := (probe.http_outcome->>'StartedAt')::timestamptz;
    probe_completed_at := (probe.http_outcome->>'CompletedAt')::timestamptz;
    IF probe_started_at < p_valid_from OR probe_completed_at < probe_started_at THEN
        RAISE EXCEPTION 'active route HTTP probe outside measurement interval' USING ERRCODE = 'check_violation';
    END IF;

    WITH pending AS (
        SELECT request.backend, request.pool_command_id,
            CASE WHEN pg_catalog.jsonb_typeof(request.dispatch->'EdgeVersion') = 'number'
                  AND (request.dispatch->>'EdgeVersion') COLLATE "C" ~ positive_integer
                  AND request.dispatch->'Scope' = p_scope
                THEN (request.dispatch->>'EdgeVersion')::numeric END AS dispatch_version
        FROM ONLY iori_route.requests AS request
        WHERE request.scope_key = p_scope_key AND NOT request.completed
    ), sources AS (
        SELECT backend.value AS backend, current_route.pool_command_id AS command_id, true AS accepting, 0::bigint AS in_flight,
            p_edge_version::numeric AS first_edge_version, p_edge_version::numeric AS last_edge_version, true AS valid_dispatch
        FROM pg_catalog.jsonb_array_elements(current_route.pool) AS backend
        UNION ALL
        SELECT pending.backend, pending.pool_command_id, false, pg_catalog.count(*),
            pg_catalog.min(pending.dispatch_version), pg_catalog.max(pending.dispatch_version),
            pg_catalog.count(pending.dispatch_version) = pg_catalog.count(*)
        FROM pending
        GROUP BY pending.backend, pending.pool_command_id
    ), facts AS (
        SELECT source.*, publication.workload_provenance->>'TargetID' AS target_id,
            publication.workload_provenance->>'ComponentID' AS component_id, evidence.instance,
            (source.valid_dispatch AND source.last_edge_version <= p_edge_version
             AND publication.edge_version <= source.first_edge_version
             AND (publication.workload_provenance->>'TargetID') COLLATE "C" ~ opaque_id
             AND (publication.workload_provenance->>'ComponentID') COLLATE "C" ~ opaque_id
             AND (publication.workload_provenance->>'SnapshotID') COLLATE "C" ~ opaque_id
             AND CASE WHEN (publication.workload_provenance->>'ObservedAt') COLLATE "C" ~ utc_stamp
                   THEN (publication.workload_provenance->>'ObservedAt')::timestamptz <= p_valid_from
                   ELSE false END
             AND (NOT source.accepting OR pg_catalog.jsonb_array_length(publication.workload_provenance->'Instances') =
                   pg_catalog.jsonb_array_length(current_route.pool))
             AND NOT EXISTS (
                 SELECT FROM ONLY iori_route.commands AS other
                 WHERE other.scope_key = p_scope_key AND other.command_id <> source.command_id
                   AND other.edge_version >= publication.edge_version
                   AND (source.accepting OR other.edge_version <= source.last_edge_version)
             )
             AND evidence.matches = 1
             AND source.backend = pg_catalog.jsonb_build_object('ClusterID', source.backend->>'ClusterID',
                   'NamespaceUID', source.backend->>'NamespaceUID', 'PodUID', source.backend->>'PodUID')
             AND (source.backend->>'ClusterID') COLLATE "C" ~ opaque_id
             AND (source.backend->>'NamespaceUID') COLLATE "C" ~ opaque_id
             AND (source.backend->>'PodUID') COLLATE "C" ~ opaque_id
             AND (evidence.instance->>'ImageDigest') COLLATE "C" ~ digest
             AND (evidence.instance->>'RuntimeImageDigest') COLLATE "C" ~ digest
             AND (evidence.instance->>'AppliedFingerprint') COLLATE "C" ~ digest
             AND CASE WHEN pg_catalog.jsonb_typeof(evidence.instance->'Generation') = 'number'
                       AND (evidence.instance->>'Generation') COLLATE "C" ~ positive_integer
                       AND pg_catalog.jsonb_typeof(evidence.instance->'Revision') = 'number'
                       AND (evidence.instance->>'Revision') COLLATE "C" ~ positive_integer
                   THEN (evidence.instance->>'Generation')::numeric <= p_generation
                    AND (evidence.instance->>'Revision')::numeric <= p_revision
                    AND ((evidence.instance->>'Revision')::numeric < p_revision
                         OR publication.workload_provenance->>'ComponentID' = p_component_id)
                   ELSE false END) IS TRUE AS valid
        FROM sources AS source
        LEFT JOIN ONLY iori_route.commands AS publication
            ON publication.scope_key = p_scope_key AND publication.command_id = source.command_id
        LEFT JOIN LATERAL (
            SELECT pg_catalog.count(*) AS matches, pg_catalog.min(item.value::text)::jsonb AS instance
            FROM pg_catalog.jsonb_array_elements(publication.workload_provenance->'Instances') AS item
            WHERE item.value->'Backend' = source.backend
        ) AS evidence ON true
    ), per_backend AS (
        SELECT backend, pg_catalog.bool_or(accepting) AS accepting, pg_catalog.sum(in_flight) AS in_flight,
            pg_catalog.min(instance::text)::jsonb AS instance,
            (pg_catalog.count(*) FILTER (WHERE accepting) <= 1 AND pg_catalog.bool_and(valid)
             AND pg_catalog.count(DISTINCT pg_catalog.jsonb_build_array(target_id, component_id, instance)) = 1) AS valid
        FROM facts GROUP BY backend LIMIT 101
    )
    SELECT (pg_catalog.count(*) BETWEEN 1 AND 100 AND pg_catalog.bool_and(valid)
            AND pg_catalog.count(DISTINCT (backend->>'PodUID') COLLATE "C") = pg_catalog.count(*)) IS TRUE,
        pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('Backend', backend, 'Accepting', accepting,
            'InFlight', in_flight, 'Instance', instance) ORDER BY (backend->>'ClusterID') COLLATE "C",
            (backend->>'NamespaceUID') COLLATE "C", (backend->>'PodUID') COLLATE "C")
    INTO valid_destinations, destinations
    FROM per_backend;
    IF NOT valid_destinations THEN
        RAISE EXCEPTION 'active route destination provenance unavailable' USING ERRCODE = 'check_violation';
    END IF;

    measured_at := pg_catalog.clock_timestamp();
    IF measured_at >= p_valid_from + interval '15 seconds' THEN
        RETURN NULL;
    END IF;
    IF probe_completed_at > measured_at THEN
        RAISE EXCEPTION 'active route HTTP probe outside measurement interval' USING ERRCODE = 'check_violation';
    END IF;

    stored_snapshot := pg_catalog.jsonb_build_object('Query', query_scope, 'SnapshotID', p_snapshot_id,
        'Endpoint', p_endpoint, 'EdgeVersion', p_edge_version, 'ValidFrom', interval_start,
        'MeasuredAt', pg_catalog.to_char(measured_at, 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'Destinations', destinations,
        'Probe', pg_catalog.jsonb_build_object('Claim', probe.dispatch, 'Outcome', probe.http_outcome));

    INSERT INTO iori_route.active_snapshots (scope_key, snapshot_id, probe_request_id, closed_at, barrier_digest, snapshot)
    VALUES (p_scope_key, p_snapshot_id, p_probe_request_id, current_route.closed_at, current_route.barrier_digest, stored_snapshot)
    RETURNING snapshot INTO persisted_snapshot;
    IF NOT FOUND OR persisted_snapshot IS DISTINCT FROM stored_snapshot THEN
        RAISE EXCEPTION 'active route snapshot was not persisted unchanged' USING ERRCODE = 'check_violation';
    END IF;

    DELETE FROM ONLY iori_route.active_starts AS pending
    WHERE pending.scope_key = p_scope_key AND pending.snapshot_id = p_snapshot_id;
    RETURN persisted_snapshot;
END
$capture_active$;

CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_route.routes
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER stamp_closed_fence BEFORE INSERT OR UPDATE ON iori_route.routes
    FOR EACH ROW EXECUTE FUNCTION iori_route.stamp_closed_fence();
CREATE OR REPLACE TRIGGER clear_legacy_pool_provenance BEFORE UPDATE OF pool, pool_command_id ON iori_route.routes
    FOR EACH ROW EXECUTE FUNCTION iori_route.clear_legacy_pool_provenance();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.commands
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_route.requests
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_route.rollout_slots
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.retired_snapshots
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.active_starts
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_route.active_snapshots
    FOR EACH ROW EXECUTE FUNCTION iori_route.require_durable_write();
CREATE OR REPLACE TRIGGER guard_request_completion BEFORE INSERT OR UPDATE ON iori_route.requests
    FOR EACH ROW EXECUTE FUNCTION iori_route.guard_request_completion();

ALTER TABLE iori_route.routes ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.routes ENABLE ALWAYS TRIGGER stamp_closed_fence;
ALTER TABLE iori_route.routes ENABLE ALWAYS TRIGGER clear_legacy_pool_provenance;
ALTER TABLE iori_route.commands ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.requests ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.rollout_slots ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.retired_snapshots ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.active_starts ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.active_snapshots ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_route.requests ENABLE ALWAYS TRIGGER guard_request_completion;

REVOKE ALL ON SCHEMA iori_route FROM PUBLIC, iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL ON iori_route.routes, iori_route.commands, iori_route.requests
    FROM PUBLIC, iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL ON FUNCTION iori_route.require_durable_write(), iori_route.guard_request_completion(), iori_route.stamp_closed_fence()
    FROM PUBLIC, iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL ON FUNCTION iori_route.clear_legacy_pool_provenance() FROM PUBLIC CASCADE;
REVOKE ALL ON FUNCTION iori_route.snapshot_profile(jsonb, text), iori_route.read_retired(text, jsonb, text[]),
    iori_route.capture_retired(text, jsonb, bigint, bigint, bigint, text, text, text) FROM PUBLIC CASCADE;
REVOKE ALL ON FUNCTION iori_route.active_profile(jsonb, text), iori_route.read_active(text, jsonb, text[]),
    iori_route.lock_active_route(text, jsonb, bigint, bigint, text, text, text, text, text),
    iori_route.begin_active(text, jsonb, bigint, bigint, text, text, text, text, text, text),
    iori_route.capture_active(text, jsonb, bigint, bigint, text, text, text, text, text, bigint, timestamptz, text, integer, text, text, text)
    FROM PUBLIC CASCADE;

-- Reapplication removes earlier grants and DBA default privileges from the
-- protected objects, including column grants which survive a table-level revoke.
DO $snapshot_acl$
DECLARE
    ledger_owner oid;
    grant_entry record;
    protected_relations oid[] := ARRAY['iori_route.retired_snapshots'::regclass, 'iori_route.snapshot_access'::regclass,
        'iori_route.active_starts'::regclass, 'iori_route.active_snapshots'::regclass, 'iori_route.rollout_slots'::regclass];
    protected_functions oid[] := ARRAY['iori_route.snapshot_profile(jsonb,text)'::regprocedure,
        'iori_route.read_retired(text,jsonb,text[])'::regprocedure,
        'iori_route.capture_retired(text,jsonb,bigint,bigint,bigint,text,text,text)'::regprocedure,
        'iori_route.active_profile(jsonb,text)'::regprocedure,
        'iori_route.read_active(text,jsonb,text[])'::regprocedure,
        'iori_route.lock_active_route(text,jsonb,bigint,bigint,text,text,text,text,text)'::regprocedure,
        'iori_route.begin_active(text,jsonb,bigint,bigint,text,text,text,text,text,text)'::regprocedure,
        'iori_route.capture_active(text,jsonb,bigint,bigint,text,text,text,text,text,bigint,timestamptz,text,integer,text,text,text)'::regprocedure,
        'iori_route.clear_legacy_pool_provenance()'::regprocedure];
BEGIN
    SELECT nspowner INTO STRICT ledger_owner FROM pg_catalog.pg_namespace WHERE nspname = 'iori_route';
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid = ledger_owner AND rolname = current_user)
        OR EXISTS (
            SELECT FROM pg_catalog.pg_class AS relation
            WHERE relation.oid = ANY (protected_relations) AND relation.relowner <> ledger_owner
        ) OR EXISTS (
            SELECT FROM pg_catalog.pg_proc AS routine
            WHERE routine.oid = ANY (protected_functions) AND routine.proowner <> ledger_owner
        ) THEN
        RAISE EXCEPTION 'the protected route objects must belong to the ledger schema owner';
    END IF;

    FOR grant_entry IN
        WITH relations AS (
            SELECT oid, relacl FROM pg_catalog.pg_class WHERE oid = ANY (protected_relations)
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
        WHERE routine.oid = ANY (protected_functions) AND acl.grantee <> ledger_owner
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL%s ON %s %s FROM %s CASCADE', grant_entry.columns,
            grant_entry.object_type, grant_entry.object_name,
            CASE WHEN grant_entry.grantee = 0 THEN 'PUBLIC'
                ELSE pg_catalog.format('%I', pg_catalog.pg_get_userbyid(grant_entry.grantee)) END);
    END LOOP;
END
$snapshot_acl$;

REVOKE ALL (scope_key, target_key, scope, generation, revision, targets_digest, controller_id, opened,
    barrier_digest, edge_version, pool, removed_at_revision, withdrawn_fence_revision, closed_at, pool_command_id) ON iori_route.routes
    FROM PUBLIC, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL (closed_at, pool_command_id) ON iori_route.routes FROM iori_route_runtime CASCADE;
REVOKE ALL (scope_key, command_id, intent_digest, edge_version, workload_provenance, expired_unapplied_at) ON iori_route.commands
    FROM PUBLIC, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;
REVOKE ALL (scope_key, request_id, backend, dispatch, completed, http_outcome, pool_command_id) ON iori_route.requests
    FROM PUBLIC, iori_route_snapshot_reader, iori_route_snapshot_collector CASCADE;

GRANT USAGE ON SCHEMA iori_route TO iori_route_runtime, iori_route_snapshot_reader, iori_route_snapshot_collector;
GRANT SELECT, INSERT ON iori_route.routes, iori_route.commands, iori_route.requests
    TO iori_route_runtime;
GRANT UPDATE (generation, revision, targets_digest, controller_id, opened, barrier_digest, edge_version, pool,
    removed_at_revision, withdrawn_fence_revision, closed_at, pool_command_id)
    ON iori_route.routes TO iori_route_runtime;
GRANT UPDATE (completed, http_outcome) ON iori_route.requests TO iori_route_runtime;
GRANT SELECT ON iori_route.rollout_slots TO iori_route_runtime;
GRANT INSERT (scope_key, target_id, position, cluster_id, namespace_uid, deployment_uid)
    ON iori_route.rollout_slots TO iori_route_runtime;
GRANT UPDATE (epoch, edit, result, settled_at) ON iori_route.rollout_slots TO iori_route_runtime;
GRANT EXECUTE ON FUNCTION iori_route.snapshot_profile(jsonb, text)
    TO iori_route_snapshot_reader, iori_route_snapshot_collector;
GRANT EXECUTE ON FUNCTION iori_route.read_retired(text, jsonb, text[]) TO iori_route_snapshot_reader;
GRANT EXECUTE ON FUNCTION iori_route.capture_retired(text, jsonb, bigint, bigint, bigint, text, text, text)
    TO iori_route_snapshot_collector;

DO $active_acl$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_route_active_reader') THEN
        REVOKE ALL ON SCHEMA iori_route FROM iori_route_active_reader, iori_route_active_collector CASCADE;
        REVOKE ALL ON iori_route.routes, iori_route.commands, iori_route.requests
            FROM iori_route_active_reader, iori_route_active_collector CASCADE;
        REVOKE ALL (scope_key, target_key, scope, generation, revision, targets_digest, controller_id, opened,
            barrier_digest, edge_version, pool, removed_at_revision, withdrawn_fence_revision, closed_at, pool_command_id)
            ON iori_route.routes FROM iori_route_active_reader, iori_route_active_collector CASCADE;
        REVOKE ALL (scope_key, command_id, intent_digest, edge_version, workload_provenance, expired_unapplied_at) ON iori_route.commands
            FROM iori_route_active_reader, iori_route_active_collector CASCADE;
        REVOKE ALL (scope_key, request_id, backend, dispatch, completed, http_outcome, pool_command_id) ON iori_route.requests
            FROM iori_route_active_reader, iori_route_active_collector CASCADE;
        REVOKE ALL ON FUNCTION iori_route.require_durable_write(), iori_route.guard_request_completion(), iori_route.stamp_closed_fence()
            FROM iori_route_active_reader, iori_route_active_collector CASCADE;

        GRANT USAGE ON SCHEMA iori_route TO iori_route_active_reader, iori_route_active_collector;
        GRANT EXECUTE ON FUNCTION iori_route.active_profile(jsonb, text) TO iori_route_active_reader, iori_route_active_collector;
        GRANT EXECUTE ON FUNCTION iori_route.read_active(text, jsonb, text[]) TO iori_route_active_reader;
        GRANT EXECUTE ON FUNCTION iori_route.begin_active(text, jsonb, bigint, bigint, text, text, text, text, text, text),
            iori_route.capture_active(text, jsonb, bigint, bigint, text, text, text, text, text, bigint, timestamptz, text, integer, text, text, text)
            TO iori_route_active_collector;
    END IF;
END
$active_acl$;

COMMIT;
