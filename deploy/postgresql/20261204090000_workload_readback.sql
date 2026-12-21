-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the workload history owner in its own database. The operator
-- provisions the iori_workload_readback_runtime group and runtime login first.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS role
        WHERE role.rolname = 'iori_workload_readback_runtime'
          AND NOT (role.rolcanlogin OR role.rolsuper OR role.rolbypassrls
                   OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_workload_readback_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_workload_readback;

CREATE TABLE IF NOT EXISTS iori_workload_readback.retention (
    version integer PRIMARY KEY CHECK (version = 1),
    minimum_ns bigint NOT NULL CHECK (minimum_ns >= 128000000000),
    pruned_before_ns numeric(21, 0) NOT NULL
);

-- 120 seconds freshness, 3 seconds intake budget, and 5 seconds clock tolerance.
INSERT INTO iori_workload_readback.retention (version, minimum_ns, pruned_before_ns)
VALUES (1, 128000000000, -62135596800000000000)
ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION iori_workload_readback.available_since_ns()
RETURNS numeric
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $cutoff$
    SELECT GREATEST(pruned_before_ns, EXTRACT(epoch FROM statement_timestamp()) * 1000000000 - minimum_ns)
    FROM iori_workload_readback.retention WHERE version = 1 AND minimum_ns >= 128000000000;
$cutoff$;

CREATE OR REPLACE FUNCTION iori_workload_readback.valid_instance_set(ids text[], key bytea)
RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $validate$
    SELECT cardinality(ids) BETWEEN 1 AND 50 AND count(id) = cardinality(ids)
        AND bool_and(id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
        AND ids = array_agg(DISTINCT id COLLATE "C" ORDER BY id COLLATE "C")
        AND key = sha256(convert_to(array_to_string(ids, ','), 'UTF8'))
    FROM unnest(ids) AS id;
$validate$;

CREATE TABLE IF NOT EXISTS iori_workload_readback.snapshots (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0),
    spec_revision bigint NOT NULL CHECK (spec_revision > 0),
    protected_targets_digest text COLLATE "C" NOT NULL CHECK (protected_targets_digest ~ '^sha256:[0-9a-f]{64}$'),
    target_id text COLLATE "C" NOT NULL CHECK (target_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    component_id text COLLATE "C" NOT NULL CHECK (component_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    instance_key bytea NOT NULL,
    instance_ids text[] COLLATE "C" NOT NULL,
    snapshot_id text COLLATE "C" NOT NULL CHECK (snapshot_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    measured_at_ns numeric(21, 0) NOT NULL CHECK (measured_at_ns <= 253402300799999999999),
    valid_from_ns numeric(21, 0) NOT NULL CHECK (valid_from_ns >= -62135596800000000000),
    valid_through_ns numeric(21, 0) NOT NULL,
    data jsonb NOT NULL CHECK (jsonb_typeof(data) = 'object' AND octet_length(data::text) <= 4 * 1024 * 1024),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id,
                 assignment_generation, spec_revision, protected_targets_digest, snapshot_id),
    CHECK (iori_workload_readback.valid_instance_set(instance_ids, instance_key)),
    CHECK (valid_from_ns <= valid_through_ns AND valid_through_ns <= measured_at_ns)
);

CREATE INDEX IF NOT EXISTS workload_snapshot_selection_idx ON iori_workload_readback.snapshots (
    installation_id, account_id, project_id, application_id, environment_id, assignment_generation,
    spec_revision, protected_targets_digest, target_id, component_id, instance_key, valid_through_ns, valid_from_ns
);

CREATE INDEX IF NOT EXISTS workload_snapshot_expiry_idx ON iori_workload_readback.snapshots (valid_through_ns);

CREATE OR REPLACE FUNCTION iori_workload_readback.admit_snapshot()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $admit$
DECLARE
    retained_since numeric := iori_workload_readback.available_since_ns();
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'workload snapshots require a durable PostgreSQL primary';
    END IF;
    -- An unavailable retention frontier cannot establish expiry.
    IF retained_since IS NULL THEN
        RAISE EXCEPTION 'workload snapshot retention unavailable' USING ERRCODE = '55000';
    END IF;
    IF NEW.valid_through_ns < retained_since THEN
        RAISE EXCEPTION 'workload snapshot expired'
            USING ERRCODE = '23514', CONSTRAINT = 'workload_snapshot_retained';
    END IF;
    IF NEW.measured_at_ns > EXTRACT(epoch FROM statement_timestamp()) * 1000000000 + 5000000000 THEN
        RAISE EXCEPTION 'workload snapshot measured too far in the future' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$admit$;

CREATE OR REPLACE TRIGGER admit_snapshot
BEFORE INSERT ON iori_workload_readback.snapshots
FOR EACH ROW EXECUTE FUNCTION iori_workload_readback.admit_snapshot();

ALTER TABLE iori_workload_readback.snapshots ENABLE ALWAYS TRIGGER admit_snapshot;

-- Keep pruning out of the listener login. The cutoff advances in the same
-- transaction as deletion, so a later clock rollback cannot reopen a point.
CREATE OR REPLACE FUNCTION iori_workload_readback.prune_expired_snapshots(max_rows integer)
RETURNS integer
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $prune$
DECLARE
    cutoff numeric;
    removed integer;
BEGIN
    IF max_rows IS NULL OR max_rows < 1 OR max_rows > 10000 THEN
        RAISE EXCEPTION 'workload snapshot prune batch must be between 1 and 10000';
    END IF;
    UPDATE iori_workload_readback.retention
    SET pruned_before_ns = GREATEST(pruned_before_ns, trunc(EXTRACT(epoch FROM statement_timestamp()) * 1000000000) - minimum_ns)
    WHERE version = 1 AND minimum_ns >= 128000000000
    RETURNING pruned_before_ns INTO STRICT cutoff;
    DELETE FROM iori_workload_readback.snapshots AS snapshot
    USING (
        SELECT ctid FROM iori_workload_readback.snapshots
        WHERE valid_through_ns < cutoff ORDER BY valid_through_ns LIMIT max_rows
    ) AS expired
    WHERE snapshot.ctid = expired.ctid;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$prune$;

REVOKE ALL ON SCHEMA iori_workload_readback FROM PUBLIC, iori_workload_readback_runtime;
REVOKE ALL ON iori_workload_readback.retention, iori_workload_readback.snapshots FROM PUBLIC, iori_workload_readback_runtime;
REVOKE ALL ON FUNCTION iori_workload_readback.available_since_ns(), iori_workload_readback.valid_instance_set(text[], bytea),
    iori_workload_readback.admit_snapshot(), iori_workload_readback.prune_expired_snapshots(integer)
    FROM PUBLIC, iori_workload_readback_runtime;
GRANT USAGE ON SCHEMA iori_workload_readback TO iori_workload_readback_runtime;
GRANT SELECT ON iori_workload_readback.retention TO iori_workload_readback_runtime;
GRANT SELECT, INSERT ON iori_workload_readback.snapshots TO iori_workload_readback_runtime;
GRANT EXECUTE ON FUNCTION iori_workload_readback.available_since_ns(),
    iori_workload_readback.valid_instance_set(text[], bytea) TO iori_workload_readback_runtime;

COMMIT;
