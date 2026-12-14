-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the schema owner to the protected Vault route's database.
-- Provision the restricted iori_vault_route_runtime group first.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS role
        WHERE role.rolname = 'iori_vault_route_runtime'
          AND NOT (role.rolcanlogin OR role.rolsuper OR role.rolbypassrls
                   OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_vault_route_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_vault_route;

CREATE TABLE IF NOT EXISTS iori_vault_route.retention (
    singleton boolean PRIMARY KEY CHECK (singleton),
    pruned_through timestamptz NOT NULL
);

INSERT INTO iori_vault_route.retention (singleton, pruned_through)
VALUES (true, '-infinity')
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS iori_vault_route.attempts (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    attempt_id uuid NOT NULL CHECK (attempt_id::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    PRIMARY KEY (installation_id, attempt_id)
);

CREATE INDEX IF NOT EXISTS vault_attempt_expiry_idx ON iori_vault_route.attempts (expires_at);

CREATE OR REPLACE FUNCTION iori_vault_route.consume_attempt(
    installation text, attempt uuid, deadline timestamptz
)
RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $consume$
DECLARE
    cutoff timestamptz;
    checked_at timestamptz;
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'Vault attempts require a durable PostgreSQL primary';
    END IF;

    -- Protect the logged shape through the insert as well as at connection
    -- admission. The locks serialize with ALTER TABLE SET UNLOGGED.
    LOCK TABLE iori_vault_route.retention, iori_vault_route.attempts IN ROW SHARE MODE;
    IF (SELECT count(*) FROM pg_catalog.pg_class
        WHERE oid IN ('iori_vault_route.retention'::regclass, 'iori_vault_route.attempts'::regclass)
          AND relkind = 'r' AND relpersistence = 'p') <> 2 THEN
        RAISE EXCEPTION 'Vault attempt history must use logged tables';
    END IF;
    -- A concurrent prune locks the same row before advancing the cutoff.
    SELECT pruned_through INTO STRICT cutoff
    FROM iori_vault_route.retention WHERE singleton FOR SHARE;
    checked_at := pg_catalog.clock_timestamp();
    IF deadline <= cutoff OR deadline <= checked_at OR deadline > checked_at + interval '3 seconds' THEN
        RETURN false;
    END IF;

    INSERT INTO iori_vault_route.attempts (installation_id, attempt_id, expires_at)
    VALUES (installation, attempt, deadline)
    ON CONFLICT (installation_id, attempt_id) DO NOTHING;
    RETURN FOUND;
END
$consume$;

-- The cutoff advances in the same transaction as deletion. A clock rollback
-- cannot reopen the lifetime of a removed operation proof.
CREATE OR REPLACE FUNCTION iori_vault_route.prune_attempts(max_rows integer)
RETURNS integer
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $prune$
DECLARE
    cutoff timestamptz;
    removed integer;
BEGIN
    IF max_rows IS NULL OR max_rows < 1 OR max_rows > 10000 THEN
        RAISE EXCEPTION 'Vault attempt prune batch must be between 1 and 10000';
    END IF;
    UPDATE iori_vault_route.retention
    SET pruned_through = GREATEST(pruned_through, pg_catalog.clock_timestamp() - interval '1 minute')
    WHERE singleton
    RETURNING pruned_through INTO STRICT cutoff;
    DELETE FROM iori_vault_route.attempts AS attempt
    USING (
        SELECT ctid FROM iori_vault_route.attempts
        WHERE expires_at <= cutoff ORDER BY expires_at LIMIT max_rows
    ) AS expired
    WHERE attempt.ctid = expired.ctid;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$prune$;

REVOKE ALL ON SCHEMA iori_vault_route FROM PUBLIC, iori_vault_route_runtime;
REVOKE ALL ON iori_vault_route.retention, iori_vault_route.attempts FROM PUBLIC, iori_vault_route_runtime;
REVOKE ALL ON FUNCTION iori_vault_route.consume_attempt(text, uuid, timestamptz),
    iori_vault_route.prune_attempts(integer) FROM PUBLIC, iori_vault_route_runtime;
GRANT USAGE ON SCHEMA iori_vault_route TO iori_vault_route_runtime;
GRANT EXECUTE ON FUNCTION iori_vault_route.consume_attempt(text, uuid, timestamptz) TO iori_vault_route_runtime;

COMMIT;
