-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the journal's schema owner in its dedicated UTF-8 database.
-- Provision the restricted runtime group and login before applying.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS role
        WHERE role.rolname = 'iori_workload_fence_runtime'
          AND NOT (role.rolcanlogin OR role.rolsuper OR role.rolbypassrls
                   OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_workload_fence_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_workload_fence;

CREATE TABLE IF NOT EXISTS iori_workload_fence.heads (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    target_id text COLLATE "C" NOT NULL CHECK (target_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    owner_id text COLLATE "C" NOT NULL CHECK (octet_length(owner_id) BETWEEN 1 AND 1024),
    cluster_id text COLLATE "C" NOT NULL CHECK (octet_length(cluster_id) BETWEEN 1 AND 128),
    namespace_uid text COLLATE "C" NOT NULL CHECK (octet_length(namespace_uid) BETWEEN 1 AND 128),
    object_name text COLLATE "C" NOT NULL CHECK (octet_length(object_name) BETWEEN 1 AND 253),
    object_uid text COLLATE "C" NOT NULL CHECK (octet_length(object_uid) BETWEEN 1 AND 128),
    sequence bigint NOT NULL CHECK (sequence > 0),
    pending boolean NOT NULL,
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, target_id),
    UNIQUE (cluster_id, namespace_uid, object_name)
);

CREATE UNIQUE INDEX IF NOT EXISTS heads_pending_owner_idx ON iori_workload_fence.heads
    (installation_id, account_id, project_id, application_id, environment_id, owner_id) WHERE pending;

CREATE TABLE IF NOT EXISTS iori_workload_fence.events (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    target_id text COLLATE "C" NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    pending boolean NOT NULL,
    fence bytea NOT NULL CHECK (convert_from(fence, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS),
    command_id text COLLATE "C" CHECK (command_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    command_state text COLLATE "C" CHECK (command_state IN ('reserved', 'committed', 'stopped')),
    command bytea CHECK (convert_from(command, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
        CHECK (recorded_at > timestamptz '0001-01-01 00:00:00+00' AND recorded_at < timestamptz '10000-01-01 00:00:00+00'),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence),
    UNIQUE (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, target_id)
        REFERENCES iori_workload_fence.heads (installation_id, account_id, project_id, application_id, environment_id, target_id),
    CHECK ((convert_from(fence, 'UTF8')::jsonb -> 'Sequence') IS NOT DISTINCT FROM to_jsonb(sequence)),
    CHECK (((convert_from(fence, 'UTF8')::jsonb -> 'Pending') <> 'null'::jsonb) IS NOT DISTINCT FROM pending),
    CHECK ((convert_from(fence, 'UTF8')::jsonb ->> 'State' IN ('closing', 'installed', 'opening', 'open')) IS TRUE),
    CHECK (NOT pending OR convert_from(fence, 'UTF8')::jsonb ->> 'State' IN ('closing', 'open')),
    CHECK ((command_id IS NULL AND command_state IS NULL AND command IS NULL)
           OR (command_id IS NOT NULL AND command_state IS NOT NULL AND command IS NOT NULL
               AND pending = (command_state = 'reserved')
               AND (convert_from(command, 'UTF8')::jsonb ->> 'ID' = command_id) IS TRUE
               AND (convert_from(command, 'UTF8')::jsonb ->> 'State' = command_state) IS TRUE))
);

CREATE UNIQUE INDEX IF NOT EXISTS events_command_lifecycle_idx ON iori_workload_fence.events
    (installation_id, account_id, project_id, application_id, environment_id, target_id, command_id, (command_state = 'reserved'))
    WHERE command_id IS NOT NULL;

DO $constraints$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_workload_fence.heads'::regclass AND conname = 'heads_selected_event_fk'
    ) THEN
        ALTER TABLE iori_workload_fence.heads ADD CONSTRAINT heads_selected_event_fk
            FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending)
            REFERENCES iori_workload_fence.events
                (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END
$constraints$;

CREATE OR REPLACE FUNCTION iori_workload_fence.require_durable_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $durable$
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'workload fence requires a durable PostgreSQL primary';
    END IF;
    RETURN NEW;
END
$durable$;

CREATE OR REPLACE FUNCTION iori_workload_fence.require_next_head()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $head$
BEGIN
    IF (TG_OP = 'INSERT' AND NEW.sequence <> 1)
       OR (TG_OP = 'UPDATE' AND NEW.sequence <> OLD.sequence + 1) THEN
        RAISE EXCEPTION 'workload fence head must advance by one' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$head$;

CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_workload_fence.heads
    FOR EACH ROW EXECUTE FUNCTION iori_workload_fence.require_durable_write();
CREATE OR REPLACE TRIGGER require_next_head BEFORE INSERT OR UPDATE ON iori_workload_fence.heads
    FOR EACH ROW EXECUTE FUNCTION iori_workload_fence.require_next_head();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_workload_fence.events
    FOR EACH ROW EXECUTE FUNCTION iori_workload_fence.require_durable_write();
ALTER TABLE iori_workload_fence.heads ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_workload_fence.heads ENABLE ALWAYS TRIGGER require_next_head;
ALTER TABLE iori_workload_fence.events ENABLE ALWAYS TRIGGER require_durable_write;

REVOKE ALL ON SCHEMA iori_workload_fence FROM PUBLIC, iori_workload_fence_runtime;
REVOKE ALL ON iori_workload_fence.heads, iori_workload_fence.events FROM PUBLIC, iori_workload_fence_runtime;
REVOKE ALL ON FUNCTION iori_workload_fence.require_durable_write(), iori_workload_fence.require_next_head()
    FROM PUBLIC, iori_workload_fence_runtime;
GRANT USAGE ON SCHEMA iori_workload_fence TO iori_workload_fence_runtime;
GRANT SELECT, INSERT ON iori_workload_fence.heads TO iori_workload_fence_runtime;
GRANT UPDATE (sequence, pending) ON iori_workload_fence.heads TO iori_workload_fence_runtime;
GRANT SELECT ON iori_workload_fence.events TO iori_workload_fence_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending,
    fence, command_id, command_state, command) ON iori_workload_fence.events TO iori_workload_fence_runtime;

COMMIT;
