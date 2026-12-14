-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Применяет владелец отдельной базы размещения с кодировкой UTF-8.
-- Оператор заранее создаёт группу iori_placement_runtime и выдаёт ей
-- EXECUTE на pg_catalog.pg_control_system() в этой базе для подтверждения WAL.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS role
        WHERE role.rolname = 'iori_placement_runtime'
          AND NOT (role.rolcanlogin OR role.rolsuper OR role.rolbypassrls
                   OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_placement_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_placement;

CREATE TABLE IF NOT EXISTS iori_placement.bindings (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    binding_key text COLLATE "C" NOT NULL CHECK (binding_key ~ '^sha256:[0-9a-f]{64}$'),
    binding_digest text COLLATE "C" NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, binding_key)
);

CREATE OR REPLACE FUNCTION iori_placement.require_durable_insert()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $durable$
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'placement bindings require a durable PostgreSQL primary';
    END IF;
    RETURN NEW;
END
$durable$;

CREATE OR REPLACE TRIGGER require_durable_insert
BEFORE INSERT ON iori_placement.bindings
FOR EACH ROW EXECUTE FUNCTION iori_placement.require_durable_insert();

ALTER TABLE iori_placement.bindings ENABLE ALWAYS TRIGGER require_durable_insert;

REVOKE ALL ON SCHEMA iori_placement FROM PUBLIC, iori_placement_runtime;
REVOKE ALL ON iori_placement.bindings FROM PUBLIC, iori_placement_runtime;
REVOKE ALL ON FUNCTION iori_placement.require_durable_insert() FROM PUBLIC, iori_placement_runtime;
GRANT USAGE ON SCHEMA iori_placement TO iori_placement_runtime;
GRANT SELECT, INSERT ON iori_placement.bindings TO iori_placement_runtime;

COMMIT;
