-- +goose Up
-- The migrator owns the database. Earlier migrations run as iori_owner.
SET LOCAL ROLE NONE;
CREATE SCHEMA iori_api_readiness AUTHORIZATION iori_owner;
SET LOCAL ROLE iori_owner;

REVOKE ALL ON SCHEMA iori_api_readiness FROM PUBLIC, iori_resolver, iori_runtime;
-- OFFSET prevents automatic updates through the view.
CREATE VIEW iori_api_readiness.schema_migrations AS
    SELECT version, checksum FROM iori.schema_migrations OFFSET 0;
REVOKE ALL ON iori_api_readiness.schema_migrations FROM PUBLIC, iori_resolver, iori_runtime;
REVOKE SELECT ON iori.schema_migrations FROM iori_runtime;

-- +goose StatementBegin
DO $observer$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_wal_observer') THEN
        REVOKE ALL ON SCHEMA iori_api_readiness FROM iori_wal_observer;
        REVOKE ALL ON iori_api_readiness.schema_migrations FROM iori_wal_observer;
        GRANT USAGE ON SCHEMA iori_api_readiness TO iori_wal_observer;
        GRANT SELECT ON iori_api_readiness.schema_migrations TO iori_wal_observer;
    END IF;
END
$observer$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP VIEW iori_api_readiness.schema_migrations;
DROP SCHEMA iori_api_readiness;
GRANT SELECT ON iori.schema_migrations TO iori_runtime;
