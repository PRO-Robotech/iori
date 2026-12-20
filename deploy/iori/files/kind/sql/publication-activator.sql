-- The installed controller may activate a confirmed pair, never administer
-- a generation, sign a lease, read a raw binding or change the lease schema.
CREATE ROLE iori_openbao_publication NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA iori_openbao_lease TO iori_openbao_publication;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system(),
    iori_openbao_lease.activate_publication(uuid, name, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, timestamptz)
    TO iori_openbao_publication;
