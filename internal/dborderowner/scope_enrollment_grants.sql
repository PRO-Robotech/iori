-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Run as the schema installer after schema.sql and effects.sql. The database
-- bootstrap grants CONNECT to the certificate-only, CNPG-managed registrar.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $registrar$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS login
        WHERE login.rolname = 'iori_db_order_scope_registrar' AND login.rolcanlogin
            AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS membership WHERE membership.member = login.oid)
            AND pg_catalog.has_database_privilege(login.oid, current_database(), 'CONNECT')
            AND NOT pg_catalog.has_database_privilege(login.oid, current_database(), 'CREATE, TEMPORARY')) THEN
        RAISE EXCEPTION 'the restricted database order scope registrar is required';
    END IF;
END
$registrar$;

GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_scope_registrar;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_scope_registrar;
GRANT EXECUTE ON FUNCTION
    iori_db_order.change_scope_enrollment(boolean, text, text, text, text, text, bigint, oid, text, oid, text, text)
    TO iori_db_order_scope_registrar;

COMMIT;
