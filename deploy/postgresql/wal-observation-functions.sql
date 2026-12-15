-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0
-- Run as the trusted owner in the monitoring database. Create the dedicated
-- non-privileged iori_wal_observer login before running this script.

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE SCHEMA IF NOT EXISTS iori_wal_observation;
SELECT pg_catalog.set_config(
    'iori_wal_observation.reader',
    COALESCE(NULLIF(pg_catalog.current_setting('iori_wal_observation.reader', true), ''), 'iori_wal_observer'),
    true
);
DO $check$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace
        WHERE nspname = 'iori_wal_observation' AND nspowner = current_user::pg_catalog.regrole
    ) THEN
        RAISE EXCEPTION 'WAL observation schema is not owned by the installing role';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles AS reader
        WHERE reader.rolname::text = pg_catalog.current_setting('iori_wal_observation.reader')
          AND reader.rolname <> current_user
          AND reader.rolcanlogin AND NOT reader.rolsuper AND NOT reader.rolreplication
          AND NOT reader.rolcreatedb AND NOT reader.rolcreaterole AND NOT reader.rolbypassrls
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members AS m WHERE m.member = reader.oid)
    ) THEN
        RAISE EXCEPTION 'WAL observer requires a dedicated non-privileged login';
    END IF;
END
$check$;

CREATE OR REPLACE FUNCTION iori_wal_observation.is_observer_login(login_name name)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $reader$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles AS reader
        WHERE reader.rolname = login_name AND reader.rolname <> current_user AND reader.rolcanlogin
          AND NOT reader.rolsuper AND NOT reader.rolreplication AND NOT reader.rolcreatedb
          AND NOT reader.rolcreaterole AND NOT reader.rolbypassrls
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members AS m WHERE m.member = reader.oid)
    );
$reader$;

CREATE OR REPLACE FUNCTION iori_wal_observation.primary_stream(channel text)
RETURNS TABLE (
    node_name text, system_id text, timeline text, server_address text, recovery boolean,
    synchronous_standby_names text, fsync boolean, full_page_writes boolean,
    pid integer, backend_start timestamptz, application_name text, replication_role text,
    client_dn text, issuer_dn text, client_serial text, flush_lsn text, reply_time timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $stream$
    WITH line AS MATERIALIZED (
        SELECT CASE WHEN NOT pg_catalog.pg_is_in_recovery()
                    THEN pg_catalog.pg_current_wal_insert_lsn() END AS lsn
    )
    SELECT pg_catalog.current_setting('cluster_name'), ctl.system_identifier::text,
           pg_catalog.left(pg_catalog.pg_walfile_name(line.lsn), 8),
           pg_catalog.host(pg_catalog.inet_server_addr()), pg_catalog.pg_is_in_recovery(),
           pg_catalog.current_setting('synchronous_standby_names'),
           pg_catalog.current_setting('fsync')::boolean, pg_catalog.current_setting('full_page_writes')::boolean,
           r.pid, r.backend_start, r.application_name, r.usename::text, tls.client_dn, tls.issuer_dn,
           tls.client_serial::text, r.flush_lsn::text, r.reply_time
    FROM pg_catalog.pg_replication_slots AS slot
    JOIN pg_catalog.pg_stat_replication AS r ON r.pid = slot.active_pid
    JOIN pg_catalog.pg_stat_ssl AS tls ON tls.pid = r.pid
    CROSS JOIN pg_catalog.pg_control_system() AS ctl
    CROSS JOIN line
    WHERE slot.slot_name = channel AND slot.slot_type = 'physical' AND NOT slot.temporary AND slot.active AND line.lsn IS NOT NULL
      AND r.state = 'streaming' AND r.sync_state IN ('sync', 'quorum') AND tls.ssl
      AND tls.client_dn IS NOT NULL AND tls.issuer_dn IS NOT NULL AND tls.client_serial IS NOT NULL
      AND iori_wal_observation.is_observer_login(session_user)
      AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_stat_replication AS other
          WHERE other.pid <> r.pid AND other.state IN ('streaming', 'catchup')
            AND pg_catalog.lower(other.application_name COLLATE pg_catalog."C") =
                pg_catalog.lower(r.application_name COLLATE pg_catalog."C")
      );
$stream$;

CREATE OR REPLACE FUNCTION iori_wal_observation.standby_stream(channel text)
RETURNS TABLE (
    system_id text, timeline text, source_host text, source_port integer, flush_lsn text, last_message timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $stream$
    SELECT ctl.system_identifier::text, pg_catalog.upper(pg_catalog.lpad(pg_catalog.to_hex(w.received_tli), 8, '0')),
           w.sender_host, w.sender_port, w.flushed_lsn::text, w.last_msg_receipt_time
    FROM pg_catalog.pg_stat_wal_receiver AS w
    CROSS JOIN pg_catalog.pg_control_system() AS ctl
    WHERE pg_catalog.pg_is_in_recovery() AND w.slot_name = channel AND w.status = 'streaming'
      AND pg_catalog.current_setting('fsync')::boolean
      AND iori_wal_observation.is_observer_login(session_user);
$stream$;

CREATE OR REPLACE FUNCTION iori_wal_observation.cnpg_primary_stream(channel text)
RETURNS TABLE (
    node_name text, system_id text, timeline text, server_address text, recovery boolean,
    synchronous_standby_names text, fsync boolean, full_page_writes boolean,
    pid integer, backend_start timestamptz, application_name text, replication_role text,
    client_dn text, issuer_dn text, client_serial text, flush_lsn text, reply_time timestamptz,
    client_address text
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $stream$
    SELECT s.*, pg_catalog.host(r.client_addr)
    FROM iori_wal_observation.primary_stream($1) AS s
    JOIN pg_catalog.pg_stat_replication AS r ON r.pid = s.pid AND r.backend_start = s.backend_start
    WHERE r.client_addr IS NOT NULL;
$stream$;

CREATE OR REPLACE FUNCTION iori_wal_observation.cnpg_standby_stream(channel text)
RETURNS TABLE (
    system_id text, timeline text, source_host text, source_port integer, flush_lsn text,
    last_message timestamptz, server_address text
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $stream$
    SELECT s.*, pg_catalog.host(pg_catalog.inet_server_addr())
    FROM iori_wal_observation.standby_stream($1) AS s
    WHERE pg_catalog.inet_server_addr() IS NOT NULL;
$stream$;

DO $rotate$
DECLARE
    observation_functions oid[] := ARRAY[
        'iori_wal_observation.is_observer_login(name)'::pg_catalog.regprocedure,
        'iori_wal_observation.primary_stream(text)'::pg_catalog.regprocedure,
        'iori_wal_observation.standby_stream(text)'::pg_catalog.regprocedure,
        'iori_wal_observation.cnpg_primary_stream(text)'::pg_catalog.regprocedure,
        'iori_wal_observation.cnpg_standby_stream(text)'::pg_catalog.regprocedure
    ];
    former_reader name;
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc AS p
        WHERE p.oid = ANY(observation_functions) AND p.proowner <> current_user::pg_catalog.regrole
    ) THEN
        RAISE EXCEPTION 'WAL observation functions are not owned by the installing role';
    END IF;
    FOR former_reader IN
        WITH granted_roles AS (
            SELECT acl.grantee
            FROM pg_catalog.pg_namespace AS ns
            CROSS JOIN LATERAL pg_catalog.aclexplode(ns.nspacl) AS acl
            WHERE ns.nspname = 'iori_wal_observation'
            UNION
            SELECT acl.grantee
            FROM pg_catalog.pg_proc AS p
            CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) AS acl
            WHERE p.oid = ANY(observation_functions)
        )
        SELECT role.rolname
        FROM granted_roles JOIN pg_catalog.pg_roles AS role ON role.oid = granted_roles.grantee
        WHERE role.rolname <> current_user
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON SCHEMA iori_wal_observation FROM %I CASCADE', former_reader);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION iori_wal_observation.is_observer_login(name) FROM %I CASCADE', former_reader);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION iori_wal_observation.primary_stream(text) FROM %I CASCADE', former_reader);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION iori_wal_observation.standby_stream(text) FROM %I CASCADE', former_reader);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION iori_wal_observation.cnpg_primary_stream(text) FROM %I CASCADE', former_reader);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION iori_wal_observation.cnpg_standby_stream(text) FROM %I CASCADE', former_reader);
    END LOOP;
END
$rotate$;

REVOKE ALL ON SCHEMA iori_wal_observation FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_wal_observation.is_observer_login(name) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_wal_observation.primary_stream(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_wal_observation.standby_stream(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_wal_observation.cnpg_primary_stream(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_wal_observation.cnpg_standby_stream(text) FROM PUBLIC;
DO $grants$
DECLARE
    observer_login text := pg_catalog.current_setting('iori_wal_observation.reader');
BEGIN
    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA iori_wal_observation TO %I', observer_login);
    EXECUTE pg_catalog.format(
        'GRANT EXECUTE ON FUNCTION iori_wal_observation.primary_stream(text),
         iori_wal_observation.standby_stream(text), iori_wal_observation.cnpg_primary_stream(text),
         iori_wal_observation.cnpg_standby_stream(text) TO %I', observer_login
    );
END
$grants$;

COMMIT;
