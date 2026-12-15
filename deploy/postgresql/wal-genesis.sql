-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0
-- Install once as postgres during CNPG initdb, after wal-observation-functions.sql.
-- The enclosing SQLRef transaction sets the installation_id, admission_uid and
-- nonce GUCs in iori_wal_genesis with SET LOCAL before this script.

SET LOCAL search_path = pg_catalog, pg_temp;

DO $bootstrap$
DECLARE
    installation_id text := pg_catalog.current_setting('iori_wal_genesis.installation_id', true);
    admission_uid text := pg_catalog.current_setting('iori_wal_genesis.admission_uid', true);
    nonce text := pg_catalog.current_setting('iori_wal_genesis.nonce', true);
BEGIN
    IF session_user <> 'postgres' OR current_user <> 'postgres' OR pg_catalog.current_database() <> 'iori' THEN
        RAISE EXCEPTION 'WAL genesis requires the CNPG initdb owner and database';
    END IF;
    IF installation_id IS NULL OR installation_id !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
       OR admission_uid IS NULL OR admission_uid !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
       OR admission_uid = '00000000-0000-0000-0000-000000000000'
       OR nonce IS NULL OR nonce !~ '^[0-9a-f]{64}$' OR nonce = pg_catalog.repeat('0', 64) THEN
        RAISE EXCEPTION 'WAL genesis is missing its installation, admission UID or nonce';
    END IF;
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'WAL genesis requires the initial primary';
    END IF;
    IF pg_catalog.left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()), 8) <> '00000001' THEN
        RAISE EXCEPTION 'WAL genesis requires the initial timeline';
    END IF;
END
$bootstrap$;

CREATE ROLE iori_wal_genesis_consumer LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE SCHEMA iori_wal_genesis AUTHORIZATION postgres;
CREATE TABLE iori_wal_genesis.intake (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    admission_uid text NOT NULL,
    installation_id text NOT NULL,
    nonce text NOT NULL,
    system_identifier text NOT NULL,
    database_oid bigint NOT NULL,
    timeline text NOT NULL CHECK (timeline = '00000001'),
    spent boolean NOT NULL DEFAULT false,
    consume_receipt text,
    publication_started boolean NOT NULL DEFAULT false CHECK (NOT publication_started OR spent),
    CHECK ((NOT spent AND consume_receipt IS NULL) OR
           (spent AND consume_receipt IS NOT NULL AND consume_receipt ~ '^[0-9a-f]{64}$'
            AND consume_receipt <> pg_catalog.repeat('0', 64)))
);

INSERT INTO iori_wal_genesis.intake (admission_uid, installation_id, nonce, system_identifier, database_oid, timeline)
SELECT pg_catalog.current_setting('iori_wal_genesis.admission_uid'),
       pg_catalog.current_setting('iori_wal_genesis.installation_id'),
       pg_catalog.current_setting('iori_wal_genesis.nonce'),
       ctl.system_identifier::text, db.oid::bigint, '00000001'
FROM pg_catalog.pg_control_system() AS ctl
JOIN pg_catalog.pg_database AS db ON db.datname = pg_catalog.current_database();

CREATE FUNCTION iori_wal_genesis.dedicated_login(login_name name)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $login$
    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles AS reader
        WHERE reader.rolname = login_name AND reader.rolcanlogin AND NOT reader.rolinherit
          AND NOT reader.rolsuper AND NOT reader.rolreplication AND NOT reader.rolcreatedb
          AND NOT reader.rolcreaterole AND NOT reader.rolbypassrls
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members AS m WHERE m.member = reader.oid)
    );
$login$;

DO $roles$
BEGIN
    IF NOT iori_wal_genesis.dedicated_login('iori_wal_observer') THEN
        RAISE EXCEPTION 'WAL genesis requires a dedicated non-privileged observer login';
    END IF;
END
$roles$;

CREATE FUNCTION iori_wal_genesis.read_intake()
RETURNS TABLE (
    admission_uid text, installation_id text, nonce text, system_identifier text, database_oid bigint,
    timeline text, intake_state text, consume_receipt text, publication_started boolean,
    server_address text, recovery boolean, insert_lsn text, flush_lsn text
)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $read$
    WITH live AS MATERIALIZED (
        SELECT ctl.system_identifier::text AS system_identifier, db.oid::bigint AS database_oid, pg_catalog.pg_is_in_recovery() AS recovery,
               pg_catalog.host(pg_catalog.inet_server_addr()) AS server_address
        FROM pg_catalog.pg_control_system() AS ctl
        JOIN pg_catalog.pg_database AS db ON db.datname = pg_catalog.current_database()
    ), wal AS MATERIALIZED (
        SELECT live.*,
               CASE WHEN NOT live.recovery THEN pg_catalog.pg_current_wal_insert_lsn() END AS insert_lsn,
               CASE WHEN NOT live.recovery THEN pg_catalog.pg_current_wal_flush_lsn() END AS flush_lsn
        FROM live
    )
    SELECT saved.admission_uid, saved.installation_id, saved.nonce, saved.system_identifier, saved.database_oid,
           saved.timeline, CASE WHEN saved.spent THEN 'spent' ELSE 'unspent' END,
           COALESCE(saved.consume_receipt, ''), saved.publication_started, wal.server_address, wal.recovery,
           COALESCE(wal.insert_lsn::text, ''), COALESCE(wal.flush_lsn::text, '')
    FROM iori_wal_genesis.intake AS saved
    CROSS JOIN wal
    WHERE saved.system_identifier = wal.system_identifier AND saved.database_oid = wal.database_oid
      AND CASE WHEN wal.recovery THEN true ELSE saved.timeline = pg_catalog.left(pg_catalog.pg_walfile_name(wal.insert_lsn), 8) END
      AND wal.server_address IS NOT NULL
      AND session_user IN ('iori_wal_observer', 'iori_wal_genesis_consumer')
      AND iori_wal_genesis.dedicated_login(session_user);
$read$;

CREATE FUNCTION iori_wal_genesis.advance_intake(
    want_admission_uid text, want_installation_id text, want_nonce text,
    want_system_identifier text, want_database_oid bigint, want_timeline text,
    want_node_name text, want_server_address text, want_synchronous_standby_names text,
    want_channel text, want_application_name text, want_client_address text,
    want_replication_role text, want_client_dn text, want_issuer_dn text, want_client_serial text,
    want_sender_pid integer, want_sender_start timestamptz, want_receipt text, begin_publication boolean
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $consume$
BEGIN
    IF session_user <> 'iori_wal_genesis_consumer' OR NOT iori_wal_genesis.dedicated_login(session_user)
       OR pg_catalog.current_setting('synchronous_commit') <> 'remote_apply' OR pg_catalog.pg_is_in_recovery()
       OR want_receipt IS NULL OR want_receipt !~ '^[0-9a-f]{64}$' OR want_receipt = pg_catalog.repeat('0', 64)
       OR begin_publication IS NULL THEN
        RETURN false;
    END IF;

    UPDATE iori_wal_genesis.intake AS saved
       SET spent = true, consume_receipt = want_receipt, publication_started = begin_publication
     WHERE NOT saved.publication_started
       AND CASE WHEN begin_publication THEN saved.spent AND saved.consume_receipt = want_receipt
                ELSE NOT saved.spent AND saved.consume_receipt IS NULL END
       AND saved.admission_uid = want_admission_uid AND saved.installation_id = want_installation_id
       AND saved.nonce = want_nonce AND saved.system_identifier = want_system_identifier AND saved.database_oid = want_database_oid
       AND saved.timeline = want_timeline
       AND saved.database_oid = (SELECT db.oid::bigint FROM pg_catalog.pg_database AS db WHERE db.datname = pg_catalog.current_database())
       AND EXISTS (
           SELECT 1
           FROM iori_wal_observation.cnpg_primary_stream(want_channel) AS stream
           WHERE stream.node_name = want_node_name AND stream.system_id = saved.system_identifier AND stream.timeline = saved.timeline
             AND stream.server_address = want_server_address AND NOT stream.recovery AND stream.fsync AND stream.full_page_writes
             AND stream.synchronous_standby_names = want_synchronous_standby_names
             AND stream.application_name = want_application_name AND stream.client_address = want_client_address
             AND stream.replication_role = want_replication_role AND stream.client_dn = want_client_dn AND stream.issuer_dn = want_issuer_dn
             AND stream.client_serial = want_client_serial AND stream.pid = want_sender_pid AND stream.backend_start = want_sender_start
       );
    RETURN FOUND;
END
$consume$;

REVOKE ALL ON SCHEMA iori_wal_genesis FROM PUBLIC;
REVOKE ALL ON TABLE iori_wal_genesis.intake FROM PUBLIC, iori_wal_observer, iori_wal_genesis_consumer;
REVOKE ALL ON FUNCTION iori_wal_genesis.dedicated_login(name) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_wal_genesis.read_intake() FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_wal_genesis.advance_intake(
    text, text, text, text, bigint, text, text, text, text, text, text, text, text, text, text, text, integer, timestamptz, text, boolean
) FROM PUBLIC;

GRANT CONNECT ON DATABASE iori TO iori_wal_genesis_consumer;
GRANT USAGE ON SCHEMA iori_wal_genesis TO iori_wal_observer, iori_wal_genesis_consumer;
GRANT EXECUTE ON FUNCTION iori_wal_genesis.read_intake() TO iori_wal_observer, iori_wal_genesis_consumer;
GRANT EXECUTE ON FUNCTION iori_wal_genesis.advance_intake(
    text, text, text, text, bigint, text, text, text, text, text, text, text, text, text, text, text, integer, timestamptz, text, boolean
) TO iori_wal_genesis_consumer;

DO $acl$
BEGIN
    IF pg_catalog.has_schema_privilege('iori_migrate', 'iori_wal_genesis', 'USAGE, CREATE')
       OR pg_catalog.has_table_privilege('iori_migrate', 'iori_wal_genesis.intake', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
       OR pg_catalog.has_function_privilege('iori_migrate', 'iori_wal_genesis.read_intake()', 'EXECUTE')
       OR pg_catalog.has_function_privilege('iori_migrate',
           'iori_wal_genesis.advance_intake(text,text,text,text,bigint,text,text,text,text,text,text,text,text,text,text,text,integer,timestamptz,text,boolean)',
           'EXECUTE') THEN
        RAISE EXCEPTION 'WAL genesis is accessible to the application database owner';
    END IF;
END
$acl$;
