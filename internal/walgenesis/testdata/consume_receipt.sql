-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Run as postgres against an empty iori database in a disposable PG18 server.
-- The observer stream is a fixture. This test checks SQL state and ACLs, not physical replication.
\set ON_ERROR_STOP on

BEGIN;
DO $fixture$
BEGIN
    IF session_user <> 'postgres' OR pg_catalog.current_database() <> 'iori'
       OR pg_catalog.current_setting('cluster_name') <> 'iori-wal-genesis-receipt-test'
       OR pg_catalog.host(pg_catalog.inet_server_addr()) NOT IN ('127.0.0.1', '::1')
       OR pg_catalog.inet_server_addr() IS NULL
       OR pg_catalog.to_regnamespace('iori_wal_genesis') IS NOT NULL
       OR pg_catalog.to_regnamespace('iori_wal_observation') IS NOT NULL THEN
        RAISE EXCEPTION 'Use an empty disposable iori-wal-genesis-receipt-test server over loopback TCP';
    END IF;
END
$fixture$;

CREATE ROLE iori_migrate LOGIN NOINHERIT;
CREATE ROLE iori_wal_observer LOGIN NOINHERIT;
CREATE SCHEMA iori_wal_observation AUTHORIZATION postgres;
CREATE FUNCTION iori_wal_observation.cnpg_primary_stream(channel text)
RETURNS TABLE (
    node_name text, system_id text, timeline text, server_address text, recovery boolean,
    synchronous_standby_names text, fsync boolean, full_page_writes boolean, application_name text,
    client_address text, replication_role text, client_dn text, issuer_dn text, client_serial text,
    pid integer, backend_start timestamptz
)
LANGUAGE sql STABLE
AS $stream$
    SELECT 'fixture-primary', ctl.system_identifier::text, '00000001', pg_catalog.host(pg_catalog.inet_server_addr()),
           false, 'FIRST 1 ("fixture-standby")', true, true, 'fixture-standby', '127.0.0.2', 'streaming_replica',
           'CN=fixture-standby', 'CN=fixture-ca', '1', 105, '2026-12-15 00:00:00+00'::timestamptz
    FROM pg_catalog.pg_control_system() AS ctl
    WHERE channel = '_cnpg_fixture_standby';
$stream$;

SET LOCAL iori_wal_genesis.installation_id = 'fixture-iori';
SET LOCAL iori_wal_genesis.admission_uid = '47b2f2a3-80a2-4e12-8d73-c1f9d4d96e39';
SET LOCAL iori_wal_genesis.nonce = '1111111111111111111111111111111111111111111111111111111111111111';
\ir ../../../deploy/postgresql/wal-genesis.sql

CREATE FUNCTION pg_temp.try_advance(receipt text, nonce text DEFAULT NULL, sender integer DEFAULT 105, arm boolean DEFAULT false)
RETURNS boolean
LANGUAGE sql
AS $spend$
    SELECT iori_wal_genesis.advance_intake(
        i.admission_uid, i.installation_id, COALESCE($2, i.nonce), i.system_identifier, i.database_oid, i.timeline,
        'fixture-primary', i.server_address, 'FIRST 1 ("fixture-standby")', '_cnpg_fixture_standby', 'fixture-standby',
        '127.0.0.2', 'streaming_replica', 'CN=fixture-standby', 'CN=fixture-ca', '1', $3, '2026-12-15 00:00:00+00', $1, $4
    ) FROM iori_wal_genesis.read_intake() AS i;
$spend$;
COMMIT;

BEGIN;
SET LOCAL SESSION AUTHORIZATION iori_wal_genesis_consumer;
SET LOCAL synchronous_commit = 'remote_apply';
DO $consume$
DECLARE
    expected text := pg_catalog.repeat('a', 64);
BEGIN
    IF pg_temp.try_advance(expected, pg_catalog.repeat('2', 64)) IS DISTINCT FROM false
       OR pg_temp.try_advance(expected, NULL, 106) IS DISTINCT FROM false
       OR pg_temp.try_advance(pg_catalog.repeat('A', 64)) IS DISTINCT FROM false
       OR pg_temp.try_advance(pg_catalog.repeat('0', 64)) IS DISTINCT FROM false
       OR pg_temp.try_advance(NULL) IS DISTINCT FROM false
       OR pg_temp.try_advance(expected, arm => true) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Spend accepted a different marker, sender, or noncanonical receipt';
    END IF;
    IF NOT EXISTS (SELECT FROM iori_wal_genesis.read_intake() WHERE intake_state = 'unspent' AND consume_receipt = '') THEN
        RAISE EXCEPTION 'A refused spend changed the intake';
    END IF;
    PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
    IF pg_temp.try_advance(expected) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Spend accepted a local-only commit setting';
    END IF;
    PERFORM pg_catalog.set_config('synchronous_commit', 'remote_apply', true);
    IF pg_temp.try_advance(expected) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Exact consume did not write the receipt';
    END IF;
END
$consume$;
COMMIT;

BEGIN;
SET LOCAL SESSION AUTHORIZATION iori_wal_observer;
DO $observer$
BEGIN
    IF NOT EXISTS (SELECT FROM iori_wal_genesis.read_intake()
                   WHERE intake_state = 'spent' AND consume_receipt = pg_catalog.repeat('a', 64) AND NOT publication_started) THEN
        RAISE EXCEPTION 'Observer cannot read the exact committed spend receipt';
    END IF;
    BEGIN
        PERFORM pg_temp.try_advance(pg_catalog.repeat('a', 64));
        RAISE EXCEPTION 'Observer can call the spend function';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
    BEGIN
        PERFORM 1 FROM iori_wal_genesis.intake;
        RAISE EXCEPTION 'Observer can read the protected table directly';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END
$observer$;
COMMIT;

BEGIN;
SET LOCAL SESSION AUTHORIZATION iori_wal_genesis_consumer;
SET LOCAL synchronous_commit = 'remote_apply';
DO $repeat$
BEGIN
    IF pg_temp.try_advance(pg_catalog.repeat('a', 64)) IS DISTINCT FROM false
       OR pg_temp.try_advance(pg_catalog.repeat('b', 64)) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Second spend recreated or substituted the committed receipt';
    END IF;
    IF NOT EXISTS (SELECT FROM iori_wal_genesis.read_intake()
                   WHERE intake_state = 'spent' AND consume_receipt = pg_catalog.repeat('a', 64)) THEN
        RAISE EXCEPTION 'Second spend modified the committed receipt';
    END IF;
END
$repeat$;
COMMIT;

BEGIN;
SET LOCAL SESSION AUTHORIZATION iori_wal_genesis_consumer;
SET LOCAL synchronous_commit = 'remote_apply';
DO $arm$
DECLARE
    expected text := pg_catalog.repeat('a', 64);
BEGIN
    IF pg_temp.try_advance(pg_catalog.repeat('b', 64), arm => true) IS DISTINCT FROM false
       OR pg_temp.try_advance(expected, sender => 106, arm => true) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Publication claim accepted a different receipt or sender';
    END IF;
    IF pg_temp.try_advance(expected, arm => true) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Exact publication claim did not advance the state';
    END IF;
END
$arm$;
COMMIT;

BEGIN;
SET LOCAL SESSION AUTHORIZATION iori_wal_genesis_consumer;
SET LOCAL synchronous_commit = 'remote_apply';
DO $claimed$
DECLARE
    expected text := pg_catalog.repeat('a', 64);
BEGIN
    IF pg_temp.try_advance(expected, arm => true) IS DISTINCT FROM false
       OR pg_temp.try_advance(expected) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'An already-claimed receipt could be claimed or spent again';
    END IF;
    IF NOT EXISTS (SELECT FROM iori_wal_genesis.read_intake()
                   WHERE intake_state = 'spent' AND consume_receipt = expected AND publication_started) THEN
        RAISE EXCEPTION 'The publication claim cannot be read back after commit';
    END IF;
END
$claimed$;
COMMIT;

DO $invariant$
BEGIN
    BEGIN
        UPDATE iori_wal_genesis.intake SET consume_receipt = NULL;
        RAISE EXCEPTION 'An unbound spent row bypassed the intake check constraint';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;
END
$invariant$;
