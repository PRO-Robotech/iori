-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- The central Iori API owns the writer connection and all WAL checks.
-- Provision the restricted writer and reader groups first.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_roles AS role
        WHERE role.rolname IN ('iori_vault_projection_runtime', 'iori_vault_projection_reader')
          AND NOT (role.rolcanlogin OR role.rolsuper OR role.rolbypassrls
                   OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
    ) <> 2 THEN
        RAISE EXCEPTION 'restricted iori_vault_projection_runtime and iori_vault_projection_reader groups are required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_vault_projection;

CREATE TABLE IF NOT EXISTS iori_vault_projection.revisions (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    profile_digest text COLLATE "C" NOT NULL CHECK (profile_digest ~ '^sha256:[0-9a-f]{64}$'),
    subject_id text COLLATE "C" NOT NULL CHECK (subject_id ~ '^(user|service_account):[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    revision bigint NOT NULL CHECK (revision > 0),
    projection_digest text COLLATE "C" NOT NULL CHECK (projection_digest ~ '^sha256:[0-9a-f]{64}$'),
    attempt_id uuid NOT NULL UNIQUE CHECK (attempt_id::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    state text COLLATE "C" NOT NULL CHECK (state IN ('pending', 'applied', 'disabled')),
    PRIMARY KEY (installation_id, profile_digest, subject_id, revision)
);

CREATE UNIQUE INDEX IF NOT EXISTS one_pending_vault_projection
ON iori_vault_projection.revisions (installation_id, profile_digest, subject_id) WHERE state = 'pending';

CREATE OR REPLACE FUNCTION iori_vault_projection.require_durable_journal(writing boolean)
RETURNS void
LANGUAGE plpgsql STRICT
SET search_path = pg_catalog, pg_temp
AS $require$
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR (writing AND pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply')) THEN
        RAISE EXCEPTION 'Vault ACL projection requires a durable PostgreSQL primary';
    END IF;
    LOCK TABLE iori_vault_projection.revisions IN ACCESS SHARE MODE;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_class WHERE oid = 'iori_vault_projection.revisions'::regclass
          AND relkind = 'r' AND relpersistence = 'p' AND NOT relrowsecurity
    ) THEN
        RAISE EXCEPTION 'Vault ACL projection history must be a logged table';
    END IF;
END
$require$;

CREATE OR REPLACE FUNCTION iori_vault_projection.begin_application(
    installation text, profile text, subject text, projection text, attempt uuid
)
RETURNS bigint
LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $begin$
DECLARE
    head_revision bigint;
    head_state text;
    head_attempt uuid;
    head_digest text;
BEGIN
    PERFORM iori_vault_projection.require_durable_journal(true);
    -- Serialize allocation even before the subject has any revision.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        pg_catalog.jsonb_build_array(installation, profile, subject)::text, 20261207030000::bigint));
    SELECT head.revision, head.state, head.attempt_id, head.projection_digest
      INTO head_revision, head_state, head_attempt, head_digest
    FROM iori_vault_projection.revisions AS head
    WHERE head.installation_id = installation AND head.profile_digest = profile AND head.subject_id = subject
    ORDER BY head.revision DESC LIMIT 1;
    IF head_state = 'pending' THEN
        IF head_attempt = attempt AND head_digest = projection THEN
            RETURN head_revision;
        END IF;
        RETURN 0;
    END IF;
    head_revision := COALESCE(head_revision, 0) + 1;
    INSERT INTO iori_vault_projection.revisions
        (installation_id, profile_digest, subject_id, revision, projection_digest, attempt_id, state)
    VALUES (installation, profile, subject, head_revision, projection, attempt, 'pending');
    RETURN head_revision;
END
$begin$;

CREATE OR REPLACE FUNCTION iori_vault_projection.finish_application(
    installation text, profile text, subject text, projection text, attempt uuid, number bigint, outcome text
)
RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $finish$
BEGIN
    PERFORM iori_vault_projection.require_durable_journal(true);
    IF outcome NOT IN ('applied', 'disabled') THEN
        RETURN false;
    END IF;
    UPDATE iori_vault_projection.revisions AS head SET state = outcome
    WHERE head.installation_id = installation AND head.profile_digest = profile AND head.subject_id = subject
      AND head.projection_digest = projection AND head.attempt_id = attempt AND head.revision = number
      AND head.state = 'pending';
    IF FOUND THEN
        RETURN true;
    END IF;
    -- A lost acknowledgement is retryable only for the identical terminal
    -- decision at the current head. Never revive an earlier revision.
    RETURN EXISTS (
        SELECT FROM iori_vault_projection.revisions AS h
        WHERE h.installation_id = installation AND h.profile_digest = profile AND h.subject_id = subject
          AND h.projection_digest = projection AND h.attempt_id = attempt
          AND h.revision = number AND h.state = outcome
          AND NOT EXISTS (SELECT FROM iori_vault_projection.revisions AS newer
                          WHERE newer.installation_id = installation AND newer.profile_digest = profile
                            AND newer.subject_id = subject AND newer.revision > number)
    );
END
$finish$;

CREATE OR REPLACE FUNCTION iori_vault_projection.read_applied(installation text, profile text, subject text)
RETURNS TABLE(revision bigint, digest text)
LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $read$
BEGIN
    PERFORM iori_vault_projection.require_durable_journal(false);
    RETURN QUERY
    SELECT head.revision, head.projection_digest FROM (
        SELECT entry.revision, entry.projection_digest, entry.state
        FROM iori_vault_projection.revisions AS entry
        WHERE entry.installation_id = installation AND entry.profile_digest = profile AND entry.subject_id = subject
        ORDER BY entry.revision DESC LIMIT 1
    ) AS head WHERE head.state = 'applied';
END
$read$;

CREATE OR REPLACE FUNCTION iori_vault_projection.read_head(installation text, profile text, subject text)
RETURNS TABLE(revision bigint, digest text, pending boolean)
LANGUAGE plpgsql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $read_head$
BEGIN
    PERFORM iori_vault_projection.require_durable_journal(false);
    RETURN QUERY
    SELECT CASE WHEN head.state = 'applied' THEN head.revision ELSE 0 END,
           CASE WHEN head.state = 'applied' THEN head.projection_digest ELSE '' END,
           head.state = 'pending'
    FROM (
        SELECT entry.revision, entry.projection_digest, entry.state
        FROM iori_vault_projection.revisions AS entry
        WHERE entry.installation_id = installation AND entry.profile_digest = profile AND entry.subject_id = subject
        ORDER BY entry.revision DESC LIMIT 1
    ) AS head WHERE head.state IN ('applied', 'pending');
END
$read_head$;

REVOKE ALL ON SCHEMA iori_vault_projection FROM PUBLIC, iori_vault_projection_runtime, iori_vault_projection_reader;
REVOKE ALL ON iori_vault_projection.revisions FROM PUBLIC, iori_vault_projection_runtime, iori_vault_projection_reader;
REVOKE ALL ON FUNCTION iori_vault_projection.require_durable_journal(boolean),
    iori_vault_projection.begin_application(text, text, text, text, uuid),
    iori_vault_projection.finish_application(text, text, text, text, uuid, bigint, text),
    iori_vault_projection.read_applied(text, text, text),
    iori_vault_projection.read_head(text, text, text)
    FROM PUBLIC, iori_vault_projection_runtime, iori_vault_projection_reader;
GRANT USAGE ON SCHEMA iori_vault_projection TO iori_vault_projection_runtime, iori_vault_projection_reader;
GRANT EXECUTE ON FUNCTION iori_vault_projection.begin_application(text, text, text, text, uuid),
    iori_vault_projection.finish_application(text, text, text, text, uuid, bigint, text)
    TO iori_vault_projection_runtime;
GRANT EXECUTE ON FUNCTION iori_vault_projection.read_applied(text, text, text),
    iori_vault_projection.read_head(text, text, text)
    TO iori_vault_projection_runtime, iori_vault_projection_reader;

COMMIT;
