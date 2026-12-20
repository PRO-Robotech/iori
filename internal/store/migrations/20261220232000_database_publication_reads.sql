-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
SET LOCAL ROLE iori_owner;
CREATE TABLE iori.database_publication_reads (
    installation_id text NOT NULL,
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    nonce uuid NOT NULL,
    enrollment_generation uuid NOT NULL,
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    wal_generation numeric(20,0) NOT NULL CHECK (wal_generation BETWEEN 1 AND 18446744073709551615),
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > requested_at AND expires_at <= requested_at + interval '3 seconds'),
    request bytea NOT NULL CHECK (octet_length(request) BETWEEN 1 AND 4096),
    holder uuid,
    claimed_at timestamptz,
    result bytea CHECK (octet_length(result) BETWEEN 1 AND 8192),
    result_until timestamptz,
    CHECK ((holder IS NULL AND claimed_at IS NULL) OR (holder IS NOT NULL AND claimed_at IS NOT NULL AND claimed_at < expires_at)),
    CHECK ((result IS NULL AND result_until IS NULL)
        OR (holder IS NOT NULL AND result IS NOT NULL AND result_until > requested_at AND result_until <= expires_at)),
    PRIMARY KEY (installation_id, nonce),
    FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE CASCADE
);

CREATE INDEX database_publication_read_expiration ON iori.database_publication_reads (installation_id, expires_at);
CREATE INDEX database_publication_read_pending ON iori.database_publication_reads
    (installation_id, account_id, project_id, application_id, environment_id, requested_at, nonce) WHERE result IS NULL;

-- +goose StatementBegin
CREATE FUNCTION iori.database_publication_read_revoked(work iori.database_publication_reads)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog AS $function$
    SELECT EXISTS (
        SELECT FROM iori.database_enrollment_witnesses AS witness
        WHERE (witness.installation_id, witness.account_id, witness.project_id, witness.application_id, witness.environment_id) =
              ((work).installation_id, (work).account_id, (work).project_id, (work).application_id, (work).environment_id)
          AND witness.enrollment_generation = (work).enrollment_generation AND witness.assignment_generation = (work).assignment_generation
          AND witness.revision = (work).revision AND witness.state = 'revoked'
    )
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.database_publication_read_revoked(iori.database_publication_reads) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION iori.submit_database_publication_read(candidate iori.database_publication_reads)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $function$
DECLARE
    existing iori.database_publication_reads;
    packet jsonb;
    scope jsonb;
    eligible_at timestamptz;
BEGIN
    IF session_user <> 'iori_api' OR pg_is_in_recovery() OR candidate.holder IS NOT NULL OR candidate.claimed_at IS NOT NULL
        OR candidate.result IS NOT NULL OR candidate.result_until IS NOT NULL
        OR octet_length(candidate.request) NOT BETWEEN 1 AND 4096 THEN
        RETURN false;
    END IF;
    packet := convert_from(candidate.request, 'UTF8')::jsonb;
    scope := packet #> '{key,Scope}';
    IF (scope ->> 'InstallationID', scope #>> '{Address,AccountID}', scope #>> '{Address,ProjectID}',
        scope #>> '{Address,ApplicationID}', scope #>> '{Address,EnvironmentID}', (packet ->> 'nonce')::uuid)
        IS DISTINCT FROM (candidate.installation_id, candidate.account_id, candidate.project_id,
                          candidate.application_id, candidate.environment_id, candidate.nonce)
        OR (packet ? 'generation' AND (packet ->> 'generation')::uuid IS DISTINCT FROM candidate.enrollment_generation)
        OR ((packet ->> 'startedAt')::timestamptz BETWEEN candidate.requested_at AND candidate.requested_at + interval '1 microsecond') IS NOT TRUE
        OR ((packet ->> 'deadline')::timestamptz BETWEEN candidate.expires_at AND candidate.expires_at + interval '1 microsecond') IS NOT TRUE THEN
        RETURN false;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('iori/database-publication-read/v1', candidate.installation_id)::text, 0));
    eligible_at := clock_timestamp();
    IF (candidate.requested_at <= eligible_at AND eligible_at < candidate.expires_at) IS NOT TRUE
        OR iori.database_publication_read_revoked(candidate) OR NOT EXISTS (
        SELECT FROM iori.environments AS env
        JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
        JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
        WHERE (env.account_id, env.project_id, env.application_id, env.environment_id) =
            (candidate.account_id, candidate.project_id, candidate.application_id, candidate.environment_id)
            AND env.confirmed AND assignment.active_generation = candidate.assignment_generation
            AND assignment.latest_generation = candidate.assignment_generation AND spec.revision = candidate.revision
    ) THEN
        RETURN false;
    END IF;

    SELECT work.* INTO existing FROM iori.database_publication_reads AS work
        WHERE (work.installation_id, work.nonce) = (candidate.installation_id, candidate.nonce);
    IF FOUND THEN
        RETURN (existing.request, existing.enrollment_generation, existing.assignment_generation, existing.revision, existing.wal_generation)
            IS NOT DISTINCT FROM (candidate.request, candidate.enrollment_generation, candidate.assignment_generation, candidate.revision, candidate.wal_generation);
    END IF;

    -- Retain a bounded replay window across retries. A request past its
    -- immutable deadline stays unusable even after this housekeeping.
    DELETE FROM iori.database_publication_reads AS work USING (
        SELECT expired.nonce FROM iori.database_publication_reads AS expired
        WHERE expired.installation_id = candidate.installation_id AND expired.expires_at < eligible_at - interval '1 minute'
        ORDER BY expired.expires_at, expired.nonce LIMIT 32 FOR UPDATE SKIP LOCKED
    ) AS expired WHERE (work.installation_id, work.nonce) = (candidate.installation_id, expired.nonce);
    IF (SELECT count(*) FROM (
        SELECT FROM iori.database_publication_reads AS work
        WHERE work.installation_id = candidate.installation_id AND work.result IS NULL AND work.expires_at > eligible_at
        LIMIT 64
    ) AS live) >= 64 THEN
        RETURN false;
    END IF;
    IF NOT clock_timestamp() < candidate.expires_at THEN
        RETURN false;
    END IF;
    INSERT INTO iori.database_publication_reads SELECT (candidate).*;
    RETURN true;
END
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.read_database_publication_read(installation text, account text, project text, application text,
    environment text, request_nonce uuid, wal numeric)
RETURNS SETOF iori.database_publication_reads LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $function$
    SELECT work.* FROM iori.database_publication_reads AS work
    JOIN iori.environments AS env USING (account_id, project_id, application_id, environment_id)
    JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
    JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
    WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery()
        AND (work.installation_id, work.account_id, work.project_id, work.application_id, work.environment_id, work.nonce) =
            (installation, account, project, application, environment, request_nonce)
        AND work.wal_generation = wal AND clock_timestamp() < work.expires_at AND env.confirmed
        AND work.assignment_generation = assignment.active_generation AND work.assignment_generation = assignment.latest_generation
        AND work.revision = spec.revision AND NOT iori.database_publication_read_revoked(work)
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.claim_database_publication_read(installation text, account text, project text, application text,
    environment text, writer uuid, wal numeric)
RETURNS SETOF iori.database_publication_reads LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $function$
    WITH pending AS (
        SELECT work.nonce FROM iori.database_publication_reads AS work
        JOIN iori.environments AS env USING (account_id, project_id, application_id, environment_id)
        JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
        JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
        WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery() AND writer IS NOT NULL
            AND (work.installation_id, work.account_id, work.project_id, work.application_id, work.environment_id) =
                (installation, account, project, application, environment)
            AND work.result IS NULL AND (work.holder IS NULL OR work.holder = writer)
            AND work.wal_generation = wal AND clock_timestamp() < work.expires_at AND env.confirmed
            AND work.assignment_generation = assignment.active_generation AND work.assignment_generation = assignment.latest_generation
            AND work.revision = spec.revision AND NOT iori.database_publication_read_revoked(work)
        ORDER BY work.requested_at, work.nonce LIMIT 1 FOR UPDATE OF work SKIP LOCKED
    )
    UPDATE iori.database_publication_reads AS work SET holder = writer, claimed_at = coalesce(work.claimed_at, statement_timestamp()) FROM pending
    WHERE (work.installation_id, work.nonce) = (installation, pending.nonce) AND clock_timestamp() < work.expires_at
    RETURNING work.*
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.complete_database_publication_read(installation text, account text, project text, application text,
    environment text, request_nonce uuid, writer uuid, wal numeric, exact_request bytea, payload bytea, valid_until timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $function$
DECLARE
    existing iori.database_publication_reads;
BEGIN
    IF session_user <> 'iori_api' OR pg_is_in_recovery() OR writer IS NULL
        OR (octet_length(payload) BETWEEN 1 AND 8192 AND clock_timestamp() < valid_until) IS NOT TRUE
        OR ((convert_from(payload, 'UTF8')::jsonb ->> 'writerSessionId')::uuid = writer) IS NOT TRUE THEN
        RETURN false;
    END IF;
    SELECT current_row.* INTO existing FROM iori.database_publication_reads AS current_row
    JOIN iori.read_database_publication_read(installation, account, project, application, environment, request_nonce, wal) AS checked
        USING (installation_id, nonce)
    WHERE current_row.holder = writer AND current_row.request = exact_request AND current_row.expires_at >= valid_until
    FOR UPDATE OF current_row;
    IF NOT FOUND OR NOT clock_timestamp() < valid_until THEN
        RETURN false;
    END IF;
    IF existing.result IS NOT NULL THEN
        RETURN (existing.result, existing.result_until) IS NOT DISTINCT FROM (payload, valid_until);
    END IF;
    UPDATE iori.database_publication_reads AS work SET result = payload, result_until = valid_until
    WHERE (work.installation_id, work.nonce) = (installation, request_nonce);
    RETURN true;
END
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.submit_database_publication_read(iori.database_publication_reads) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori.read_database_publication_read(text, text, text, text, text, uuid, numeric) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori.claim_database_publication_read(text, text, text, text, text, uuid, numeric) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori.complete_database_publication_read(text, text, text, text, text, uuid, uuid, numeric, bytea, bytea, timestamptz) FROM PUBLIC;

-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_api') THEN
        GRANT EXECUTE ON FUNCTION iori.submit_database_publication_read(iori.database_publication_reads) TO iori_api;
        GRANT EXECUTE ON FUNCTION iori.read_database_publication_read(text, text, text, text, text, uuid, numeric) TO iori_api;
        GRANT EXECUTE ON FUNCTION iori.claim_database_publication_read(text, text, text, text, text, uuid, numeric) TO iori_api;
        GRANT EXECUTE ON FUNCTION iori.complete_database_publication_read(text, text, text, text, text, uuid, uuid, numeric, bytea, bytea, timestamptz) TO iori_api;
    END IF;
END
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.environments, iori.database_publication_reads IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.database_publication_reads WHERE clock_timestamp() < expires_at) THEN
        RAISE EXCEPTION 'cannot remove active database publication reads' USING ERRCODE = '0A000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP FUNCTION iori.complete_database_publication_read(text, text, text, text, text, uuid, uuid, numeric, bytea, bytea, timestamptz);
DROP FUNCTION iori.claim_database_publication_read(text, text, text, text, text, uuid, numeric);
DROP FUNCTION iori.read_database_publication_read(text, text, text, text, text, uuid, numeric);
DROP FUNCTION iori.submit_database_publication_read(iori.database_publication_reads);
DROP FUNCTION iori.database_publication_read_revoked(iori.database_publication_reads);
DROP TABLE iori.database_publication_reads;
