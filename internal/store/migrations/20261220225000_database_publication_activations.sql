-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.database_publication_activations (
    installation_id text NOT NULL,
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    request_id text NOT NULL,
    enrollment_generation uuid NOT NULL,
    writer_session_id uuid NOT NULL,
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    wal_generation numeric(20,0) NOT NULL CHECK (wal_generation BETWEEN 1 AND 18446744073709551615),
    observed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > observed_at AND expires_at <= observed_at + interval '3 seconds'),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 16384),
    completed boolean NOT NULL,
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, request_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE CASCADE
);

-- +goose StatementBegin
CREATE FUNCTION iori.record_database_publication_activation(candidate iori.database_publication_activations, finish boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $function$
DECLARE
    existing iori.database_publication_activations;
    packet jsonb;
    scope jsonb;
    fact jsonb;
BEGIN
    IF session_user <> 'iori_api' OR pg_is_in_recovery() OR candidate.completed IS DISTINCT FROM false
        OR finish IS NULL OR octet_length(candidate.payload) NOT BETWEEN 1 AND 16384 THEN
        RETURN NULL;
    END IF;
    packet := convert_from(candidate.payload, 'UTF8')::jsonb;
    scope := packet #> '{Key,Scope}';
    fact := packet -> 'Assignment';
    IF (scope ->> 'InstallationID', scope #>> '{Address,AccountID}', scope #>> '{Address,ProjectID}',
            scope #>> '{Address,ApplicationID}', scope #>> '{Address,EnvironmentID}', packet #>> '{Key,RequestID}',
            (fact ->> 'EnrollmentGeneration')::uuid, (fact ->> 'WriterSessionID')::uuid,
            (fact ->> 'AssignmentGeneration')::bigint, (fact ->> 'AssignmentRevision')::bigint,
            (fact ->> 'WALGeneration')::numeric)
        IS DISTINCT FROM (candidate.installation_id, candidate.account_id, candidate.project_id,
            candidate.application_id, candidate.environment_id, candidate.request_id, candidate.enrollment_generation,
            candidate.writer_session_id, candidate.assignment_generation, candidate.revision, candidate.wal_generation)
        OR fact -> 'Scope' IS DISTINCT FROM scope
        -- PostgreSQL rounds parsed timestamps to microseconds. Flooring in Go
        -- can differ by one microsecond but must never lengthen the permit.
        OR ((fact ->> 'ObservedAt')::timestamptz BETWEEN candidate.observed_at AND candidate.observed_at + interval '1 microsecond') IS NOT TRUE
        OR ((fact ->> 'ValidUntil')::timestamptz BETWEEN candidate.expires_at AND candidate.expires_at + interval '1 microsecond') IS NOT TRUE THEN
        RETURN NULL;
    END IF;

    -- Serialize only an exact order and hold the current assignment heads
    -- through the write. The API also locks the confirmed native role pair.
    PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('iori/database-publication-activate/v1',
        candidate.installation_id, candidate.account_id, candidate.project_id, candidate.application_id,
        candidate.environment_id, candidate.request_id)::text, 0));
    PERFORM FROM iori.environments AS env
    JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
    JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
    WHERE (env.account_id, env.project_id, env.application_id, env.environment_id) =
        (candidate.account_id, candidate.project_id, candidate.application_id, candidate.environment_id)
        AND env.confirmed AND assignment.active_generation = candidate.assignment_generation
        AND assignment.latest_generation = candidate.assignment_generation AND spec.revision = candidate.revision
    FOR SHARE OF env, assignment, spec;
    IF NOT FOUND OR (candidate.observed_at <= clock_timestamp() AND clock_timestamp() < candidate.expires_at) IS NOT TRUE THEN
        RETURN NULL;
    END IF;

    SELECT activation.* INTO existing FROM iori.database_publication_activations AS activation
    WHERE (activation.installation_id, activation.account_id, activation.project_id, activation.application_id,
        activation.environment_id, activation.request_id) = (candidate.installation_id, candidate.account_id,
        candidate.project_id, candidate.application_id, candidate.environment_id, candidate.request_id);
    IF FOUND THEN
        IF (existing.enrollment_generation, existing.writer_session_id, existing.assignment_generation,
                existing.revision, existing.wal_generation, existing.observed_at, existing.expires_at, existing.payload)
            IS NOT DISTINCT FROM (candidate.enrollment_generation, candidate.writer_session_id, candidate.assignment_generation,
                candidate.revision, candidate.wal_generation, candidate.observed_at, candidate.expires_at, candidate.payload) THEN
            IF finish AND NOT existing.completed THEN
                UPDATE iori.database_publication_activations AS activation SET completed = true
                WHERE (activation.installation_id, activation.account_id, activation.project_id, activation.application_id,
                    activation.environment_id, activation.request_id) = (candidate.installation_id, candidate.account_id,
                    candidate.project_id, candidate.application_id, candidate.environment_id, candidate.request_id);
            END IF;
            RETURN CASE WHEN finish OR existing.completed THEN 'completed' ELSE 'pending' END;
        END IF;
        IF finish OR clock_timestamp() < existing.expires_at OR candidate.observed_at <= existing.observed_at
            OR candidate.assignment_generation < existing.assignment_generation OR candidate.revision < existing.revision THEN
            RETURN NULL;
        END IF;
        UPDATE iori.database_publication_activations AS activation
        SET enrollment_generation = candidate.enrollment_generation, writer_session_id = candidate.writer_session_id,
            assignment_generation = candidate.assignment_generation, revision = candidate.revision,
            wal_generation = candidate.wal_generation, observed_at = candidate.observed_at, expires_at = candidate.expires_at,
            payload = candidate.payload, completed = false
        WHERE (activation.installation_id, activation.account_id, activation.project_id, activation.application_id,
            activation.environment_id, activation.request_id) = (candidate.installation_id, candidate.account_id,
            candidate.project_id, candidate.application_id, candidate.environment_id, candidate.request_id);
    ELSIF finish THEN
        RETURN NULL;
    ELSE
        INSERT INTO iori.database_publication_activations SELECT (candidate).*;
    END IF;
    RETURN 'pending';
END
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.read_database_publication_activation(
    installation text, account text, project text, application text, environment text, writer uuid, wal numeric
) RETURNS bytea LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $function$
    SELECT activation.payload FROM iori.database_publication_activations AS activation
    JOIN iori.environments AS env USING (account_id, project_id, application_id, environment_id)
    JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
    JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
    WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery()
        AND (activation.installation_id, activation.account_id, activation.project_id, activation.application_id, activation.environment_id) =
            (installation, account, project, application, environment)
        AND NOT activation.completed AND activation.writer_session_id = writer AND activation.wal_generation = wal
        AND clock_timestamp() < activation.expires_at AND env.confirmed
        AND assignment.active_generation = activation.assignment_generation AND assignment.latest_generation = activation.assignment_generation
        AND spec.revision = activation.revision
    ORDER BY activation.expires_at, activation.request_id COLLATE "C"
    LIMIT 1
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.record_database_publication_activation(iori.database_publication_activations, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori.read_database_publication_activation(text, text, text, text, text, uuid, numeric) FROM PUBLIC;

-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_api') THEN
        GRANT EXECUTE ON FUNCTION iori.record_database_publication_activation(iori.database_publication_activations, boolean) TO iori_api;
        GRANT EXECUTE ON FUNCTION iori.read_database_publication_activation(text, text, text, text, text, uuid, numeric) TO iori_api;
    END IF;
END
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.environments, iori.database_publication_activations IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.database_publication_activations) THEN
        RAISE EXCEPTION 'cannot remove persisted database publication activations' USING ERRCODE = '0A000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP FUNCTION iori.read_database_publication_activation(text, text, text, text, text, uuid, numeric);
DROP FUNCTION iori.record_database_publication_activation(iori.database_publication_activations, boolean);
DROP TABLE iori.database_publication_activations;
