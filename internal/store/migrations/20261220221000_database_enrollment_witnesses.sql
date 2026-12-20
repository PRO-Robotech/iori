-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
SET LOCAL ROLE NONE;
CREATE SCHEMA iori_database_enrollment AUTHORIZATION iori_owner;
SET LOCAL ROLE iori_owner;
REVOKE ALL ON SCHEMA iori_database_enrollment FROM PUBLIC;

CREATE TABLE iori.database_enrollment_witnesses (
    installation_id text NOT NULL CHECK (installation_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    enrollment_generation uuid NOT NULL,
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    receipt_digest bytea NOT NULL CHECK (octet_length(receipt_digest) = 32),
    report_nonce uuid NOT NULL,
    observed_at timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('pending', 'revoked')),
    witness bytea NOT NULL CHECK (octet_length(witness) BETWEEN 1 AND 4096),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE CASCADE
);

CREATE INDEX database_enrollment_live_witnesses ON iori.database_enrollment_witnesses (installation_id, observed_at)
    WHERE state = 'pending';

-- +goose StatementBegin
CREATE FUNCTION iori.submit_database_enrollment_witness(
    candidate iori.database_enrollment_witnesses, submit_until timestamptz
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $function$
DECLARE
    existing iori.database_enrollment_witnesses;
    packet jsonb;
    checked_at timestamptz;
BEGIN
    IF session_user <> 'iori_api' OR pg_catalog.pg_is_in_recovery()
        OR octet_length(candidate.witness) NOT BETWEEN 1 AND 4096 THEN
        RETURN false;
    END IF;
    packet := convert_from(candidate.witness, 'UTF8')::jsonb;
    IF (packet->>'reportNonce', (packet->>'observedAt')::timestamptz, packet->'available')
        IS DISTINCT FROM (candidate.report_nonce::text, candidate.observed_at, to_jsonb(candidate.state = 'pending'))
        OR packet->'receiptSha256' IS DISTINCT FROM (
            SELECT jsonb_agg(get_byte(candidate.receipt_digest, n) ORDER BY n) FROM generate_series(0, 31) AS positions(n)
        ) THEN
        RETURN false;
    END IF;

    -- Serialize the per-installation limit and each scope's audit high-water mark.
    PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(
        'iori/database-enrollment-witness/v1', candidate.installation_id)::text, 0));

    checked_at := clock_timestamp();
    IF (candidate.observed_at <= checked_at AND checked_at < submit_until
        AND checked_at < candidate.observed_at + interval '3 seconds') IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF NOT EXISTS (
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

    SELECT witness.* INTO existing FROM iori.database_enrollment_witnesses AS witness
    WHERE (witness.installation_id, witness.account_id, witness.project_id, witness.application_id, witness.environment_id) =
          (candidate.installation_id, candidate.account_id, candidate.project_id, candidate.application_id, candidate.environment_id);
    IF candidate.state = 'pending'
        AND (existing.state = 'pending' AND checked_at < existing.observed_at + interval '15 seconds') IS NOT TRUE
        AND (SELECT count(*) FROM (
            SELECT FROM iori.database_enrollment_witnesses AS witness
            WHERE witness.installation_id = candidate.installation_id AND witness.state = 'pending'
              AND witness.observed_at > checked_at - interval '15 seconds'
            LIMIT 256
        ) AS live) = 256 THEN
        RETURN false;
    END IF;
    IF existing.installation_id IS NOT NULL THEN
        IF existing IS NOT DISTINCT FROM candidate THEN
            RETURN true;
        END IF;
        IF candidate.report_nonce = existing.report_nonce OR candidate.observed_at <= existing.observed_at
            OR (candidate.assignment_generation, candidate.revision) < (existing.assignment_generation, existing.revision)
            OR (candidate.enrollment_generation = existing.enrollment_generation AND candidate.receipt_digest <> existing.receipt_digest) THEN
            RETURN false;
        END IF;
        UPDATE iori.database_enrollment_witnesses AS witness
        SET enrollment_generation = candidate.enrollment_generation, assignment_generation = candidate.assignment_generation,
            revision = candidate.revision, receipt_digest = candidate.receipt_digest, report_nonce = candidate.report_nonce,
            observed_at = candidate.observed_at, state = candidate.state, witness = candidate.witness
        WHERE (witness.installation_id, witness.account_id, witness.project_id, witness.application_id, witness.environment_id) =
              (candidate.installation_id, candidate.account_id, candidate.project_id, candidate.application_id, candidate.environment_id);
    ELSE
        INSERT INTO iori.database_enrollment_witnesses SELECT (candidate).*;
    END IF;
    RETURN true;
END
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori_database_enrollment.read_witness(
    installation text, account text, project text, application text, environment text, generation uuid
) RETURNS bytea LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $function$
    SELECT witness.witness
    FROM iori.database_enrollment_witnesses AS witness
    JOIN iori.environments AS env USING (account_id, project_id, application_id, environment_id)
    JOIN iori.assignment_heads AS assignment USING (account_id, project_id, application_id, environment_id)
    JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
    WHERE session_user = 'iori_db_order_scope_registrar' AND NOT pg_catalog.pg_is_in_recovery()
      AND (witness.installation_id, witness.account_id, witness.project_id, witness.application_id, witness.environment_id) =
          (installation, account, project, application, environment)
      AND witness.enrollment_generation = generation AND witness.state = 'pending' AND env.confirmed
      AND witness.assignment_generation = assignment.active_generation AND witness.assignment_generation = assignment.latest_generation
      AND witness.revision = spec.revision AND clock_timestamp() < witness.observed_at + interval '15 seconds'
$function$;
-- +goose StatementEnd

REVOKE ALL ON iori.database_enrollment_witnesses FROM PUBLIC, iori_runtime, iori_resolver;
REVOKE ALL ON FUNCTION iori.submit_database_enrollment_witness(iori.database_enrollment_witnesses, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_database_enrollment.read_witness(text, text, text, text, text, uuid) FROM PUBLIC;

-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_api') THEN
        GRANT EXECUTE ON FUNCTION iori.submit_database_enrollment_witness(iori.database_enrollment_witnesses, timestamptz) TO iori_api;
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_db_order_scope_registrar') THEN
        GRANT USAGE ON SCHEMA iori_database_enrollment TO iori_db_order_scope_registrar;
        GRANT EXECUTE ON FUNCTION iori_database_enrollment.read_witness(text, text, text, text, text, uuid)
            TO iori_db_order_scope_registrar;
    END IF;
END
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
-- +goose StatementBegin
DO $guard$
BEGIN
    -- Dropping the foreign key also needs the referenced table. Refuse a
    -- busy environment immediately, before removing functions or state.
    LOCK TABLE iori.environments, iori.database_enrollment_witnesses IN ACCESS EXCLUSIVE MODE NOWAIT;
    IF EXISTS (SELECT FROM iori.database_enrollment_witnesses) THEN
        RAISE EXCEPTION 'cannot remove persisted database enrollment witnesses' USING ERRCODE = '0A000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP FUNCTION iori_database_enrollment.read_witness(text, text, text, text, text, uuid);
DROP FUNCTION iori.submit_database_enrollment_witness(iori.database_enrollment_witnesses, timestamptz);
DROP TABLE iori.database_enrollment_witnesses;
DROP SCHEMA iori_database_enrollment;
