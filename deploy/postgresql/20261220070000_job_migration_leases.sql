-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- This control journal keeps immutable public coordinates. The credential is
-- staged in OpenBao, never in a row or function argument.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
CREATE SCHEMA iori_job_migration;
REVOKE ALL ON SCHEMA iori_job_migration FROM PUBLIC;
CREATE TABLE iori_job_migration.leases (
    decision_id uuid PRIMARY KEY,
    login text COLLATE "C" NOT NULL UNIQUE CHECK (login ~ '^iori_migrate_[0-9a-f]{32}$'),
    request jsonb NOT NULL CHECK (jsonb_typeof(request) = 'object' AND octet_length(request::text) < 16384),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    phase text COLLATE "C" NOT NULL CHECK (phase IN ('reserved','issued','closing','retired')),
    version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 4),
    login_oid bigint NOT NULL DEFAULT 0 CHECK (login_oid BETWEEN 0 AND 4294967295),
    CHECK (phase <> 'reserved' OR login_oid = 0),
    CHECK (phase <> 'issued' OR login_oid > 0),
    CHECK (decision_id = (request #>> '{Key,DecisionID}')::uuid AND login = request #>> '{Key,Login}')
);
CREATE INDEX migration_expiry ON iori_job_migration.leases (expires_at, decision_id) WHERE phase <> 'retired';
REVOKE ALL ON iori_job_migration.leases FROM PUBLIC, iori_job_migration_runtime, iori_job_migration_read;

CREATE FUNCTION iori_job_migration.transition(
    operation text, body jsonb, expected_version bigint, expected_oid bigint, issued_oid bigint
) RETURNS TABLE (new_version bigint, new_phase text, new_oid bigint)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $transition$
DECLARE
    d uuid := (body #>> '{Key,DecisionID}')::uuid;
    login_name text := body #>> '{Key,Login}';
    expiry timestamptz := (body->>'ExpiresAt')::timestamptz;
    existing iori_job_migration.leases%ROWTYPE;
    next_phase text;
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on','remote_apply') THEN
        RAISE EXCEPTION 'migration journal requires durable writes';
    END IF;
    IF d IS NULL OR login_name IS NULL OR expiry IS NULL OR NOT isfinite(expiry)
       OR operation NOT IN ('reserve','issue','close','retire') THEN
        RETURN;
    END IF;

    -- Closing before a delayed reserve leaves a permanent fence. The two
    -- unique keys protect both replay of a decision and reuse of a login.
    IF operation IN ('reserve','close') THEN
        IF expiry > clock_timestamp() + interval '5 minutes'
           OR (operation = 'reserve' AND expiry <= clock_timestamp()) THEN
            RETURN;
        END IF;
        INSERT INTO iori_job_migration.leases (decision_id, login, request, expires_at, phase)
        VALUES (d, login_name, body, expiry, CASE WHEN operation='close' THEN 'closing' ELSE 'reserved' END)
        ON CONFLICT DO NOTHING;
    END IF;
    SELECT * INTO existing FROM iori_job_migration.leases l WHERE l.decision_id=d FOR UPDATE;
    IF NOT FOUND OR existing.request IS DISTINCT FROM body OR existing.expires_at <> expiry THEN
        RETURN;
    END IF;

    -- Recheck time after acquiring the row lock, including during retries.
    IF operation IN ('reserve','issue') AND
       (existing.phase NOT IN ('reserved','issued') OR expiry <= clock_timestamp()) THEN
        RETURN;
    END IF;
    IF operation = 'issue' THEN
        IF issued_oid < 1 OR issued_oid > 4294967295 THEN RETURN; END IF;
        IF existing.phase = 'reserved' THEN
            IF existing.version <> expected_version OR expected_oid <> 0 THEN RETURN; END IF;
            next_phase := 'issued';
        ELSIF existing.login_oid <> issued_oid OR NOT (
            (expected_version=existing.version AND expected_oid=issued_oid)
            OR (expected_version=existing.version-1 AND expected_oid=0)) THEN
            RETURN;
        END IF;
    ELSIF operation = 'close' AND existing.phase IN ('reserved','issued') THEN
        next_phase := 'closing';
    ELSIF operation = 'retire' THEN
        IF expected_oid <> existing.login_oid THEN RETURN; END IF;
        IF existing.phase='closing' AND existing.version=expected_version THEN
            next_phase := 'retired';
        ELSIF existing.phase <> 'retired' OR existing.version <> expected_version+1 THEN
            RETURN;
        END IF;
    END IF;
    IF next_phase IS NOT NULL THEN
        UPDATE iori_job_migration.leases l SET phase=next_phase, version=l.version+1,
            login_oid=CASE WHEN next_phase='issued' THEN issued_oid ELSE l.login_oid END
            WHERE l.decision_id=d RETURNING * INTO existing;
    END IF;
    RETURN QUERY SELECT existing.version, existing.phase, existing.login_oid;
END
$transition$;

CREATE FUNCTION iori_job_migration.revocable(batch_size integer) RETURNS SETOF jsonb
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $revocable$
    SELECT request FROM iori_job_migration.leases
    WHERE batch_size BETWEEN 1 AND 32 AND phase <> 'retired'
        AND (phase='closing' OR expires_at <= statement_timestamp())
    ORDER BY expires_at, decision_id LIMIT greatest(0, least(batch_size, 32))
$revocable$;

-- The independent OpenBao issuer can confirm a complete request. It cannot
-- discover other tenants' decisions, list expired leases or change state.
CREATE FUNCTION iori_job_migration.read_lease(body jsonb)
RETURNS TABLE (lease_version bigint, lease_phase text, lease_oid bigint)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $read_lease$
    SELECT version, phase, login_oid FROM iori_job_migration.leases
    WHERE decision_id = (body #>> '{Key,DecisionID}')::uuid
        AND request = body AND NOT pg_catalog.pg_is_in_recovery()
$read_lease$;

REVOKE ALL ON FUNCTION iori_job_migration.read_lease(jsonb) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_migration TO iori_job_migration_read;
GRANT EXECUTE ON FUNCTION iori_job_migration.read_lease(jsonb) TO iori_job_migration_read;
REVOKE ALL ON FUNCTION iori_job_migration.transition(text,jsonb,bigint,bigint,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_job_migration.revocable(integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_migration TO iori_job_migration_runtime;
GRANT EXECUTE ON FUNCTION iori_job_migration.transition(text,jsonb,bigint,bigint,bigint),
    iori_job_migration.revocable(integer) TO iori_job_migration_runtime;
COMMIT;
