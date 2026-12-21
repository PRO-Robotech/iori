-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $owner$
BEGIN
    IF current_user <> 'iori_job_migration_owner'
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_class
                      WHERE oid = 'iori_job_migration.leases'::regclass AND relowner = current_user::regrole) THEN
        RAISE EXCEPTION 'migration Job observations require the migration journal owner';
    END IF;
END
$owner$;

CREATE SCHEMA iori_job_migration_observation;
REVOKE ALL ON SCHEMA iori_job_migration_observation FROM PUBLIC;
CREATE TABLE iori_job_migration_observation.requests (
    installation text NOT NULL CHECK (installation = 'iori-mvp'),
    nonce uuid NOT NULL,
    decision uuid NOT NULL REFERENCES iori_job_migration.leases (decision_id),
    lease_version bigint NOT NULL CHECK (lease_version BETWEEN 1 AND 2),
    request bytea NOT NULL CHECK (octet_length(request) BETWEEN 1 AND 8192),
    started_at timestamptz NOT NULL,
    deadline timestamptz NOT NULL CHECK (deadline > started_at AND deadline <= started_at + interval '3 seconds'),
    wal_generation numeric(20,0) NOT NULL CHECK (wal_generation BETWEEN 1 AND 18446744073709551615),
    worker uuid,
    claimed_at timestamptz,
    result bytea CHECK (octet_length(result) BETWEEN 1 AND 4096),
    result_until timestamptz CHECK (result_until > started_at AND result_until <= deadline),
    CONSTRAINT claim_coordinates CHECK ((worker IS NULL AND claimed_at IS NULL) OR
        (worker IS NOT NULL AND claimed_at >= started_at AND claimed_at < deadline)),
    CONSTRAINT result_coordinates CHECK ((result IS NULL AND result_until IS NULL) OR
        (worker IS NOT NULL AND result IS NOT NULL AND result_until IS NOT NULL)),
    PRIMARY KEY (installation, nonce)
);
CREATE INDEX observation_expiration ON iori_job_migration_observation.requests (installation, deadline);
CREATE INDEX observation_pending ON iori_job_migration_observation.requests (installation, started_at, nonce) WHERE result IS NULL;

CREATE FUNCTION iori_job_migration_observation.live(r iori_job_migration_observation.requests, instant timestamptz)
RETURNS boolean LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $live$
    SELECT (r).started_at <= instant AND instant < (r).deadline AND EXISTS (
        SELECT FROM iori_job_migration.leases AS l
        CROSS JOIN LATERAL (SELECT convert_from((r).request, 'UTF8')::jsonb -> 'lease' AS body) AS packet
        WHERE l.decision_id = (r).decision AND l.version = (r).lease_version
          AND l.phase IN ('reserved', 'issued') AND l.expires_at >= (r).deadline
          AND l.request = packet.body -> 'Request' AND l.phase = packet.body ->> 'Phase'
          AND l.login_oid = (packet.body ->> 'LoginOID')::bigint
          AND l.expires_at = (packet.body #>> '{Request,ExpiresAt}')::timestamptz
    )
$live$;

CREATE FUNCTION iori_job_migration_observation.submit(target_installation text, request_nonce uuid,
    requested_at timestamptz, request_deadline timestamptz, wal numeric, payload bytea)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $submit$
DECLARE
    body jsonb;
    lease jsonb;
    candidate iori_job_migration_observation.requests%ROWTYPE;
    existing iori_job_migration_observation.requests%ROWTYPE;
    instant timestamptz;
BEGIN
    IF session_user <> 'iori_api' OR pg_is_in_recovery() OR target_installation <> 'iori-mvp'
       OR octet_length(payload) NOT BETWEEN 1 AND 8192 OR request_deadline > requested_at + interval '3 seconds' THEN
        RETURN false;
    END IF;
    body := convert_from(payload, 'UTF8')::jsonb;
    lease := body -> 'lease';
    IF jsonb_typeof(body) <> 'object' OR body ? 'permit'
       OR (body->>'nonce')::uuid IS DISTINCT FROM request_nonce
       OR lease #>> '{Request,Job,InstallationID}' IS DISTINCT FROM target_installation
       OR (body->>'startedAt')::timestamptz IS DISTINCT FROM requested_at
       OR (body->>'deadline')::timestamptz IS DISTINCT FROM request_deadline
       OR (lease->>'Version')::bigint NOT BETWEEN 1 AND 2 THEN
        RETURN false;
    END IF;
    candidate := ROW(target_installation, request_nonce, (lease #>> '{Request,Key,DecisionID}')::uuid, (lease->>'Version')::bigint,
        payload, requested_at, request_deadline, wal, NULL, NULL, NULL, NULL);
    PERFORM pg_advisory_xact_lock(hashtextextended('iori/job-migration-observation/v1:' || target_installation, 0));
    instant := clock_timestamp();
    IF iori_job_migration_observation.live(candidate, instant) IS NOT TRUE THEN
        RETURN false;
    END IF;

    SELECT r.* INTO existing FROM iori_job_migration_observation.requests AS r WHERE r.installation = candidate.installation AND r.nonce = candidate.nonce;
    IF FOUND THEN
        RETURN (existing.request, existing.wal_generation) IS NOT DISTINCT FROM (candidate.request, candidate.wal_generation);
    END IF;
    DELETE FROM iori_job_migration_observation.requests AS r USING (
        SELECT expired.nonce FROM iori_job_migration_observation.requests AS expired
        WHERE expired.installation = candidate.installation AND expired.deadline <= instant
        ORDER BY expired.deadline, expired.nonce LIMIT 32 FOR UPDATE SKIP LOCKED
    ) AS expired WHERE r.installation = candidate.installation AND r.nonce = expired.nonce;
    IF (SELECT count(*) FROM (
        SELECT FROM iori_job_migration_observation.requests AS r
        WHERE r.installation = candidate.installation AND r.deadline > instant LIMIT 32
    ) AS active) >= 32 OR NOT clock_timestamp() < request_deadline THEN
        RETURN false;
    END IF;
    INSERT INTO iori_job_migration_observation.requests SELECT (candidate).*;
    RETURN true;
END
$submit$;

CREATE FUNCTION iori_job_migration_observation.read(target_installation text, request_nonce uuid, wal numeric)
RETURNS SETOF iori_job_migration_observation.requests LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $read$
    SELECT r.* FROM iori_job_migration_observation.requests AS r
    WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery()
      AND (r.installation, r.nonce, r.wal_generation) = (target_installation, request_nonce, wal)
      AND iori_job_migration_observation.live(r, clock_timestamp())
$read$;

CREATE FUNCTION iori_job_migration_observation.claim(target_installation text, actor uuid, wal numeric)
RETURNS SETOF iori_job_migration_observation.requests LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $claim$
    WITH pending AS (
        SELECT r.nonce FROM iori_job_migration_observation.requests AS r
        WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery() AND r.installation = target_installation AND r.wal_generation = wal
          AND r.result IS NULL AND (r.worker IS NULL OR r.worker = actor)
          AND iori_job_migration_observation.live(r, clock_timestamp())
        ORDER BY r.started_at, r.nonce LIMIT 1 FOR UPDATE OF r SKIP LOCKED
    )
    UPDATE iori_job_migration_observation.requests AS r SET worker = actor, claimed_at = coalesce(r.claimed_at, clock_timestamp())
    FROM pending WHERE (r.installation, r.nonce) = (target_installation, pending.nonce)
      AND iori_job_migration_observation.live(r, clock_timestamp())
    RETURNING r.*
$claim$;

CREATE FUNCTION iori_job_migration_observation.complete(target_installation text, request_nonce uuid, actor uuid, wal numeric,
    exact_request bytea, payload bytea, until timestamptz)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $complete$
DECLARE
    existing iori_job_migration_observation.requests%ROWTYPE;
    body jsonb;
BEGIN
    IF session_user <> 'iori_api' OR pg_is_in_recovery() OR octet_length(payload) NOT BETWEEN 1 AND 4096 THEN
        RETURN false;
    END IF;
    body := convert_from(payload, 'UTF8')::jsonb;
    IF (body->>'nonce')::uuid IS DISTINCT FROM request_nonce OR (body->>'worker')::uuid IS DISTINCT FROM actor
       OR (body->>'validUntil')::timestamptz IS DISTINCT FROM until THEN
        RETURN false;
    END IF;
    SELECT r.* INTO existing FROM iori_job_migration_observation.requests AS r
    WHERE (r.installation, r.nonce, r.wal_generation, r.worker) = (target_installation, request_nonce, wal, actor)
      AND r.request = exact_request AND r.deadline >= until
    FOR UPDATE OF r;
    IF NOT FOUND OR NOT clock_timestamp() < until OR NOT iori_job_migration_observation.live(existing, clock_timestamp())
       OR ((body->>'observedAt')::timestamptz BETWEEN existing.claimed_at AND until) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF existing.result IS NOT NULL THEN
        RETURN (existing.result, existing.result_until) IS NOT DISTINCT FROM (payload, until);
    END IF;
    UPDATE iori_job_migration_observation.requests AS r SET result = payload, result_until = until
    WHERE (r.installation, r.nonce) = (existing.installation, existing.nonce);
    RETURN true;
END
$complete$;

REVOKE ALL ON TABLE iori_job_migration_observation.requests FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA iori_job_migration_observation FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_migration_observation TO iori_api;
GRANT EXECUTE ON FUNCTION iori_job_migration_observation.submit(text, uuid, timestamptz, timestamptz, numeric, bytea),
    iori_job_migration_observation.read(text, uuid, numeric),
    iori_job_migration_observation.claim(text, uuid, numeric),
    iori_job_migration_observation.complete(text, uuid, uuid, numeric, bytea, bytea, timestamptz) TO iori_api;

-- Authorize the argument in the same statement and snapshot as the operation.
CREATE FUNCTION iori_job_migration_access.observation(argument text) RETURNS text
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog, pg_temp
AS $access$
BEGIN
    IF current_user <> session_user OR session_user <> 'iori_api' OR NOT coalesce((
-- begin catalog predicate
WITH expected(name, argtypes, digest, can_execute, volatile, returns_set) AS (
    VALUES
    ('live', ARRAY['pg_catalog.timestamptz'::pg_catalog.regtype]::pg_catalog.oid[],
     '04e0f98e2485495763479414fe31c4ee02beb90226a4deba45f70d3b6bfe0d54', false, 's', false),
    ('submit', ARRAY['pg_catalog.text'::pg_catalog.regtype, 'pg_catalog.uuid'::pg_catalog.regtype,
                     'pg_catalog.timestamptz'::pg_catalog.regtype, 'pg_catalog.timestamptz'::pg_catalog.regtype,
                     'pg_catalog.numeric'::pg_catalog.regtype, 'pg_catalog.bytea'::pg_catalog.regtype]::pg_catalog.oid[],
     '113be03be048b2274554ffdd0e9b2989022adece1a0d91fc8c09b99bea3f01a6', true, 'v', false),
    ('read', ARRAY['pg_catalog.text'::pg_catalog.regtype, 'pg_catalog.uuid'::pg_catalog.regtype,
                   'pg_catalog.numeric'::pg_catalog.regtype]::pg_catalog.oid[],
     '39e2ba674b8bbdf74f8db3ee601a9de1b44e9ea40dc5532db840d69337d1811a', true, 'v', true),
    ('claim', ARRAY['pg_catalog.text'::pg_catalog.regtype, 'pg_catalog.uuid'::pg_catalog.regtype,
                    'pg_catalog.numeric'::pg_catalog.regtype]::pg_catalog.oid[],
     '4ed6dc9c0119a027cb9fd97b2663ffa59812cd05384c65ec9b0795e5e2ad85d2', true, 'v', true),
    ('complete', ARRAY['pg_catalog.text'::pg_catalog.regtype, 'pg_catalog.uuid'::pg_catalog.regtype,
                       'pg_catalog.uuid'::pg_catalog.regtype, 'pg_catalog.numeric'::pg_catalog.regtype,
                       'pg_catalog.bytea'::pg_catalog.regtype, 'pg_catalog.bytea'::pg_catalog.regtype,
                       'pg_catalog.timestamptz'::pg_catalog.regtype]::pg_catalog.oid[],
     '7242a51397339b93de8c64198fe99e149ef72820209ebe2539c176317f772904', true, 'v', false)
)

SELECT pg_catalog.current_database() = 'iori' AND NOT pg_catalog.pg_is_in_recovery()
   AND pg_catalog.has_schema_privilege(login.oid, ns.oid, 'USAGE') AND NOT pg_catalog.has_schema_privilege(login.oid, ns.oid, 'CREATE')
   AND NOT pg_catalog.pg_has_role(login.oid, ns.nspowner, 'MEMBER')
   AND journal.relkind = 'r' AND journal.relpersistence = 'p' AND journal.relowner = ns.nspowner
   AND NOT pg_catalog.has_table_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
   AND NOT pg_catalog.has_any_column_privilege(login.oid, journal.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
   AND (SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace = ns.oid) = (SELECT count(*) FROM expected)
   AND (SELECT count(*) FROM expected AS e
        JOIN pg_catalog.pg_proc AS fn ON fn.pronamespace = ns.oid AND fn.proname = e.name
          AND ARRAY(SELECT pg_catalog.unnest(fn.proargtypes::pg_catalog.oid[])) =
              CASE WHEN e.name = 'live' THEN pg_catalog.array_prepend(journal.reltype, e.argtypes) ELSE e.argtypes END
        WHERE fn.proowner = ns.nspowner AND fn.prosecdef = e.can_execute AND fn.proisstrict
          AND fn.provolatile::text = e.volatile AND fn.proretset = e.returns_set AND fn.prokind = 'f'
          AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')), 'hex') = e.digest
          AND pg_catalog.has_function_privilege(login.oid, fn.oid, 'EXECUTE') = e.can_execute
          AND NOT EXISTS (
              SELECT FROM pg_catalog.aclexplode(coalesce(fn.proacl, pg_catalog.acldefault('f', fn.proowner))) AS acl
              WHERE acl.grantee <> ns.nspowner AND
                 (NOT e.can_execute OR acl.grantee <> login.oid OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable))
       ) = (SELECT count(*) FROM expected)
FROM pg_catalog.pg_namespace AS ns
JOIN pg_catalog.pg_roles AS owner ON owner.oid = ns.nspowner AND owner.rolname = 'iori_job_migration_owner' AND NOT owner.rolcanlogin
JOIN pg_catalog.pg_class AS journal ON journal.relnamespace = ns.oid AND journal.relname = 'requests'
JOIN pg_catalog.pg_roles AS login ON login.rolname = 'iori_api'
WHERE ns.nspname = 'iori_job_migration_observation'
-- end catalog predicate
    ), false) THEN
        RAISE EXCEPTION 'migration observation access unavailable' USING ERRCODE = '42501';
    END IF;
    RETURN argument;
END
$access$;
REVOKE ALL ON FUNCTION iori_job_migration_access.observation(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_job_migration_access.observation(text) TO iori_api;
COMMIT;
