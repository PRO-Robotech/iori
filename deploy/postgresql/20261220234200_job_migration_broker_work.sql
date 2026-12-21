-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $owner$
BEGIN
    IF current_user <> 'iori_job_migration_owner'
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_class
                      WHERE oid = 'iori_job_migration.leases'::regclass AND relowner = current_user::regrole) THEN
        RAISE EXCEPTION 'migration broker work requires the migration journal owner';
    END IF;
END
$owner$;

CREATE SCHEMA iori_job_migration_broker;
REVOKE ALL ON SCHEMA iori_job_migration_broker FROM PUBLIC;
CREATE TABLE iori_job_migration_broker.work (
    decision uuid NOT NULL REFERENCES iori_job_migration.leases (decision_id),
    lease_version bigint NOT NULL CHECK (lease_version BETWEEN 1 AND 3),
    operation text NOT NULL CHECK (operation IN ('issue', 'drain')),
    intent jsonb NOT NULL CHECK (jsonb_typeof(intent) = 'object' AND octet_length(intent::text) <= 16384),
    generation numeric(20,0) NOT NULL CHECK (generation BETWEEN 1 AND 18446744073709551615),
    submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    worker uuid,
    claim uuid,
    claim_until timestamptz,
    result jsonb CHECK (jsonb_typeof(result) = 'object' AND octet_length(result::text) <= 4096),
    CHECK ((worker IS NULL AND claim IS NULL AND claim_until IS NULL)
        OR (worker IS NOT NULL AND claim IS NOT NULL AND claim_until > submitted_at)),
    CHECK (result IS NULL OR claim IS NOT NULL),
    PRIMARY KEY (decision, lease_version, operation)
);
CREATE INDEX broker_pending ON iori_job_migration_broker.work (submitted_at, decision) WHERE result IS NULL;

-- An issued lease can recover the original effect acknowledgment after a
-- lost Prepare response. Only the exact reserved version can dispatch SQL.
CREATE FUNCTION iori_job_migration_broker.current(w iori_job_migration_broker.work, instant timestamptz, replay boolean)
RETURNS boolean LANGUAGE sql STRICT STABLE SET search_path = pg_catalog, pg_temp AS $current$
    SELECT EXISTS (
        SELECT FROM iori_job_migration.leases AS l
        WHERE l.decision_id = (w).decision AND l.request = (w).intent #> '{lease,Request}'
          AND l.expires_at = ((w).intent #>> '{lease,Request,ExpiresAt}')::timestamptz
          AND l.request #>> '{Job,InstallationID}' = 'iori-mvp'
          AND (
              (l.version = (w).lease_version
                 AND l.phase = (w).intent #>> '{lease,Phase}'
                 AND l.login_oid = ((w).intent #>> '{lease,LoginOID}')::bigint
                 AND (((w).operation = 'issue' AND l.phase = 'reserved' AND instant < l.expires_at)
                   OR ((w).operation = 'drain' AND l.phase = 'closing')))
              OR (replay AND (w).operation = 'issue' AND l.phase = 'issued' AND instant < l.expires_at
                   AND l.version = (w).lease_version + 1 AND (w).result->>'outcome' = 'issued'
                   AND l.login_oid = ((w).result #>> '{sql,LoginOID}')::bigint)
          )
    )
$current$;

CREATE FUNCTION iori_job_migration_broker.submit(body jsonb, wal numeric)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $submit$
DECLARE
    candidate iori_job_migration_broker.work%ROWTYPE;
    saved iori_job_migration_broker.work%ROWTYPE;
BEGIN
    IF session_user <> 'iori_api' OR pg_is_in_recovery() OR jsonb_typeof(body) <> 'object' OR octet_length(body::text) > 16384 THEN
        RETURN false;
    END IF;
    candidate := ROW((body #>> '{lease,Request,Key,DecisionID}')::uuid, (body #>> '{lease,Version}')::bigint,
        body->>'operation', body, wal, clock_timestamp(), NULL, NULL, NULL, NULL);
    IF candidate.decision IS NULL OR candidate.lease_version IS NULL OR candidate.operation NOT IN ('issue','drain')
       OR NOT EXISTS (SELECT FROM iori_job_migration.leases AS l WHERE l.decision_id = candidate.decision
                      AND l.request = body #> '{lease,Request}') THEN
        RETURN false;
    END IF;
    SELECT w.* INTO saved FROM iori_job_migration_broker.work AS w
    WHERE (w.decision, w.lease_version, w.operation) = (candidate.decision, candidate.lease_version, candidate.operation)
    FOR UPDATE OF w;
    IF FOUND THEN
        -- The first WAL-confirmed Prepare locator survives retries from a
        -- fresh launcher attempt. The selected Job and Pod must be identical.
        IF (saved.intent - 'handoff', saved.intent #> '{handoff,Witness}')
           IS DISTINCT FROM (body - 'handoff', body #> '{handoff,Witness}')
           OR iori_job_migration_broker.current(saved, clock_timestamp(), true) IS NOT TRUE THEN
            RETURN false;
        END IF;
        IF saved.generation = wal THEN
            RETURN true;
        END IF;
        IF iori_job_migration_broker.current(saved, clock_timestamp(), false) IS NOT TRUE THEN
            -- The exact completed action is already part of the issued SQL
            -- lease. Confirm its new WAL generation without reopening work.
            UPDATE iori_job_migration_broker.work AS w SET generation = wal
            WHERE (w.decision, w.lease_version, w.operation) = (candidate.decision, candidate.lease_version, candidate.operation);
            RETURN true;
        END IF;
        UPDATE iori_job_migration_broker.work AS w SET generation = wal, worker = NULL, claim = NULL, claim_until = NULL, result = NULL
        WHERE (w.decision, w.lease_version, w.operation) = (candidate.decision, candidate.lease_version, candidate.operation);
        RETURN true;
    END IF;
    IF iori_job_migration_broker.current(candidate, clock_timestamp(), false) IS NOT TRUE THEN
        RETURN false;
    END IF;
    INSERT INTO iori_job_migration_broker.work SELECT (candidate).* ON CONFLICT DO NOTHING;
    SELECT w.* INTO saved FROM iori_job_migration_broker.work AS w
    WHERE (w.decision, w.lease_version, w.operation) = (candidate.decision, candidate.lease_version, candidate.operation);
    RETURN saved.generation = wal AND (saved.intent - 'handoff', saved.intent #> '{handoff,Witness}')
           IS NOT DISTINCT FROM (body - 'handoff', body #> '{handoff,Witness}')
           AND iori_job_migration_broker.current(saved, clock_timestamp(), false);
END
$submit$;

CREATE FUNCTION iori_job_migration_broker.read(body jsonb, wal numeric)
RETURNS SETOF iori_job_migration_broker.work LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $read$
    SELECT w.* FROM iori_job_migration_broker.work AS w
    WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery()
      AND (w.decision, w.lease_version, w.operation, w.generation) =
          ((body #>> '{lease,Request,Key,DecisionID}')::uuid, (body #>> '{lease,Version}')::bigint, body->>'operation', wal)
      AND (w.intent - 'handoff', w.intent #> '{handoff,Witness}')
          IS NOT DISTINCT FROM (body - 'handoff', body #> '{handoff,Witness}')
      AND iori_job_migration_broker.current(w, clock_timestamp(), true)
$read$;

CREATE FUNCTION iori_job_migration_broker.claim(actor uuid, action_claim uuid, wal numeric)
RETURNS SETOF iori_job_migration_broker.work LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $claim$
    WITH pending AS (
        SELECT w.decision, w.lease_version, w.operation FROM iori_job_migration_broker.work AS w
        WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery() AND w.generation = wal AND w.result IS NULL
          AND (w.worker IS NULL OR w.claim_until <= clock_timestamp())
          AND iori_job_migration_broker.current(w, clock_timestamp(), false)
        ORDER BY (w.operation = 'drain') DESC, w.submitted_at, w.decision LIMIT 1 FOR UPDATE OF w SKIP LOCKED
    )
    UPDATE iori_job_migration_broker.work AS w SET worker = actor, claim = action_claim,
        claim_until = least(clock_timestamp() + interval '25 seconds',
            CASE WHEN w.operation = 'issue' THEN (w.intent #>> '{lease,Request,ExpiresAt}')::timestamptz ELSE 'infinity'::timestamptz END)
    FROM pending
    WHERE (w.decision, w.lease_version, w.operation) = (pending.decision, pending.lease_version, pending.operation)
       AND iori_job_migration_broker.current(w, clock_timestamp(), false)
    RETURNING w.*
$claim$;

CREATE FUNCTION iori_job_migration_broker.read_claim(body jsonb, actor uuid, action_claim uuid, wal numeric)
RETURNS SETOF iori_job_migration_broker.work LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $read_claim$
    SELECT w.* FROM iori_job_migration_broker.work AS w
    WHERE session_user = 'iori_api' AND NOT pg_is_in_recovery()
      AND (w.decision, w.lease_version, w.operation, w.generation, w.worker, w.claim) =
          ((body #>> '{lease,Request,Key,DecisionID}')::uuid, (body #>> '{lease,Version}')::bigint, body->>'operation', wal, actor, action_claim)
      AND w.intent = body AND clock_timestamp() < w.claim_until
      AND iori_job_migration_broker.current(w, clock_timestamp(), false)
$read_claim$;

CREATE FUNCTION iori_job_migration_broker.complete(body jsonb, actor uuid, action_claim uuid, wal numeric, proof jsonb)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $complete$
DECLARE
    saved iori_job_migration_broker.work%ROWTYPE;
BEGIN
    IF session_user <> 'iori_api' OR pg_is_in_recovery() OR jsonb_typeof(proof) <> 'object' OR octet_length(proof::text) > 4096 THEN
        RETURN false;
    END IF;
    SELECT w.* INTO saved FROM iori_job_migration_broker.work AS w
    JOIN iori_job_migration_broker.read_claim(body, actor, action_claim, wal) AS confirmed USING (decision, lease_version, operation)
    FOR UPDATE OF w;
    IF NOT FOUND OR clock_timestamp() >= saved.claim_until
       OR iori_job_migration_broker.current(saved, clock_timestamp(), false) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF saved.result IS NOT NULL THEN
        RETURN saved.result = proof;
    END IF;
    UPDATE iori_job_migration_broker.work AS w SET result = proof
    WHERE (w.decision, w.lease_version, w.operation) = (saved.decision, saved.lease_version, saved.operation);
    RETURN true;
END
$complete$;

REVOKE ALL ON TABLE iori_job_migration_broker.work FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA iori_job_migration_broker FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_migration_broker TO iori_api;
GRANT EXECUTE ON FUNCTION iori_job_migration_broker.submit(jsonb, numeric),
    iori_job_migration_broker.read(jsonb, numeric),
    iori_job_migration_broker.claim(uuid, uuid, numeric),
    iori_job_migration_broker.read_claim(jsonb, uuid, uuid, numeric),
    iori_job_migration_broker.complete(jsonb, uuid, uuid, numeric, jsonb) TO iori_api;

-- OpenBao needs only the exact lease and receiver for pending Issue work.
CREATE SCHEMA iori_job_migration_holder_stage;
REVOKE ALL ON SCHEMA iori_job_migration_holder_stage FROM PUBLIC;
CREATE FUNCTION iori_job_migration_holder_stage.pending(after_decision uuid, batch_size integer, wal numeric)
RETURNS TABLE(decision_id uuid, lease jsonb, recipient_uid uuid)
LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $pending$
    SELECT w.decision, w.intent -> 'lease', (w.intent ->> 'recipientUid')::uuid
    FROM iori_job_migration_broker.work AS w
    WHERE session_user = 'iori_job_migration_reader' AND NOT pg_is_in_recovery()
      AND w.decision > after_decision AND batch_size BETWEEN 1 AND 16
      AND w.generation = wal AND w.operation = 'issue' AND w.result IS NULL
      AND (w.intent ->> 'recipientUid') COLLATE "C" ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'
      AND iori_job_migration_broker.current(w, clock_timestamp(), false)
    ORDER BY w.decision LIMIT greatest(0, least(batch_size, 16))
$pending$;
REVOKE ALL ON FUNCTION iori_job_migration_holder_stage.pending(uuid, integer, numeric) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_job_migration_holder_stage TO iori_job_migration_read;
GRANT EXECUTE ON FUNCTION iori_job_migration_holder_stage.pending(uuid, integer, numeric) TO iori_job_migration_read;

-- Authorize the argument in the same statement and snapshot as the operation.
CREATE FUNCTION iori_job_migration_access.broker(argument numeric) RETURNS numeric
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog, pg_temp
AS $access$
BEGIN
    IF current_user <> session_user OR session_user <> 'iori_api' OR NOT coalesce((
-- begin catalog predicate
WITH expected(signature, digest, can_execute, volatile, returns_set) AS (
    VALUES
    ('current(iori_job_migration_broker.work,timestamptz,boolean)', '69ed64d98d4aa0b6698c90f03dbb74649d7bebb12ca90ba5201e7071656e1389', false, 's', false),
    ('submit(jsonb,numeric)', '9844f5133c9bc7d92bcce3afb50e8717444642926e91e0551f88c7b6b98e95dc', true, 'v', false),
    ('read(jsonb,numeric)', 'd9f47f1a65c1faa86f7213a08171d26c6798d9dc2ad83413083eaffe3f76693f', true, 'v', true),
    ('claim(uuid,uuid,numeric)', '2b5ee9c35c2d589d1de4b2028bfbe87497acba8d20b0507ff4da0ced38ea77de', true, 'v', true),
    ('read_claim(jsonb,uuid,uuid,numeric)', '05e49e82fea7b7a1d9195d1902aa3c6d432741c8736d7a1ae153714844dadf35', true, 'v', true),
    ('complete(jsonb,uuid,uuid,numeric,jsonb)', 'c2b2658769d50ba094625f719eb4a66d0b6e1fab785dd91f18ca799a2ab7e2f2', true, 'v', false)
)
SELECT pg_catalog.current_database() = 'iori' AND NOT pg_catalog.pg_is_in_recovery()
   AND pg_catalog.has_schema_privilege(login.oid, ns.oid, 'USAGE') AND NOT pg_catalog.has_schema_privilege(login.oid, ns.oid, 'CREATE')
   AND NOT pg_catalog.pg_has_role(login.oid, ns.nspowner, 'MEMBER')
   AND work.relkind = 'r' AND work.relpersistence = 'p' AND work.relowner = ns.nspowner
   AND NOT pg_catalog.has_table_privilege(login.oid, work.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
   AND NOT pg_catalog.has_any_column_privilege(login.oid, work.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
   AND (SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace = ns.oid) = (SELECT count(*) FROM expected)
   AND (SELECT count(*) FROM expected e JOIN pg_catalog.pg_proc fn ON fn.pronamespace = ns.oid
          AND fn.proname || '(' || pg_catalog.replace(pg_catalog.replace(pg_catalog.oidvectortypes(fn.proargtypes),
              ', ', ','), 'timestamp with time zone', 'timestamptz') || ')' = e.signature
        WHERE fn.pronamespace = ns.oid AND fn.proowner = ns.nspowner AND fn.prosecdef = e.can_execute AND fn.proisstrict
          AND fn.provolatile::text = e.volatile AND fn.proretset = e.returns_set AND fn.prokind = 'f'
          AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')), 'hex') = e.digest
          AND pg_catalog.has_function_privilege(login.oid, fn.oid, 'EXECUTE') = e.can_execute
          AND NOT EXISTS (
              SELECT FROM pg_catalog.aclexplode(coalesce(fn.proacl, pg_catalog.acldefault('f', fn.proowner))) acl
              WHERE acl.grantee <> ns.nspowner AND
                 (NOT e.can_execute OR acl.grantee <> login.oid OR acl.privilege_type <> 'EXECUTE' OR acl.is_grantable))
       ) = (SELECT count(*) FROM expected)
FROM pg_catalog.pg_namespace ns
JOIN pg_catalog.pg_roles owner ON owner.oid = ns.nspowner AND owner.rolname = 'iori_job_migration_owner' AND NOT owner.rolcanlogin
JOIN pg_catalog.pg_class work ON work.relnamespace = ns.oid AND work.relname = 'work'
JOIN pg_catalog.pg_roles login ON login.rolname = 'iori_api'
WHERE ns.nspname = 'iori_job_migration_broker'
-- end catalog predicate
    ), false) THEN
        RAISE EXCEPTION 'migration broker access unavailable' USING ERRCODE = '42501';
    END IF;
    RETURN argument;
END
$access$;
REVOKE ALL ON FUNCTION iori_job_migration_access.broker(numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_job_migration_access.broker(numeric) TO iori_api;
COMMIT;
