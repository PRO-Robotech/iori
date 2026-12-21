-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

ALTER TABLE iori_job_migration.leases ADD COLUMN network_intent jsonb;
ALTER TABLE iori_job_migration.leases ADD CONSTRAINT migration_network_intent_matches_lease CHECK (
    network_intent IS NULL OR (jsonb_typeof(network_intent) = 'object' AND octet_length(network_intent::text) < 16384
        AND (network_intent->'Lease') IS NOT DISTINCT FROM request)
);
CREATE INDEX migration_network_intents ON iori_job_migration.leases (decision_id)
    WHERE phase = 'issued' AND network_intent IS NOT NULL;

-- The issuer calls this in the same transaction as the transition to issued.
-- Retries may present a new Prepare receipt for the same Pod. The first one
-- remains the controller's durable locator and can never be overwritten.
CREATE FUNCTION iori_job_migration.remember_network(body jsonb, proof jsonb, issued_version bigint, issued_oid bigint)
RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $remember$
DECLARE
    d uuid := (body #>> '{Key,DecisionID}')::uuid;
    saved jsonb;
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on','remote_apply') THEN
        RAISE EXCEPTION 'migration network intent requires durable writes';
    END IF;
    IF NOT COALESCE(jsonb_typeof(proof) = 'object' AND octet_length(proof::text) < 16384
       AND proof - 'Lease' - 'Witness' - 'AttemptID' - 'Prepare' = '{}'::jsonb
       AND proof->'Lease' = body AND jsonb_typeof(proof->'Witness') = 'object'
       AND proof #>> '{Witness,Run,JobUID}' = body #>> '{Key,JobUID}'
       AND proof #>> '{Witness,Pod,pod_uid}' = body #>> '{Key,PodUID}'
       AND proof #>> '{Witness,Selection,decisionId}' = d::text
       AND proof #>> '{Witness,Selection,approvalDigest}' = body #>> '{Key,ApprovalDigest}'
       AND proof->>'AttemptID' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
       AND proof #>> '{Prepare,Digest}' ~ '^sha256:[0-9a-f]{64}$'
       AND isfinite((proof #>> '{Prepare,RecordedAt}')::timestamptz), false) THEN
        RETURN false;
    END IF;
    SELECT l.network_intent INTO saved FROM iori_job_migration.leases l
        WHERE l.decision_id = d AND l.request = body AND l.phase = 'issued'
            AND l.version = issued_version AND l.login_oid = issued_oid FOR UPDATE;
    IF NOT FOUND OR (body->>'ExpiresAt')::timestamptz <= clock_timestamp() THEN
        RETURN false;
    END IF;
    IF saved IS NOT NULL THEN
        RETURN (saved->'Witness') IS NOT DISTINCT FROM (proof->'Witness');
    END IF;
    UPDATE iori_job_migration.leases SET network_intent = proof WHERE decision_id = d;
    RETURN true;
END
$remember$;

CREATE FUNCTION iori_job_migration.network_intents(after_decision uuid, batch_size integer)
RETURNS TABLE(decision_id uuid, intent jsonb)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $intents$
    SELECT l.decision_id, l.network_intent FROM iori_job_migration.leases l
    WHERE batch_size BETWEEN 1 AND 32 AND l.decision_id > after_decision
        AND l.phase = 'issued' AND l.network_intent IS NOT NULL AND l.expires_at > statement_timestamp()
        AND NOT pg_catalog.pg_is_in_recovery()
    ORDER BY l.decision_id LIMIT greatest(0, least(batch_size, 32))
$intents$;

CREATE FUNCTION iori_job_migration.network_intent(lookup_decision uuid)
RETURNS TABLE(decision_id uuid, intent jsonb, expires_at timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $intent$
    SELECT l.decision_id, l.network_intent, l.expires_at FROM iori_job_migration.leases l
    WHERE l.decision_id = lookup_decision AND l.phase = 'issued' AND l.expires_at > statement_timestamp()
        AND NOT pg_catalog.pg_is_in_recovery()
        AND jsonb_typeof(l.network_intent) = 'object' AND l.network_intent->'Lease' = l.request
        AND l.request #>> '{Key,DecisionID}' = lookup_decision::text
        AND l.expires_at = (l.request->>'ExpiresAt')::timestamptz
$intent$;

REVOKE ALL ON FUNCTION iori_job_migration.remember_network(jsonb,jsonb,bigint,bigint),
    iori_job_migration.network_intents(uuid,integer), iori_job_migration.network_intent(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_job_migration.remember_network(jsonb,jsonb,bigint,bigint),
    iori_job_migration.network_intents(uuid,integer), iori_job_migration.network_intent(uuid) TO iori_job_migration_runtime;
COMMIT;
