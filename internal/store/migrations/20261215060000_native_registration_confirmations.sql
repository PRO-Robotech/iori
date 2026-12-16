-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.operation_receipts
    ADD COLUMN native_source_version timestamptz,
    DROP CONSTRAINT operation_receipt_registration_proof_shape,
    ADD CONSTRAINT operation_receipt_registration_proof_shape CHECK (
        CASE WHEN rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration', 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration') THEN
            CASE WHEN native_source_version IS NULL THEN
                proof_issuer IS NOT NULL AND proof_type IS NOT NULL AND proof_jti IS NOT NULL AND proof_digest IS NOT NULL
            ELSE
                proof_issuer IS NULL AND proof_type IS NULL AND proof_jti IS NULL AND proof_digest IS NULL
                AND isfinite(native_source_version)
                AND native_source_version > TIMESTAMPTZ '0001-01-01 00:00:00+00'
                AND native_source_version <= TIMESTAMPTZ '9999-12-31 23:59:59.999999+00'
            END
        ELSE
            native_source_version IS NULL AND proof_issuer IS NULL AND proof_type IS NULL AND proof_jti IS NULL AND proof_digest IS NULL
        END
    );

CREATE UNIQUE INDEX operation_first_registration_confirmation
    ON iori.operation_receipts (account_id, project_id, application_id, environment_id)
    WHERE result = 'confirmed';

-- The runtime may append existing receipt forms. The native version is written
-- by the scoped confirmation entry point, under the existing receipt trigger.
REVOKE INSERT ON iori.operation_receipts FROM iori_runtime;
GRANT INSERT (account_id, project_id, application_id, environment_id, operation_id, idempotency_key,
    subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at, result, revision,
    owner_account_id, proof_issuer, proof_type, proof_jti, proof_digest, assignment_generation, barrier_generation,
    status_generation, status_sequence)
    ON iori.operation_receipts TO iori_runtime;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.apply_registration_confirmation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    app_rpc constant text := 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration';
    locally_confirmed boolean;
    incumbent_version timestamptz;
    reserved_at timestamptz;
    reserved_creator text;
    reserved_kind text;
    reserved_client text;
    reservation_count bigint;
    reservation_matches boolean;
BEGIN
    IF NEW.account_id IS DISTINCT FROM current_setting('iori.account_id', true)
        OR NEW.project_id IS DISTINCT FROM current_setting('iori.project_id', true) THEN
        RAISE insufficient_privilege USING MESSAGE = 'confirmation is outside the active tenant scope';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'registration confirmation requires READ COMMITTED';
    END IF;

    IF NEW.rpc = app_rpc THEN
        SELECT a.confirmed INTO locally_confirmed
        FROM iori.lock_application(NEW.account_id, NEW.project_id, NEW.application_id) AS a;
    ELSE
        -- lock_environment takes the Application lock before the Environment lock.
        SELECT e.confirmed INTO locally_confirmed
        FROM iori.lock_environment(NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id) AS e;
        IF NOT EXISTS (SELECT 1 FROM iori.applications AS a WHERE a.confirmed
            AND (a.account_id, a.project_id, a.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)) THEN
            RAISE check_violation USING MESSAGE = 'registration parent is not confirmed';
        END IF;
    END IF;
    IF locally_confirmed IS DISTINCT FROM (NEW.result = 'already_confirmed') THEN
        RAISE check_violation USING MESSAGE = 'registration receipt does not match the current confirmation state';
    END IF;

    IF locally_confirmed THEN
        SELECT r.native_source_version INTO incumbent_version
        FROM iori.operation_receipts AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id)
            = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
          AND r.rpc = NEW.rpc AND r.result = 'confirmed';
        IF incumbent_version IS DISTINCT FROM NEW.native_source_version THEN
            RAISE check_violation USING CONSTRAINT = 'registration_native_version_binding',
                MESSAGE = 'registration confirmation differs from its first source version';
        END IF;
    END IF;

    IF NEW.native_source_version IS NOT NULL THEN
        IF NEW.rpc = app_rpc THEN
            SELECT a.created_at, a.creator_id, a.creator_kind, a.creator_client_id
            INTO reserved_at, reserved_creator, reserved_kind, reserved_client
            FROM iori.applications AS a
            WHERE (a.account_id, a.project_id, a.application_id)
                = (NEW.account_id, NEW.project_id, NEW.application_id);
        ELSE
            SELECT e.created_at, e.creator_id, e.creator_kind, e.creator_client_id
            INTO reserved_at, reserved_creator, reserved_kind, reserved_client
            FROM iori.environments AS e
            WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
                = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
        END IF;
        IF NEW.subject_kind <> 'user' OR NEW.subject_id !~ '^user:[^:[:space:]]+$'
            OR (reserved_creator, reserved_kind, reserved_client)
                IS DISTINCT FROM (NEW.subject_id, NEW.subject_kind, NEW.client_id) THEN
            RAISE check_violation USING CONSTRAINT = 'registration_native_creator',
                MESSAGE = 'registration confirmation has no matching reservation creator';
        END IF;

        SELECT count(*), bool_and(r.result = 'reserved' AND r.audience = 'public'
            AND (r.subject_id, r.subject_kind, r.client_id, r.committed_at)
                = (reserved_creator, reserved_kind, reserved_client, reserved_at))
        INTO reservation_count, reservation_matches
        FROM (
            SELECT source.result, source.audience, source.subject_id, source.subject_kind, source.client_id, source.committed_at
            FROM iori.operation_receipts AS source
            WHERE (source.account_id, source.project_id, source.application_id)
                = (NEW.account_id, NEW.project_id, NEW.application_id)
              AND (
                (NEW.rpc = app_rpc AND source.rpc = 'kacho.cloud.iori.v1.ApplicationService.Create')
                OR (NEW.rpc <> app_rpc AND source.environment_id = NEW.environment_id
                    AND source.rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create'))
              )
            LIMIT 2
        ) AS r;
        IF reservation_count <> 1 OR reservation_matches IS NOT TRUE THEN
            RAISE check_violation USING CONSTRAINT = 'registration_native_creator',
                MESSAGE = 'registration confirmation has no unique reservation receipt';
        END IF;
    ELSE
        INSERT INTO iori.registration_proofs (issuer, proof_type, jti, payload_digest,
            account_id, project_id, application_id, environment_id, first_operation_id)
        VALUES (NEW.proof_issuer, NEW.proof_type, NEW.proof_jti, NEW.proof_digest,
            NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.operation_id)
        ON CONFLICT (issuer, proof_type, jti) DO NOTHING;

        IF NOT FOUND AND NOT EXISTS (
            SELECT 1 FROM iori.registration_proofs AS p
            WHERE (p.issuer, p.proof_type, p.jti) = (NEW.proof_issuer, NEW.proof_type, NEW.proof_jti)
                AND p.payload_digest = NEW.proof_digest
                AND (p.account_id, p.project_id, p.application_id, p.environment_id)
                    = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        ) THEN
            RAISE check_violation USING CONSTRAINT = 'registration_proof_binding',
                MESSAGE = 'registration proof ID is already bound to different claims';
        END IF;
    END IF;

    IF NEW.result = 'confirmed' THEN
        IF NEW.rpc = app_rpc THEN
            UPDATE iori.applications AS a SET confirmed = true
            WHERE (a.account_id, a.project_id, a.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id);
        ELSE
            UPDATE iori.environments AS e SET confirmed = true
            WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
                = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.write_native_registration_confirmation(
    target_account text, target_project text, target_application text, target_environment text,
    operation_key text, idempotency text, actor_id text, actor_kind text, actor_client text, operation_rpc text,
    input_hash bytea, rule bigint, committed timestamptz, outcome text, owner_account text, source_version timestamptz, request_key text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF source_version IS NULL OR operation_rpc IS NULL OR operation_rpc NOT IN (
        'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration', 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration') THEN
        RAISE check_violation USING CONSTRAINT = 'registration_native_version_binding',
            MESSAGE = 'native confirmation requires a source version and registration RPC';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'registration confirmation requires READ COMMITTED';
    END IF;
    -- Take the same resource locks as an ordinary store attempt before
    -- acquiring the first-confirmation index entry.
    IF operation_rpc = 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration' THEN
        PERFORM 1 FROM iori.lock_application(target_account, target_project, target_application);
    ELSE
        PERFORM 1 FROM iori.lock_environment(target_account, target_project, target_application, target_environment);
    END IF;
    IF NOT FOUND THEN
        RAISE insufficient_privilege USING MESSAGE = 'native confirmation has no scoped reservation';
    END IF;

    INSERT INTO iori.operation_receipts (account_id, project_id, application_id, environment_id,
        operation_id, idempotency_key, subject_id, subject_kind, client_id, rpc, audience, request_hash,
        rule_version, committed_at, result, owner_account_id, native_source_version)
    VALUES (target_account, target_project, target_application, target_environment,
        operation_key, idempotency, actor_id, actor_kind, actor_client, operation_rpc, 'public', input_hash,
        rule, committed, outcome, owner_account, source_version);

    INSERT INTO iori.audit_events (account_id, project_id, application_id, environment_id, operation_id, request_id)
    VALUES (target_account, target_project, target_application, target_environment, operation_key, request_key);
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.write_native_registration_confirmation(
    text, text, text, text, text, text, text, text, text, text, bytea, bigint, timestamptz, text, text, timestamptz, text) FROM PUBLIC, iori_resolver;
GRANT EXECUTE ON FUNCTION iori.write_native_registration_confirmation(
    text, text, text, text, text, text, text, text, text, text, bytea, bigint, timestamptz, text, text, timestamptz, text) TO iori_runtime;
GRANT SELECT (result, native_source_version) ON iori.operation_receipts TO iori_resolver;

RESET ROLE;
DROP FUNCTION iori.locate_application(text), iori.locate_environment(text),
    iori.locate_environment_registration(text);

SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
CREATE FUNCTION iori.locate_application(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, name text, created_at timestamptz,
    confirmed boolean, creator_id text, creator_kind text, creator_client_id text, native_source_version timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT a.account_id, a.project_id, a.application_id, a.name, a.created_at, a.confirmed,
        a.creator_id, a.creator_kind, a.creator_client_id,
        (SELECT r.native_source_version FROM iori.operation_receipts AS r
         WHERE (r.account_id, r.project_id, r.application_id, r.environment_id)
            = (a.account_id, a.project_id, a.application_id, '')
           AND r.rpc = 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration' AND r.result = 'confirmed')
    FROM iori.applications AS a WHERE a.application_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    name text, created_at timestamptz, confirmed boolean, required_platforms text[],
    creator_id text, creator_kind text, creator_client_id text, native_source_version timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
        e.name, e.created_at, e.confirmed AND a.confirmed, e.required_platforms,
        e.creator_id, e.creator_kind, e.creator_client_id,
        (SELECT r.native_source_version FROM iori.operation_receipts AS r
         WHERE (r.account_id, r.project_id, r.application_id, r.environment_id)
            = (e.account_id, e.project_id, e.application_id, e.environment_id)
           AND r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration' AND r.result = 'confirmed')
    FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
    WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment_registration(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    created_at timestamptz, confirmed boolean, parent_confirmed boolean,
    creator_id text, creator_kind text, creator_client_id text, native_source_version timestamptz)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
        e.created_at, e.confirmed, a.confirmed, e.creator_id, e.creator_kind, e.creator_client_id,
        (SELECT r.native_source_version FROM iori.operation_receipts AS r
         WHERE (r.account_id, r.project_id, r.application_id, r.environment_id)
            = (e.account_id, e.project_id, e.application_id, e.environment_id)
           AND r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration' AND r.result = 'confirmed')
    FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
    WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.locate_application(text), iori.locate_environment(text),
    iori.locate_environment_registration(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_application(text), iori.locate_environment(text),
    iori.locate_environment_registration(text) TO iori_runtime;

RESET ROLE;
ALTER FUNCTION iori.locate_application(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_environment(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_environment_registration(text) OWNER TO iori_resolver;

-- +goose Down
DROP FUNCTION iori.locate_application(text), iori.locate_environment(text),
    iori.locate_environment_registration(text);

SET LOCAL ROLE iori_owner;

DROP FUNCTION iori.write_native_registration_confirmation(
    text, text, text, text, text, text, text, text, text, text, bytea, bigint, timestamptz, text, text, timestamptz, text);

-- Rollback removes the schema and its data. Clear native confirmations before
-- reinstating the proof-only intermediate schema.
UPDATE iori.environments AS e SET confirmed = false
FROM iori.operation_receipts AS r
WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
    = (r.account_id, r.project_id, r.application_id, r.environment_id)
  AND r.result = 'confirmed' AND r.native_source_version IS NOT NULL;
UPDATE iori.applications AS a SET confirmed = false
FROM iori.operation_receipts AS r
WHERE (a.account_id, a.project_id, a.application_id) = (r.account_id, r.project_id, r.application_id)
  AND r.environment_id = '' AND r.result = 'confirmed' AND r.native_source_version IS NOT NULL;

DELETE FROM iori.audit_events AS a USING iori.operation_receipts AS r
WHERE a.operation_id = r.operation_id AND r.native_source_version IS NOT NULL;
DELETE FROM iori.operation_receipts WHERE native_source_version IS NOT NULL;
SET CONSTRAINTS iori.operation_audit_required IMMEDIATE;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.apply_registration_confirmation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    app_rpc constant text := 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration';
    locally_confirmed boolean;
BEGIN
    IF NEW.account_id IS DISTINCT FROM current_setting('iori.account_id', true)
        OR NEW.project_id IS DISTINCT FROM current_setting('iori.project_id', true) THEN
        RAISE insufficient_privilege USING MESSAGE = 'confirmation is outside the active tenant scope';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'registration confirmation requires READ COMMITTED';
    END IF;

    IF NEW.rpc = app_rpc THEN
        SELECT a.confirmed INTO locally_confirmed
        FROM iori.lock_application(NEW.account_id, NEW.project_id, NEW.application_id) AS a;
    ELSE
        -- lock_environment takes the Application lock before the Environment lock.
        SELECT e.confirmed INTO locally_confirmed
        FROM iori.lock_environment(NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id) AS e;
        IF NOT EXISTS (SELECT 1 FROM iori.applications AS a WHERE a.confirmed
            AND (a.account_id, a.project_id, a.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)) THEN
            RAISE check_violation USING MESSAGE = 'registration parent is not confirmed';
        END IF;
    END IF;
    IF locally_confirmed IS DISTINCT FROM (NEW.result = 'already_confirmed') THEN
        RAISE check_violation USING MESSAGE = 'registration receipt does not match the current confirmation state';
    END IF;

    INSERT INTO iori.registration_proofs (issuer, proof_type, jti, payload_digest,
        account_id, project_id, application_id, environment_id, first_operation_id)
    VALUES (NEW.proof_issuer, NEW.proof_type, NEW.proof_jti, NEW.proof_digest,
        NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.operation_id)
    ON CONFLICT (issuer, proof_type, jti) DO NOTHING;

    IF NOT FOUND AND NOT EXISTS (
        SELECT 1 FROM iori.registration_proofs AS p
        WHERE (p.issuer, p.proof_type, p.jti) = (NEW.proof_issuer, NEW.proof_type, NEW.proof_jti)
            AND p.payload_digest = NEW.proof_digest
            AND (p.account_id, p.project_id, p.application_id, p.environment_id)
                = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'registration_proof_binding',
            MESSAGE = 'registration proof ID is already bound to different claims';
    END IF;

    IF NEW.result = 'confirmed' THEN
        IF NEW.rpc = app_rpc THEN
            UPDATE iori.applications AS a SET confirmed = true
            WHERE (a.account_id, a.project_id, a.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id);
        ELSE
            UPDATE iori.environments AS e SET confirmed = true
            WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
                = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE SELECT (result, native_source_version) ON iori.operation_receipts FROM iori_resolver;
REVOKE INSERT (account_id, project_id, application_id, environment_id, operation_id, idempotency_key,
    subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at, result, revision,
    owner_account_id, proof_issuer, proof_type, proof_jti, proof_digest, assignment_generation, barrier_generation,
    status_generation, status_sequence)
    ON iori.operation_receipts FROM iori_runtime;
GRANT INSERT ON iori.operation_receipts TO iori_runtime;

DROP INDEX iori.operation_first_registration_confirmation;
ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT operation_receipt_registration_proof_shape,
    DROP COLUMN native_source_version,
    ADD CONSTRAINT operation_receipt_registration_proof_shape CHECK (
        CASE WHEN rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration', 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration') THEN
            proof_issuer IS NOT NULL AND proof_type IS NOT NULL AND proof_jti IS NOT NULL AND proof_digest IS NOT NULL
        ELSE
            proof_issuer IS NULL AND proof_type IS NULL AND proof_jti IS NULL AND proof_digest IS NULL
        END
    );

SET CONSTRAINTS iori.operation_audit_required DEFERRED;

-- +goose StatementBegin
CREATE FUNCTION iori.locate_application(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, name text, created_at timestamptz,
    confirmed boolean, creator_id text, creator_kind text, creator_client_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT a.account_id, a.project_id, a.application_id, a.name, a.created_at, a.confirmed,
        a.creator_id, a.creator_kind, a.creator_client_id
    FROM iori.applications AS a WHERE a.application_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    name text, created_at timestamptz, confirmed boolean, required_platforms text[],
    creator_id text, creator_kind text, creator_client_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
        e.name, e.created_at, e.confirmed AND a.confirmed, e.required_platforms,
        e.creator_id, e.creator_kind, e.creator_client_id
    FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
    WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment_registration(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    created_at timestamptz, confirmed boolean, parent_confirmed boolean,
    creator_id text, creator_kind text, creator_client_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
        e.created_at, e.confirmed, a.confirmed, e.creator_id, e.creator_kind, e.creator_client_id
    FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
    WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.locate_application(text), iori.locate_environment(text),
    iori.locate_environment_registration(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_application(text), iori.locate_environment(text),
    iori.locate_environment_registration(text) TO iori_runtime;

RESET ROLE;
ALTER FUNCTION iori.locate_application(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_environment(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_environment_registration(text) OWNER TO iori_resolver;
