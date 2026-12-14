-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.operation_receipts
    ADD COLUMN proof_issuer text,
    ADD COLUMN proof_type text,
    ADD COLUMN proof_jti text,
    ADD COLUMN proof_digest bytea,
    ADD COLUMN environment_reference text GENERATED ALWAYS AS (NULLIF(environment_id, '')) STORED,
    DROP CONSTRAINT operation_receipt_environment_fk,
    DROP CONSTRAINT operation_receipt_result_shape,
    ADD CONSTRAINT operation_receipt_application_fk FOREIGN KEY (account_id, project_id, application_id)
        REFERENCES iori.applications (account_id, project_id, application_id) ON DELETE RESTRICT,
    ADD CONSTRAINT operation_receipt_environment_fk
        FOREIGN KEY (account_id, project_id, application_id, environment_reference)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE RESTRICT,
    ADD CONSTRAINT operation_receipt_result_shape CHECK (
        (rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec'
            AND result IN ('saved', 'already_current') AND revision IS NOT NULL)
        OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
            AND result = 'reserved' AND revision IS NULL)
        OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration',
            'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration')
            AND result IN ('confirmed', 'already_confirmed') AND revision IS NULL)
    ),
    ADD CONSTRAINT operation_receipt_registration_address CHECK (
        (environment_id = '') = (rpc = 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration')
    ),
    ADD CONSTRAINT operation_receipt_registration_proof_shape CHECK (
        CASE WHEN rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration',
            'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration') THEN
            proof_issuer IS NOT NULL AND proof_type IS NOT NULL AND proof_jti IS NOT NULL AND proof_digest IS NOT NULL
        ELSE
            proof_issuer IS NULL AND proof_type IS NULL AND proof_jti IS NULL AND proof_digest IS NULL
        END
    );

CREATE TABLE iori.registration_proofs (
    issuer text NOT NULL CHECK (issuer ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    proof_type text NOT NULL CHECK (proof_type = 'iori-registration+jwt'),
    jti text NOT NULL CHECK (jti ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    first_operation_id text NOT NULL,
    PRIMARY KEY (issuer, proof_type, jti),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, first_operation_id)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id)
        ON DELETE RESTRICT
);

ALTER TABLE iori.registration_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.registration_proofs FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.registration_proofs TO iori_owner USING (true);

-- Confirmation writes use the existing scoped receipt path. The runtime cannot
-- update registration flags or write proof bindings directly.
-- +goose StatementBegin
CREATE FUNCTION iori.apply_registration_confirmation() RETURNS trigger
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

REVOKE EXECUTE ON FUNCTION iori.apply_registration_confirmation() FROM PUBLIC;

CREATE TRIGGER apply_registration_confirmation AFTER INSERT ON iori.operation_receipts FOR EACH ROW
    WHEN (NEW.rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration',
        'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration'))
    EXECUTE FUNCTION iori.apply_registration_confirmation();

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

REVOKE EXECUTE ON FUNCTION iori.locate_environment_registration(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_environment_registration(text) TO iori_runtime;

RESET ROLE;
ALTER FUNCTION iori.locate_environment_registration(text) OWNER TO iori_resolver;

-- +goose Down
DROP FUNCTION iori.locate_environment_registration(text);

SET LOCAL ROLE iori_owner;

DROP TRIGGER apply_registration_confirmation ON iori.operation_receipts;
DROP FUNCTION iori.apply_registration_confirmation();
DROP TABLE iori.registration_proofs;

DELETE FROM iori.audit_events AS a USING iori.operation_receipts AS r
    WHERE a.operation_id = r.operation_id AND r.result IN ('confirmed', 'already_confirmed');
DELETE FROM iori.operation_receipts WHERE result IN ('confirmed', 'already_confirmed');
SET CONSTRAINTS iori.operation_audit_required IMMEDIATE;

ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT operation_receipt_application_fk,
    DROP CONSTRAINT operation_receipt_environment_fk,
    DROP CONSTRAINT operation_receipt_registration_address,
    DROP CONSTRAINT operation_receipt_registration_proof_shape,
    DROP CONSTRAINT operation_receipt_result_shape,
    DROP COLUMN environment_reference,
    DROP COLUMN proof_issuer,
    DROP COLUMN proof_type,
    DROP COLUMN proof_jti,
    DROP COLUMN proof_digest,
    ADD CONSTRAINT operation_receipt_environment_fk FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE RESTRICT,
    ADD CONSTRAINT operation_receipt_result_shape CHECK (
        (rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec'
            AND result IN ('saved', 'already_current') AND revision IS NOT NULL)
        OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
            AND result = 'reserved' AND revision IS NULL)
    );

SET CONSTRAINTS iori.operation_audit_required DEFERRED;
RESET ROLE;
