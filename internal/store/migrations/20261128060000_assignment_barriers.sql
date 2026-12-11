-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.assignment_generations ADD COLUMN requested_boundary timestamptz;
ALTER TABLE iori.assignment_generations
    ALTER COLUMN requested_boundary SET DEFAULT pg_catalog.date_trunc('milliseconds', pg_catalog.clock_timestamp());

ALTER TABLE iori.assignment_activations
    ADD COLUMN operation_id text,
    ADD COLUMN activated_boundary timestamptz,
    ADD CONSTRAINT barrier_activation_identity
        UNIQUE (account_id, project_id, application_id, environment_id, generation, operation_id, activated_at);

GRANT SELECT (activated_boundary) ON iori.assignment_activations TO iori_runtime;

ALTER TABLE iori.operation_receipts
    ADD COLUMN barrier_generation bigint,
    DROP CONSTRAINT operation_receipt_result_shape,
    ADD CONSTRAINT operation_receipt_result_shape CHECK (
        CASE rpc
            WHEN 'kacho.cloud.iori.v1.InternalControllerService.ReportAssignmentBarrier' THEN
                result = 'activated' AND audience = 'private' AND subject_kind = 'service_account'
                AND assignment_generation IS NULL AND barrier_generation IS NOT NULL
            WHEN 'kacho.cloud.iori.v1.EnvironmentService.AssignController' THEN
                result = 'requested' AND audience = 'public' AND revision IS NULL
                AND assignment_generation IS NOT NULL AND barrier_generation IS NULL
            ELSE assignment_generation IS NULL AND barrier_generation IS NULL AND (
                (rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec'
                    AND result IN ('saved', 'already_current') AND revision IS NOT NULL)
                OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
                    AND result = 'reserved' AND revision IS NULL)
                OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration',
                    'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration')
                    AND result IN ('confirmed', 'already_confirmed') AND revision IS NULL)
            )
        END
    ),
    ADD CONSTRAINT barrier_receipt_identity
        UNIQUE (account_id, project_id, application_id, environment_id, barrier_generation, operation_id, committed_at),
    ADD CONSTRAINT barrier_receipt_activation_fk
        FOREIGN KEY (account_id, project_id, application_id, environment_id, barrier_generation, operation_id, committed_at)
        REFERENCES iori.assignment_activations (account_id, project_id, application_id, environment_id, generation, operation_id, activated_at);

ALTER TABLE iori.assignment_activations
    ADD CONSTRAINT barrier_activation_receipt_required
        FOREIGN KEY (account_id, project_id, application_id, environment_id, generation, operation_id, activated_at)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, barrier_generation, operation_id, committed_at)
        DEFERRABLE INITIALLY DEFERRED;

CREATE POLICY barrier_receipt_guard ON iori.operation_receipts AS RESTRICTIVE FOR INSERT TO iori_runtime
    WITH CHECK (rpc <> 'kacho.cloud.iori.v1.InternalControllerService.ReportAssignmentBarrier');

CREATE TABLE iori.barrier_receipt_keys (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    subject_id text NOT NULL,
    idempotency_key text NOT NULL CHECK (idempotency_key <> ''),
    operation_id text NOT NULL,
    PRIMARY KEY (account_id, project_id, application_id, environment_id, subject_id, idempotency_key),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, operation_id)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id) ON DELETE RESTRICT
);

CREATE TABLE iori.fence_proofs (
    issuer text NOT NULL,
    proof_type text NOT NULL CHECK (proof_type = 'iori-fence+jwt'),
    jti uuid NOT NULL,
    claims_digest bytea NOT NULL CHECK (octet_length(claims_digest) = 32),
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    generation bigint NOT NULL,
    PRIMARY KEY (issuer, proof_type, jti),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, generation)
        REFERENCES iori.assignment_activations (account_id, project_id, application_id, environment_id, generation)
        DEFERRABLE INITIALLY DEFERRED
);

ALTER TABLE iori.barrier_receipt_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.barrier_receipt_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.fence_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.fence_proofs FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.barrier_receipt_keys TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.fence_proofs TO iori_owner USING (true);

-- +goose StatementBegin
CREATE FUNCTION iori.replay_assignment_barrier(
    target_account text, target_project text, target_application text, target_environment text,
    raw_controller text, expected_generation bigint, receipt_subject text, receipt_owner_account text,
    receipt_key text, receipt_hash bytea, receipt_rule_version bigint
) RETURNS text
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    local_confirmed boolean;
    current_controller text;
    current_generation bigint;
    active_generation bigint;
    accepted iori.operation_receipts%ROWTYPE;
    key_exists boolean;
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'assignment barrier requires READ COMMITTED';
    END IF;
    IF target_account IS DISTINCT FROM pg_catalog.current_setting('iori.account_id', true)
        OR target_project IS DISTINCT FROM pg_catalog.current_setting('iori.project_id', true)
        OR receipt_subject <> 'service_account:' || raw_controller THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_current_controller', MESSAGE = 'current controller scope required';
    END IF;

    SELECT l.confirmed INTO local_confirmed
    FROM iori.lock_environment(target_account, target_project, target_application, target_environment) AS l;
    SELECT h.latest_generation, h.active_generation, h.controller_subject_id
    INTO current_generation, active_generation, current_controller
    FROM iori.assignment_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
        (target_account, target_project, target_application, target_environment);
    IF local_confirmed IS DISTINCT FROM true OR current_controller IS DISTINCT FROM raw_controller THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_current_controller', MESSAGE = 'current controller scope required';
    END IF;
    SELECT r.* INTO accepted FROM iori.operation_receipts AS r
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
        (target_account, target_project, target_application, target_environment)
        AND r.rpc = 'kacho.cloud.iori.v1.InternalControllerService.ReportAssignmentBarrier'
        AND r.subject_id = receipt_subject AND (
            r.idempotency_key = receipt_key OR r.operation_id = (
                SELECT k.operation_id FROM iori.barrier_receipt_keys AS k
                WHERE (k.account_id, k.project_id, k.application_id, k.environment_id, k.subject_id, k.idempotency_key) =
                    (target_account, target_project, target_application, target_environment, receipt_subject, receipt_key)
            )
        );
    key_exists := FOUND;
    IF NOT key_exists THEN
        IF current_generation <> expected_generation THEN
            RAISE check_violation USING CONSTRAINT = 'barrier_current_prerequisites', MESSAGE = 'assignment generation changed';
        END IF;
        IF active_generation IS DISTINCT FROM current_generation THEN
            RETURN NULL;
        END IF;
        SELECT r.* INTO accepted FROM iori.operation_receipts AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.barrier_generation) =
            (target_account, target_project, target_application, target_environment, current_generation);
        IF NOT FOUND THEN
            RAISE check_violation USING CONSTRAINT = 'barrier_current_prerequisites', MESSAGE = 'generation is already active';
        END IF;
    END IF;
    IF accepted.owner_account_id <> receipt_owner_account OR accepted.subject_id <> receipt_subject THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_current_controller', MESSAGE = 'current controller scope required';
    END IF;
    IF accepted.request_hash <> receipt_hash OR accepted.rule_version <> receipt_rule_version THEN
        IF key_exists THEN
            RAISE check_violation USING CONSTRAINT = 'barrier_receipt_key', MESSAGE = 'barrier key is already bound';
        END IF;
        RAISE check_violation USING CONSTRAINT = 'barrier_current_prerequisites', MESSAGE = 'generation is already active';
    END IF;
    IF current_generation <> expected_generation OR accepted.barrier_generation <> current_generation
        OR active_generation IS DISTINCT FROM current_generation THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_current_prerequisites', MESSAGE = 'assignment generation changed';
    END IF;
    IF NOT key_exists THEN
        INSERT INTO iori.barrier_receipt_keys
            (account_id, project_id, application_id, environment_id, subject_id, idempotency_key, operation_id)
        VALUES (target_account, target_project, target_application, target_environment, receipt_subject, receipt_key, accepted.operation_id);
    END IF;
    RETURN accepted.operation_id;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.activate_assignment_barrier(
    target_account text, target_project text, target_application text, target_environment text,
    raw_controller text, expected_generation bigint, expected_revision bigint, pinned_digest text,
    observed_seconds bigint, observed_nanos integer, verified_proofs jsonb,
    new_operation_id text, receipt_subject text, receipt_client text, receipt_owner_account text,
    receipt_key text, receipt_hash bytea, receipt_rule_version bigint, new_request_id text
) RETURNS text
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    existing_operation text;
    current_revision bigint;
    requested_boundary timestamptz;
    pinned_targets jsonb;
    targets_digest text;
    proof_targets jsonb;
    actual_observation numeric;
    proof record;
    activation_time timestamptz;
    activation_boundary timestamptz;
    now_epoch numeric;
    earliest_expiry bigint;
BEGIN
    existing_operation := iori.replay_assignment_barrier(target_account, target_project, target_application,
        target_environment, raw_controller, expected_generation, receipt_subject, receipt_owner_account,
        receipt_key, receipt_hash, receipt_rule_version);
    IF existing_operation IS NOT NULL THEN
        RETURN existing_operation;
    END IF;

    SELECT h.revision INTO current_revision FROM iori.spec_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
        (target_account, target_project, target_application, target_environment);
    SELECT COALESCE(g.requested_boundary, g.requested_at + interval '1 second'), g.targets, g.targets_digest
    INTO requested_boundary, pinned_targets, targets_digest
    FROM iori.assignment_generations AS g
    WHERE (g.account_id, g.project_id, g.application_id, g.environment_id, g.generation) =
        (target_account, target_project, target_application, target_environment, expected_generation);
    IF COALESCE(current_revision, 0) <> expected_revision OR targets_digest IS DISTINCT FROM pinned_digest THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_current_prerequisites', MESSAGE = 'declaration revision or pinned plan changed';
    END IF;
    IF pg_catalog.jsonb_typeof(verified_proofs) <> 'array' THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid', MESSAGE = 'invalid barrier proof set';
    END IF;
    IF pg_catalog.jsonb_array_length(verified_proofs) <> pg_catalog.jsonb_array_length(pinned_targets) THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_current_prerequisites', MESSAGE = 'incomplete barrier proof set';
    END IF;
    SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('kind', p.kind, 'targetId', p.target_id)
        ORDER BY p.kind COLLATE pg_catalog."C", p.target_id COLLATE pg_catalog."C") INTO proof_targets
    FROM pg_catalog.jsonb_to_recordset(verified_proofs) AS p(kind text, target_id text);
    IF proof_targets IS DISTINCT FROM pinned_targets THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_current_prerequisites', MESSAGE = 'barrier proofs do not cover the pinned plan';
    END IF;

    actual_observation := observed_seconds::numeric + observed_nanos::numeric / 1000000000;
    now_epoch := EXTRACT(EPOCH FROM pg_catalog.clock_timestamp());
    IF observed_nanos NOT BETWEEN 0 AND 999999999
        OR observed_nanos % 1000000 <> 0
        OR actual_observation < EXTRACT(EPOCH FROM requested_boundary) OR actual_observation > now_epoch + 5 THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid', MESSAGE = 'invalid barrier observation time';
    END IF;

    -- Identical lock order across independent environments for the global proof IDs.
    FOR proof IN
        SELECT p.* FROM pg_catalog.jsonb_to_recordset(verified_proofs) AS p(
            issuer text, key_id text, jti text, claims_digest text, issued_epoch bigint, expires_epoch bigint,
            mechanism text, evidence_ref text, attestation text)
        ORDER BY p.issuer COLLATE pg_catalog."C", p.jti COLLATE pg_catalog."C"
    LOOP
        IF (
            proof.issuer COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND proof.key_id COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND proof.evidence_ref COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND proof.mechanism IN ('fenced_at_owner', 'previous_writer_stopped')
            AND proof.jti COLLATE pg_catalog."C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            AND proof.claims_digest COLLATE pg_catalog."C" ~ '^[0-9a-f]{64}$'
            AND pg_catalog.octet_length(proof.attestation) BETWEEN 1 AND 4096
            AND proof.issued_epoch BETWEEN 0 AND 9007199254740991
            AND proof.expires_epoch BETWEEN 0 AND 9007199254740991
            AND proof.expires_epoch::numeric - proof.issued_epoch::numeric BETWEEN 1 AND 300
            AND proof.issued_epoch <= now_epoch + 5 AND proof.expires_epoch > now_epoch
            AND actual_observation <= proof.issued_epoch::numeric + 5
        ) IS DISTINCT FROM true THEN
            RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid', MESSAGE = 'invalid barrier proof metadata';
        END IF;
        earliest_expiry := LEAST(earliest_expiry, proof.expires_epoch);
        INSERT INTO iori.fence_proofs
            (issuer, proof_type, jti, claims_digest, account_id, project_id, application_id, environment_id, generation)
        VALUES (proof.issuer, 'iori-fence+jwt', proof.jti::uuid, pg_catalog.decode(proof.claims_digest, 'hex'),
            target_account, target_project, target_application, target_environment, expected_generation)
        ON CONFLICT (issuer, proof_type, jti) DO NOTHING;
        IF NOT FOUND THEN
            RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid', MESSAGE = 'barrier proof ID is already bound';
        END IF;
    END LOOP;

    activation_time := pg_catalog.clock_timestamp();
    IF EXTRACT(EPOCH FROM activation_time) >= earliest_expiry THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid', MESSAGE = 'barrier proof expired before activation';
    END IF;
    activation_boundary := pg_catalog.date_trunc('milliseconds', activation_time);
    activation_time := pg_catalog.date_trunc('second', activation_time);
    INSERT INTO iori.assignment_activations
        (account_id, project_id, application_id, environment_id, generation, activated_at, activated_boundary, base_revision, evidence, operation_id)
    VALUES (target_account, target_project, target_application, target_environment, expected_generation, activation_time,
        activation_boundary, current_revision, pg_catalog.jsonb_build_object('observedEpochSeconds', observed_seconds, 'observedNanos', observed_nanos,
            'protectedTargetsDigest', pinned_digest, 'proofs', verified_proofs), new_operation_id);

    UPDATE iori.assignment_heads AS h SET active_generation = expected_generation
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
        (target_account, target_project, target_application, target_environment);

    INSERT INTO iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id,
        idempotency_key, subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at,
        result, revision, owner_account_id, barrier_generation)
    VALUES (target_account, target_project, target_application, target_environment, new_operation_id,
        receipt_key, receipt_subject, 'service_account', receipt_client,
        'kacho.cloud.iori.v1.InternalControllerService.ReportAssignmentBarrier', 'private', receipt_hash, receipt_rule_version,
        activation_time, 'activated', current_revision, receipt_owner_account, expected_generation);
    INSERT INTO iori.audit_events (account_id, project_id, application_id, environment_id, operation_id, request_id)
    VALUES (target_account, target_project, target_application, target_environment, new_operation_id, new_request_id);
    RETURN new_operation_id;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.replay_assignment_barrier(text, text, text, text, text, bigint, text, text, text, bytea, bigint) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION iori.activate_assignment_barrier(text, text, text, text, text, bigint, bigint, text, bigint, integer,
    jsonb, text, text, text, text, text, bytea, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.replay_assignment_barrier(text, text, text, text, text, bigint, text, text, text, bytea, bigint) TO iori_runtime;
GRANT EXECUTE ON FUNCTION iori.activate_assignment_barrier(text, text, text, text, text, bigint, bigint, text, bigint, integer,
    jsonb, text, text, text, text, text, bytea, bigint, text) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

-- Hold the activation table through the schema change so a concurrent activation
-- cannot commit between the guard and removal of its receipt constraints.
LOCK TABLE iori.assignment_activations IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT 1 FROM iori.assignment_activations WHERE operation_id IS NOT NULL) THEN
        RAISE feature_not_supported USING MESSAGE = 'barrier migration requires READ COMMITTED and no accepted barriers for rollback';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP FUNCTION iori.activate_assignment_barrier(text, text, text, text, text, bigint, bigint, text, bigint, integer,
    jsonb, text, text, text, text, text, bytea, bigint, text);
DROP FUNCTION iori.replay_assignment_barrier(text, text, text, text, text, bigint, text, text, text, bytea, bigint);
DROP POLICY barrier_receipt_guard ON iori.operation_receipts;
DROP TABLE iori.barrier_receipt_keys;
DROP TABLE iori.fence_proofs;

ALTER TABLE iori.assignment_activations DROP CONSTRAINT barrier_activation_receipt_required;
ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT barrier_receipt_activation_fk,
    DROP CONSTRAINT barrier_receipt_identity;

ALTER TABLE iori.assignment_activations
    DROP CONSTRAINT barrier_activation_identity,
    DROP COLUMN operation_id,
    DROP COLUMN activated_boundary;

ALTER TABLE iori.assignment_generations DROP COLUMN requested_boundary;

ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT operation_receipt_result_shape,
    DROP COLUMN barrier_generation,
    ADD CONSTRAINT operation_receipt_result_shape CHECK (
        CASE WHEN rpc = 'kacho.cloud.iori.v1.EnvironmentService.AssignController' THEN
            result = 'requested' AND revision IS NULL AND assignment_generation IS NOT NULL AND audience = 'public'
        ELSE assignment_generation IS NULL AND (
            (rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec'
                AND result IN ('saved', 'already_current') AND revision IS NOT NULL)
            OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
                AND result = 'reserved' AND revision IS NULL)
            OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration',
                'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration')
                AND result IN ('confirmed', 'already_confirmed') AND revision IS NULL)
        ) END
    );

RESET ROLE;
