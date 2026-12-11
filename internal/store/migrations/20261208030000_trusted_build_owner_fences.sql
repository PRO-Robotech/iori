-- +goose Up
-- Only the separately installed controller report login receives this group.
-- The group carries no table or schema privileges of its own.
-- +goose StatementBegin
DO $roles$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_barrier_verifier') THEN
        CREATE ROLE iori_barrier_verifier NOLOGIN NOBYPASSRLS;
    END IF;
END;
$roles$;
-- +goose StatementEnd

SET LOCAL ROLE iori_owner;

-- A SECURITY DEFINER caller runs as iori_owner. Use the authenticated session
-- login and reject role configurations that extend this authority to runtime.
-- +goose StatementBegin
CREATE FUNCTION iori.is_barrier_verifier() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog
AS $function$
    SELECT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS verifier
        CROSS JOIN pg_catalog.pg_roles AS login
        WHERE verifier.rolname = 'iori_barrier_verifier' AND login.rolname = session_user
            AND NOT (verifier.rolcanlogin OR verifier.rolsuper OR verifier.rolbypassrls
                OR verifier.rolcreaterole OR verifier.rolcreatedb OR verifier.rolreplication)
            AND login.rolcanlogin AND NOT (login.rolsuper OR login.rolbypassrls
                OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
            AND pg_catalog.pg_has_role(login.oid, verifier.oid, 'USAGE')
            AND pg_catalog.pg_has_role(login.oid, 'iori_runtime', 'USAGE')
            AND NOT pg_catalog.pg_has_role(login.oid, 'iori_owner', 'MEMBER')
            AND NOT pg_catalog.pg_has_role(login.oid, 'iori_resolver', 'MEMBER')
            AND NOT pg_catalog.pg_has_role('iori_runtime', verifier.oid, 'MEMBER')
            AND NOT pg_catalog.pg_has_role('iori_resolver', verifier.oid, 'MEMBER')
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE m.member = verifier.oid)
    );
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.is_barrier_verifier() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.is_barrier_verifier() TO iori_runtime;

ALTER TABLE iori.fence_proofs
    DROP CONSTRAINT fence_proofs_proof_type_check,
    ADD CONSTRAINT fence_proofs_proof_type_check CHECK (proof_type IN ('iori-fence+jwt', 'iori-trusted-build-transition+jwt'));

ALTER TABLE iori.assignment_activations
    ADD COLUMN trusted_build_bundle_digest text,
    ADD COLUMN trusted_build_expires_epoch bigint,
    ADD CONSTRAINT trusted_build_activation_pin CHECK (
        (trusted_build_bundle_digest IS NULL AND trusted_build_expires_epoch IS NULL)
        OR (trusted_build_bundle_digest IS NOT NULL AND trusted_build_bundle_digest COLLATE pg_catalog."C" ~ '^sha256:[0-9a-f]{64}$'
            AND trusted_build_expires_epoch IS NOT NULL AND trusted_build_expires_epoch BETWEEN 1 AND 253402300799));
GRANT SELECT (operation_id, trusted_build_bundle_digest, trusted_build_expires_epoch)
    ON iori.assignment_activations TO iori_runtime;

-- Match fenceproof.TransitionIntent.Digest. These coordinates have ASCII wire
-- alphabets. Key order is JCS and all int64 coordinates are decimal strings.
-- +goose StatementBegin
CREATE FUNCTION iori.trusted_build_transition_digest(installation text, intent iori.trusted_build_transitions)
RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog
AS $function$
    SELECT 'sha256:' || pg_catalog.encode(pg_catalog.sha256(
        pg_catalog.convert_to('iori/trusted-build-transition-intent/v1', 'UTF8') || pg_catalog.decode('00', 'hex')
        || pg_catalog.convert_to(pg_catalog.format(
            '{"address":{"accountId":%s,"applicationId":%s,"environmentId":%s,"projectId":%s},'
            '"assignmentOperationId":%s,"controllerSubjectId":%s,"desiredRevision":"%s","installationId":%s,'
            '"nextPolicy":{"digest":%s,"generation":"%s","id":%s,"revision":%s},'
            '"previousAssignmentGeneration":"%s","previousPolicy":{"digest":%s,"generation":"%s","id":%s,"revision":%s},'
            '"protectedTargetsDigest":%s,"successorGeneration":"%s"}',
            pg_catalog.to_json(intent.account_id), pg_catalog.to_json(intent.application_id),
            pg_catalog.to_json(intent.environment_id), pg_catalog.to_json(intent.project_id),
            pg_catalog.to_json(intent.assignment_operation_id), pg_catalog.to_json(intent.expected_controller),
            intent.expected_revision, pg_catalog.to_json(installation), pg_catalog.to_json(intent.new_policy_digest),
            intent.expected_policy_generation + 1, pg_catalog.to_json(intent.new_policy_id), pg_catalog.to_json(intent.new_policy_revision),
            intent.expected_assignment_generation, pg_catalog.to_json(intent.expected_policy_digest),
            intent.expected_policy_generation, pg_catalog.to_json(intent.expected_policy_id), pg_catalog.to_json(intent.expected_policy_revision),
            pg_catalog.to_json(intent.targets_digest), intent.successor_generation), 'UTF8')
        ), 'hex');
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.trusted_build_transition_digest(text, iori.trusted_build_transitions) FROM PUBLIC;

-- The owner trigger checks the immutable intent while the original activation
-- function holds the Environment lock. The service verifies the signatures and
-- transmits their types and signed digests through the dedicated report login.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.require_trusted_build_owner_fences(
    intent iori.trusted_build_transitions, activation iori.assignment_activations
) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
DECLARE
    installation text := activation.evidence ->> 'transitionInstallationId';
    expected_transition_digest text;
BEGIN
    IF installation IS NULL OR NOT iori.is_barrier_verifier() THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_owner_fences_required',
            MESSAGE = 'trusted-build transition requires an authenticated verifier';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.jsonb_to_recordset(activation.evidence -> 'proofs') AS p(kind text)
        WHERE p.kind IN ('workloads', 'jobs')
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_owner_fences_required',
            MESSAGE = 'trusted-build transition requires a physical owner';
    END IF;

    expected_transition_digest := iori.trusted_build_transition_digest(installation, intent);
    IF EXISTS (
        SELECT FROM pg_catalog.jsonb_to_recordset(activation.evidence -> 'proofs') AS p(
            kind text, proof_type text, transition_digest text, mechanism text)
        WHERE CASE WHEN p.kind IN ('workloads', 'jobs') THEN
            (p.proof_type, p.transition_digest, p.mechanism) IS DISTINCT FROM
                ('iori-trusted-build-transition+jwt', expected_transition_digest, 'fenced_at_owner')
        ELSE p.proof_type IS DISTINCT FROM 'iori-fence+jwt' OR p.transition_digest IS NOT NULL END
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid',
            MESSAGE = 'barrier proof does not bind its trusted-build transition scope';
    END IF;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.activate_assignment_barrier(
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
    transition_installation text;
    transition_bundle_digest text;
    activation_evidence jsonb;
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
    -- The original array form remains available to ordinary barrier callers.
    -- The transition envelope is accepted only from the authenticated report login.
    IF pg_catalog.jsonb_typeof(verified_proofs) = 'object'
        AND verified_proofs ? 'transition_installation_id' THEN
        transition_installation := verified_proofs ->> 'transition_installation_id';
        transition_bundle_digest := verified_proofs ->> 'transition_bundle_digest';
        IF (pg_catalog.jsonb_typeof(verified_proofs -> 'transition_installation_id') = 'string'
            AND transition_installation COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND pg_catalog.jsonb_typeof(verified_proofs -> 'transition_bundle_digest') = 'string'
            AND transition_bundle_digest COLLATE pg_catalog."C" ~ '^sha256:[0-9a-f]{64}$'
            AND verified_proofs - 'transition_installation_id' - 'transition_bundle_digest' - 'proofs' = '{}'::jsonb) IS DISTINCT FROM true THEN
            RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid', MESSAGE = 'invalid transition proof envelope';
        END IF;
        IF NOT iori.is_barrier_verifier() THEN
            RAISE check_violation USING CONSTRAINT = 'trusted_build_owner_fences_required',
                MESSAGE = 'trusted-build transition requires an authenticated verifier';
        END IF;
        IF NOT EXISTS (
            SELECT FROM iori.trusted_build_transitions AS t
            WHERE (t.account_id, t.project_id, t.application_id, t.environment_id, t.successor_generation) =
                  (target_account, target_project, target_application, target_environment, expected_generation)
                AND t.activated_at IS NULL
        ) THEN
            RAISE check_violation USING CONSTRAINT = 'barrier_evidence_valid', MESSAGE = 'transition evidence requires its pending assignment';
        END IF;
        verified_proofs := verified_proofs -> 'proofs';
    END IF;
    IF pg_catalog.jsonb_typeof(verified_proofs) IS DISTINCT FROM 'array' THEN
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
            mechanism text, evidence_ref text, attestation text, proof_type text, transition_digest text)
        ORDER BY p.issuer COLLATE pg_catalog."C",
            COALESCE(p.proof_type, 'iori-fence+jwt') COLLATE pg_catalog."C", p.jti COLLATE pg_catalog."C"
    LOOP
        IF (
            proof.issuer COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND proof.key_id COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND proof.evidence_ref COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND proof.mechanism IN ('fenced_at_owner', 'previous_writer_stopped')
            AND CASE WHEN transition_installation IS NULL THEN
                COALESCE(proof.proof_type, 'iori-fence+jwt') = 'iori-fence+jwt' AND proof.transition_digest IS NULL
            ELSE proof.proof_type IN ('iori-fence+jwt', 'iori-trusted-build-transition+jwt') END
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
        VALUES (proof.issuer, COALESCE(proof.proof_type, 'iori-fence+jwt'), proof.jti::uuid, pg_catalog.decode(proof.claims_digest, 'hex'),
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
    activation_evidence := pg_catalog.jsonb_build_object('observedEpochSeconds', observed_seconds, 'observedNanos', observed_nanos,
        'protectedTargetsDigest', pinned_digest, 'proofs', verified_proofs);
    IF transition_installation IS NOT NULL THEN
        activation_evidence := activation_evidence || pg_catalog.jsonb_build_object('transitionInstallationId', transition_installation);
    END IF;
    INSERT INTO iori.assignment_activations
        (account_id, project_id, application_id, environment_id, generation, activated_at, activated_boundary,
         base_revision, evidence, operation_id, trusted_build_bundle_digest, trusted_build_expires_epoch)
    VALUES (target_account, target_project, target_application, target_environment, expected_generation, activation_time,
        activation_boundary, current_revision, activation_evidence, new_operation_id, transition_bundle_digest,
        CASE WHEN transition_bundle_digest IS NOT NULL THEN earliest_expiry END);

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

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

LOCK TABLE iori.fence_proofs, iori.assignment_activations IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.fence_proofs WHERE proof_type = 'iori-trusted-build-transition+jwt') THEN
        RAISE feature_not_supported USING MESSAGE = 'owner fence rollback requires READ COMMITTED and no accepted trusted-build barriers';
    END IF;
END;
$guard$;
-- +goose StatementEnd
REVOKE SELECT (operation_id, trusted_build_bundle_digest, trusted_build_expires_epoch)
    ON iori.assignment_activations FROM iori_runtime;
ALTER TABLE iori.assignment_activations
    DROP CONSTRAINT trusted_build_activation_pin,
    DROP COLUMN trusted_build_bundle_digest,
    DROP COLUMN trusted_build_expires_epoch;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.activate_assignment_barrier(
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.require_trusted_build_owner_fences(
    intent iori.trusted_build_transitions, activation iori.assignment_activations
) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
BEGIN
    -- The ordinary barrier does not establish that physical owners closed
    -- admission and resolved or fenced old native requests. Qualification must
    -- verify that statement for the bound policy, assignment and target scope.
    RAISE check_violation USING CONSTRAINT = 'trusted_build_owner_fences_required',
        MESSAGE = 'trusted-build owner fence evidence is unavailable';
END;
$function$;
-- +goose StatementEnd

ALTER TABLE iori.fence_proofs
    DROP CONSTRAINT fence_proofs_proof_type_check,
    ADD CONSTRAINT fence_proofs_proof_type_check CHECK (proof_type = 'iori-fence+jwt');
DROP FUNCTION iori.trusted_build_transition_digest(text, iori.trusted_build_transitions);
DROP FUNCTION iori.is_barrier_verifier();

RESET ROLE;
