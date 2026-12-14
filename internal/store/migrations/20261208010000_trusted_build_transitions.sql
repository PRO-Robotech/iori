-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.environments
    ADD COLUMN trusted_build_policy_digest text NOT NULL DEFAULT '',
    ADD CONSTRAINT trusted_build_policy_digest_shape CHECK (
        trusted_build_policy_digest = '' OR (trusted_build_policy_id <> ''
            AND trusted_build_policy_digest COLLATE pg_catalog."C" ~ '^sha256:[0-9a-f]{64}$')
    );

CREATE TABLE iori.trusted_build_transitions (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    expected_policy_generation bigint NOT NULL CHECK (expected_policy_generation BETWEEN 0 AND 9223372036854775806),
    expected_policy_id text NOT NULL,
    expected_policy_revision text NOT NULL,
    expected_policy_digest text NOT NULL,
    expected_assignment_generation bigint NOT NULL CHECK (expected_assignment_generation BETWEEN 1 AND 9223372036854775806),
    expected_controller text NOT NULL,
    expected_revision bigint NOT NULL CHECK (expected_revision >= 0),
    new_policy_id text NOT NULL,
    new_policy_revision text NOT NULL,
    new_policy_digest text NOT NULL,
    staged_by text NOT NULL DEFAULT session_user,
    staged_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    successor_generation bigint,
    assignment_operation_id text,
    assignment_requested_at timestamptz,
    targets_digest text,
    activation_operation_id text,
    activated_at timestamptz,
    PRIMARY KEY (account_id, project_id, application_id, environment_id, expected_policy_generation),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, expected_assignment_generation, expected_controller)
        REFERENCES iori.assignment_generations (account_id, project_id, application_id, environment_id, generation, controller_subject_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, successor_generation, assignment_operation_id, assignment_requested_at)
        REFERENCES iori.assignment_generations (account_id, project_id, application_id, environment_id, generation, operation_id, requested_at),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, successor_generation, activation_operation_id, activated_at)
        REFERENCES iori.assignment_activations (account_id, project_id, application_id, environment_id, generation, operation_id, activated_at),
    CONSTRAINT trusted_build_transition_policy_shape CHECK (
        (new_policy_id = '' AND new_policy_revision = '' AND new_policy_digest = '')
        OR (new_policy_id COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
            AND new_policy_revision COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
            AND new_policy_digest COLLATE pg_catalog."C" ~ '^sha256:[0-9a-f]{64}$')
    ),
    CONSTRAINT trusted_build_transition_successor_shape CHECK (
        (successor_generation IS NULL AND assignment_operation_id IS NULL AND assignment_requested_at IS NULL AND targets_digest IS NULL)
        OR (successor_generation IS NOT NULL AND successor_generation = expected_assignment_generation + 1
            AND assignment_operation_id IS NOT NULL AND assignment_requested_at IS NOT NULL
            AND targets_digest IS NOT NULL AND targets_digest COLLATE pg_catalog."C" ~ '^sha256:[0-9a-f]{64}$')
    ),
    CONSTRAINT trusted_build_transition_activation_shape CHECK (
        (activation_operation_id IS NULL AND activated_at IS NULL)
        OR (successor_generation IS NOT NULL AND activation_operation_id IS NOT NULL AND activated_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX trusted_build_transition_open_idx ON iori.trusted_build_transitions
    (account_id, project_id, application_id, environment_id) WHERE activated_at IS NULL;
ALTER TABLE iori.trusted_build_transitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.trusted_build_transitions FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.trusted_build_transitions TO iori_owner USING (true);
CREATE POLICY environment_scope ON iori.trusted_build_transitions FOR SELECT TO iori_runtime USING (
    (account_id, project_id, application_id, environment_id) =
    (pg_catalog.current_setting('iori.account_id', true), pg_catalog.current_setting('iori.project_id', true),
        pg_catalog.current_setting('iori.application_id', true), pg_catalog.current_setting('iori.environment_id', true))
);
-- Runtime sees transition presence and published epoch in an exact Environment.
GRANT SELECT (account_id, project_id, application_id, environment_id, expected_policy_generation,
    activated_at) ON iori.trusted_build_transitions TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.stage_trusted_build_transition(
    target_account text, target_project text, target_application text, target_environment text,
    old_policy_id text, old_policy_revision text, old_policy_digest text, old_policy_generation bigint,
    old_assignment_generation bigint, desired_revision bigint, policy_id text, policy_revision text, policy_digest text
) RETURNS timestamptz
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    env iori.environments%ROWTYPE;
    head iori.assignment_heads%ROWTYPE;
    intent iori.trusted_build_transitions%ROWTYPE;
    local_confirmed boolean;
    current_revision bigint;
    caller_account text := pg_catalog.current_setting('iori.account_id', true);
    caller_project text := pg_catalog.current_setting('iori.project_id', true);
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'trusted-build staging requires READ COMMITTED';
    END IF;
    -- Set the exact scope for the existing parent/Environment lock, then
    -- restore the caller's transaction scope while retaining the row lock.
    PERFORM pg_catalog.set_config('iori.account_id', target_account, true),
        pg_catalog.set_config('iori.project_id', target_project, true);
    SELECT l.confirmed INTO local_confirmed
    FROM iori.lock_environment(target_account, target_project, target_application, target_environment) AS l;
    PERFORM pg_catalog.set_config('iori.account_id', COALESCE(caller_account, ''), true),
        pg_catalog.set_config('iori.project_id', COALESCE(caller_project, ''), true);
    IF local_confirmed IS DISTINCT FROM true THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_basis', MESSAGE = 'confirmed Environment required';
    END IF;

    SELECT t.* INTO intent FROM iori.trusted_build_transitions AS t
    WHERE (t.account_id, t.project_id, t.application_id, t.environment_id, t.expected_policy_generation) =
          (target_account, target_project, target_application, target_environment, old_policy_generation);
    IF FOUND THEN
        IF (intent.expected_policy_id, intent.expected_policy_revision, intent.expected_policy_digest,
            intent.expected_assignment_generation, intent.expected_revision,
            intent.new_policy_id, intent.new_policy_revision, intent.new_policy_digest) =
           (old_policy_id, old_policy_revision, old_policy_digest, old_assignment_generation, desired_revision,
            policy_id, policy_revision, policy_digest) THEN
            RETURN intent.staged_at;
        END IF;
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_basis', MESSAGE = 'policy generation already has an intent';
    END IF;

    SELECT e.* INTO STRICT env FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
          (target_account, target_project, target_application, target_environment);
    SELECT h.* INTO head FROM iori.assignment_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
          (target_account, target_project, target_application, target_environment);
    SELECT h.revision INTO current_revision FROM iori.spec_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
          (target_account, target_project, target_application, target_environment);
    IF (env.trusted_build_policy_id, env.trusted_build_policy_revision, env.trusted_build_policy_digest, env.trusted_build_generation,
        head.latest_generation, head.active_generation, COALESCE(current_revision, 0))
        IS DISTINCT FROM (old_policy_id, old_policy_revision, old_policy_digest, old_policy_generation,
            old_assignment_generation, old_assignment_generation, desired_revision) THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_basis', MESSAGE = 'trusted-build transition base changed';
    END IF;
    IF (policy_id, policy_revision) = (old_policy_id, old_policy_revision)
        AND (old_policy_digest <> '' OR (policy_digest = '' AND (old_policy_generation = 0 OR EXISTS (
            SELECT FROM iori.trusted_build_transitions AS t
            WHERE (t.account_id, t.project_id, t.application_id, t.environment_id, t.expected_policy_generation) =
                  (target_account, target_project, target_application, target_environment, old_policy_generation - 1)
                AND t.activated_at IS NOT NULL
        )))) THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_policy_shape', MESSAGE = 'policy is current or requires another revision';
    END IF;
    IF EXISTS (
        SELECT FROM iori.trusted_build_transitions AS t
        WHERE (t.account_id, t.project_id, t.application_id, t.environment_id, t.new_policy_id, t.new_policy_revision) =
              (target_account, target_project, target_application, target_environment, policy_id, policy_revision)
            AND t.new_policy_digest <> policy_digest
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_policy_shape', MESSAGE = 'policy revision was bound to a different digest';
    END IF;

    INSERT INTO iori.trusted_build_transitions (
        account_id, project_id, application_id, environment_id,
        expected_policy_id, expected_policy_revision, expected_policy_digest, expected_policy_generation,
        expected_assignment_generation, expected_controller, expected_revision,
        new_policy_id, new_policy_revision, new_policy_digest)
    VALUES (target_account, target_project, target_application, target_environment,
        old_policy_id, old_policy_revision, old_policy_digest, old_policy_generation, old_assignment_generation,
        head.controller_subject_id, desired_revision, policy_id, policy_revision, policy_digest)
    RETURNING staged_at INTO intent.staged_at;
    RETURN intent.staged_at;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.stage_trusted_build_transition(text, text, text, text, text, text, text, bigint,
    bigint, bigint, text, text, text) FROM PUBLIC;

-- RequestAssignment holds the Environment lock and has checked its ordinary
-- assignment and revision CAS before inserting the successor.
-- +goose StatementBegin
CREATE FUNCTION iori.bind_trusted_build_successor() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
DECLARE
    intent iori.trusted_build_transitions%ROWTYPE;
    predecessor_targets jsonb;
BEGIN
    SELECT t.* INTO intent FROM iori.trusted_build_transitions AS t
    WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        AND t.activated_at IS NULL;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT g.targets INTO STRICT predecessor_targets FROM iori.assignment_generations AS g
    WHERE (g.account_id, g.project_id, g.application_id, g.environment_id, g.generation) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, intent.expected_assignment_generation);
    IF intent.successor_generation IS NOT NULL OR NEW.generation <> intent.expected_assignment_generation + 1
        OR NEW.controller_subject_id <> intent.expected_controller OR COALESCE(NEW.base_revision, 0) <> intent.expected_revision
        OR NOT (NEW.targets @> predecessor_targets) THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_basis', MESSAGE = 'assignment does not cover the staged transition';
    END IF;
    UPDATE iori.trusted_build_transitions AS t
    SET successor_generation = NEW.generation, assignment_operation_id = NEW.operation_id,
        assignment_requested_at = NEW.requested_at, targets_digest = NEW.targets_digest
    WHERE (t.account_id, t.project_id, t.application_id, t.environment_id, t.expected_policy_generation) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, intent.expected_policy_generation);
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.bind_trusted_build_successor() FROM PUBLIC;
CREATE TRIGGER bind_trusted_build_successor AFTER INSERT ON iori.assignment_generations
    FOR EACH ROW EXECUTE FUNCTION iori.bind_trusted_build_successor();

-- Protect both a declaration head and an already_current receipt. The deferred
-- receipt check also applies to older servers and has no effect on replay.
-- +goose StatementBegin
CREATE FUNCTION iori.guard_trusted_build_freeze() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    -- The Environment row lock serializes writers with staging. Fixed
    -- snapshots could still miss an intent that committed while waiting.
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'declaration writes require READ COMMITTED';
    END IF;
    PERFORM FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;
    IF EXISTS (
        SELECT FROM iori.trusted_build_transitions AS t
        WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) =
              (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND t.activated_at IS NULL
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_open', MESSAGE = 'declaration is frozen for a trusted-build transition';
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.guard_trusted_build_freeze() FROM PUBLIC;
CREATE TRIGGER guard_trusted_build_head BEFORE INSERT OR UPDATE OF revision ON iori.spec_heads
    FOR EACH ROW EXECUTE FUNCTION iori.guard_trusted_build_freeze();
CREATE CONSTRAINT TRIGGER guard_trusted_build_receipt AFTER INSERT ON iori.operation_receipts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (NEW.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec')
    EXECUTE FUNCTION iori.guard_trusted_build_freeze();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.advance_trusted_build_generation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF (NEW.trusted_build_policy_id, NEW.trusted_build_policy_revision, NEW.trusted_build_policy_digest, NEW.trusted_build_generation)
            IS NOT DISTINCT FROM ('', '', '', 0::bigint) THEN
            RETURN NEW;
        END IF;
    ELSIF (NEW.trusted_build_policy_id, NEW.trusted_build_policy_revision, NEW.trusted_build_policy_digest, NEW.trusted_build_generation)
        IS NOT DISTINCT FROM (OLD.trusted_build_policy_id, OLD.trusted_build_policy_revision, OLD.trusted_build_policy_digest, OLD.trusted_build_generation) THEN
        RETURN NEW;
    ELSIF pg_catalog.pg_trigger_depth() = 2 AND EXISTS (
        SELECT FROM iori.trusted_build_transitions AS t
        JOIN iori.assignment_heads AS h USING (account_id, project_id, application_id, environment_id)
        WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) =
              (OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id)
            AND (t.expected_policy_id, t.expected_policy_revision, t.expected_policy_digest, t.expected_policy_generation) =
                (OLD.trusted_build_policy_id, OLD.trusted_build_policy_revision, OLD.trusted_build_policy_digest, OLD.trusted_build_generation)
            AND (t.new_policy_id, t.new_policy_revision, t.new_policy_digest, t.expected_policy_generation + 1) =
                (NEW.trusted_build_policy_id, NEW.trusted_build_policy_revision, NEW.trusted_build_policy_digest, NEW.trusted_build_generation)
            AND t.successor_generation = h.latest_generation AND t.expected_assignment_generation = h.active_generation
            AND t.activated_at IS NOT NULL
    ) THEN
        RETURN NEW;
    END IF;
    RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_required', MESSAGE = 'policy changes require a trusted-build barrier';
END;
$function$;
-- +goose StatementEnd
DROP TRIGGER advance_trusted_build_generation ON iori.environments;
CREATE TRIGGER advance_trusted_build_generation BEFORE INSERT OR UPDATE OF trusted_build_policy_id,
    trusted_build_policy_revision, trusted_build_generation, trusted_build_policy_digest ON iori.environments
    FOR EACH ROW EXECUTE FUNCTION iori.advance_trusted_build_generation();

-- +goose StatementBegin
CREATE FUNCTION iori.require_trusted_build_owner_fences(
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
REVOKE EXECUTE ON FUNCTION iori.require_trusted_build_owner_fences(iori.trusted_build_transitions, iori.assignment_activations) FROM PUBLIC;

-- Runs inside activate_assignment_barrier after its replay, CAS, coverage, JTI
-- and freshness checks. The deferred activation FK requires the same receipt.
-- +goose StatementBegin
CREATE FUNCTION iori.apply_trusted_build_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
DECLARE
    intent iori.trusted_build_transitions%ROWTYPE;
    env iori.environments%ROWTYPE;
    head iori.assignment_heads%ROWTYPE;
BEGIN
    SELECT t.* INTO intent FROM iori.trusted_build_transitions AS t
    WHERE (t.account_id, t.project_id, t.application_id, t.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        AND t.activated_at IS NULL;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT e.* INTO STRICT env FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
    SELECT h.* INTO STRICT head FROM iori.assignment_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
    IF (env.trusted_build_policy_id, env.trusted_build_policy_revision, env.trusted_build_policy_digest, env.trusted_build_generation,
        head.latest_generation, head.active_generation, head.controller_subject_id,
        NEW.generation, COALESCE(NEW.base_revision, 0), NEW.evidence ->> 'protectedTargetsDigest')
        IS DISTINCT FROM (intent.expected_policy_id, intent.expected_policy_revision, intent.expected_policy_digest, intent.expected_policy_generation,
            intent.successor_generation, intent.expected_assignment_generation, intent.expected_controller,
            intent.successor_generation, intent.expected_revision, intent.targets_digest)
        OR NEW.operation_id IS NULL THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_transition_basis', MESSAGE = 'barrier does not bind the staged transition';
    END IF;
    IF EXISTS (
        SELECT FROM pg_catalog.jsonb_to_recordset(NEW.evidence -> 'proofs') AS p(kind text, mechanism text)
        WHERE p.kind IN ('workloads', 'jobs') AND p.mechanism IS DISTINCT FROM 'fenced_at_owner'
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'trusted_build_owner_fences_required', MESSAGE = 'physical owner fence evidence is required';
    END IF;
    PERFORM iori.require_trusted_build_owner_fences(intent, NEW);

    UPDATE iori.trusted_build_transitions AS t
    SET activation_operation_id = NEW.operation_id, activated_at = NEW.activated_at
    WHERE (t.account_id, t.project_id, t.application_id, t.environment_id, t.expected_policy_generation) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, intent.expected_policy_generation);
    UPDATE iori.environments AS e
    SET trusted_build_policy_id = intent.new_policy_id, trusted_build_policy_revision = intent.new_policy_revision,
        trusted_build_policy_digest = intent.new_policy_digest, trusted_build_generation = intent.expected_policy_generation + 1
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.apply_trusted_build_transition() FROM PUBLIC;
CREATE TRIGGER apply_trusted_build_transition AFTER INSERT ON iori.assignment_activations
    FOR EACH ROW EXECUTE FUNCTION iori.apply_trusted_build_transition();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.environments, iori.trusted_build_transitions IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.trusted_build_transitions)
        OR EXISTS (SELECT FROM iori.environments WHERE trusted_build_generation > 0) THEN
        RAISE feature_not_supported USING MESSAGE = 'trusted-build transition rollback requires READ COMMITTED and no policy history';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP TRIGGER apply_trusted_build_transition ON iori.assignment_activations;
DROP FUNCTION iori.apply_trusted_build_transition();
DROP FUNCTION iori.require_trusted_build_owner_fences(iori.trusted_build_transitions, iori.assignment_activations);
DROP TRIGGER guard_trusted_build_receipt ON iori.operation_receipts;
DROP TRIGGER guard_trusted_build_head ON iori.spec_heads;
DROP FUNCTION iori.guard_trusted_build_freeze();
DROP TRIGGER bind_trusted_build_successor ON iori.assignment_generations;
DROP FUNCTION iori.bind_trusted_build_successor();
DROP FUNCTION iori.stage_trusted_build_transition(text, text, text, text, text, text, text, bigint, bigint, bigint, text, text, text);
DROP TABLE iori.trusted_build_transitions;

DROP TRIGGER advance_trusted_build_generation ON iori.environments;
ALTER TABLE iori.environments DROP COLUMN trusted_build_policy_digest;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.advance_trusted_build_generation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.trusted_build_generation := CASE WHEN NEW.trusted_build_policy_id = '' THEN 0 ELSE 1 END;
    ELSE
        NEW.trusted_build_generation := OLD.trusted_build_generation;
        IF (NEW.trusted_build_policy_id, NEW.trusted_build_policy_revision)
            IS DISTINCT FROM (OLD.trusted_build_policy_id, OLD.trusted_build_policy_revision) THEN
            NEW.trusted_build_generation := NEW.trusted_build_generation + 1;
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd
CREATE TRIGGER advance_trusted_build_generation BEFORE INSERT OR UPDATE OF
    trusted_build_policy_id, trusted_build_policy_revision, trusted_build_generation ON iori.environments
    FOR EACH ROW EXECUTE FUNCTION iori.advance_trusted_build_generation();

RESET ROLE;
