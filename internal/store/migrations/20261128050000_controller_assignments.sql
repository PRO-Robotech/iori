-- +goose Up
SET LOCAL ROLE iori_owner;

-- +goose StatementBegin
CREATE FUNCTION iori.valid_assignment_plan(targets jsonb, digest text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = pg_catalog
AS $function$
DECLARE
    canonical jsonb;
    encoded text;
    distinct_targets bigint;
    valid boolean;
BEGIN
    IF pg_catalog.jsonb_typeof(targets) <> 'array' THEN
        RETURN false;
    END IF;
    IF pg_catalog.jsonb_array_length(targets) NOT BETWEEN 1 AND 256 THEN
        RETURN false;
    END IF;

    SELECT pg_catalog.jsonb_agg(t.item ORDER BY t.kind, t.target_id),
        pg_catalog.string_agg(pg_catalog.format('{"kind":"%s","targetId":"%s"}', t.kind, t.target_id),
            ',' ORDER BY t.kind, t.target_id),
        count(DISTINCT (t.kind, t.target_id)),
        bool_and(t.kind IS NOT NULL AND t.kind IN ('workloads', 'routes', 'jobs')
            AND t.target_id IS NOT NULL AND t.target_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND t.item = pg_catalog.jsonb_build_object('kind', t.kind, 'targetId', t.target_id))
    INTO canonical, encoded, distinct_targets, valid
    FROM (
        SELECT item, (item ->> 'kind') COLLATE pg_catalog."C" AS kind,
            (item ->> 'targetId') COLLATE pg_catalog."C" AS target_id
        FROM pg_catalog.jsonb_array_elements(targets) AS items(item)
    ) AS t;

    IF valid IS DISTINCT FROM true OR distinct_targets <> pg_catalog.jsonb_array_length(targets) OR canonical <> targets THEN
        RETURN false;
    END IF;
    -- The validated ASCII alphabet needs no JSON escaping. The field and array order is JCS.
    RETURN digest = 'sha256:' || pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to('[' || encoded || ']', 'UTF8')), 'hex');
END;
$function$;
-- +goose StatementEnd

CREATE TABLE iori.assignment_generations (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    controller_subject_id text NOT NULL
        CHECK (controller_subject_id COLLATE pg_catalog."C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    requested_at timestamptz NOT NULL,
    base_revision bigint,
    targets jsonb NOT NULL,
    targets_digest text NOT NULL,
    operation_id text NOT NULL,
    PRIMARY KEY (account_id, project_id, application_id, environment_id, generation),
    UNIQUE (account_id, project_id, application_id, environment_id, generation, controller_subject_id),
    UNIQUE (account_id, project_id, application_id, environment_id, generation, operation_id, requested_at),
    FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, base_revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT,
    CONSTRAINT assignment_plan_valid CHECK (iori.valid_assignment_plan(targets, targets_digest))
);

CREATE TABLE iori.assignment_activations (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    generation bigint NOT NULL,
    activated_at timestamptz NOT NULL,
    base_revision bigint,
    evidence jsonb NOT NULL CHECK (pg_catalog.jsonb_typeof(evidence) = 'object' AND evidence <> '{}'::jsonb),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, generation),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, generation)
        REFERENCES iori.assignment_generations (account_id, project_id, application_id, environment_id, generation) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, base_revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT
);

CREATE TABLE iori.assignment_heads (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    latest_generation bigint NOT NULL,
    controller_subject_id text NOT NULL,
    active_generation bigint CHECK (active_generation <= latest_generation),
    PRIMARY KEY (account_id, project_id, application_id, environment_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, latest_generation, controller_subject_id)
        REFERENCES iori.assignment_generations (account_id, project_id, application_id, environment_id, generation, controller_subject_id)
        ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, active_generation)
        REFERENCES iori.assignment_activations (account_id, project_id, application_id, environment_id, generation) ON DELETE RESTRICT
);

CREATE INDEX assignment_heads_controller_idx ON iori.assignment_heads
    (account_id, project_id, controller_subject_id, environment_id COLLATE pg_catalog."C");

CREATE TABLE iori.controller_target_counts (
    account_id text NOT NULL,
    project_id text NOT NULL,
    controller_subject_id text NOT NULL,
    target_count integer NOT NULL CHECK (target_count BETWEEN 0 AND 40),
    PRIMARY KEY (account_id, project_id, controller_subject_id)
);

ALTER TABLE iori.operation_receipts
    ADD COLUMN assignment_generation bigint,
    DROP CONSTRAINT operation_receipt_result_shape,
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
    ),
    ADD CONSTRAINT assignment_receipt_generation_unique
        UNIQUE (account_id, project_id, application_id, environment_id, assignment_generation, operation_id, committed_at),
    ADD CONSTRAINT assignment_receipt_generation_fk
        FOREIGN KEY (account_id, project_id, application_id, environment_id, assignment_generation, operation_id, committed_at)
        REFERENCES iori.assignment_generations (account_id, project_id, application_id, environment_id, generation, operation_id, requested_at);

ALTER TABLE iori.assignment_generations
    ADD CONSTRAINT assignment_generation_receipt_required
        FOREIGN KEY (account_id, project_id, application_id, environment_id, generation, operation_id, requested_at)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, assignment_generation, operation_id, committed_at)
        DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE iori.assignment_generations ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.assignment_generations FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.assignment_activations ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.assignment_activations FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.assignment_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.assignment_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.controller_target_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.controller_target_counts FORCE ROW LEVEL SECURITY;

CREATE POLICY schema_owner ON iori.assignment_generations TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.assignment_activations TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.assignment_heads TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.controller_target_counts TO iori_owner USING (true);
CREATE POLICY tenant_scope ON iori.assignment_generations FOR SELECT TO iori_runtime USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true));
CREATE POLICY tenant_scope ON iori.assignment_activations FOR SELECT TO iori_runtime USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true));
CREATE POLICY tenant_scope ON iori.assignment_heads FOR SELECT TO iori_runtime USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true));

GRANT SELECT ON iori.assignment_generations, iori.assignment_heads TO iori_runtime;
GRANT SELECT (account_id, project_id, application_id, environment_id, generation, activated_at)
    ON iori.assignment_activations TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.request_assignment(
    target_account text, target_project text, target_application text, target_environment text,
    new_controller text, expected_generation bigint, expected_revision bigint,
    protected_targets jsonb, protected_targets_digest text, request_operation_id text
) RETURNS TABLE (assigned_generation bigint, assigned_at timestamptz)
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    local_confirmed boolean;
    current_generation bigint;
    current_revision bigint;
    previous_controller text;
    controller_to_lock text;
BEGIN
    IF target_account IS DISTINCT FROM pg_catalog.current_setting('iori.account_id', true)
        OR target_project IS DISTINCT FROM pg_catalog.current_setting('iori.project_id', true) THEN
        RETURN;
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'controller assignment requires READ COMMITTED';
    END IF;

    SELECT l.confirmed INTO local_confirmed
    FROM iori.lock_environment(target_account, target_project, target_application, target_environment) AS l;
    IF local_confirmed IS DISTINCT FROM true THEN
        RETURN;
    END IF;

    SELECT h.latest_generation, h.controller_subject_id INTO current_generation, previous_controller
    FROM iori.assignment_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
        (target_account, target_project, target_application, target_environment);
    IF COALESCE(current_generation, 0) <> expected_generation THEN
        RAISE check_violation USING CONSTRAINT = 'assignment_generation_cas', MESSAGE = 'assignment generation changed';
    END IF;
    SELECT h.revision INTO current_revision FROM iori.spec_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
        (target_account, target_project, target_application, target_environment);
    IF COALESCE(current_revision, 0) <> expected_revision THEN
        RAISE check_violation USING CONSTRAINT = 'assignment_revision_cas', MESSAGE = 'declaration revision changed';
    END IF;

    IF previous_controller IS DISTINCT FROM new_controller THEN
        -- Take both keys in one order for every transfer, creating a row for an unused controller.
        FOR controller_to_lock IN
            SELECT DISTINCT subject COLLATE pg_catalog."C"
            FROM (VALUES (previous_controller), (new_controller)) AS affected(subject)
            WHERE subject IS NOT NULL ORDER BY 1
        LOOP
            INSERT INTO iori.controller_target_counts AS c (account_id, project_id, controller_subject_id, target_count)
            VALUES (target_account, target_project, controller_to_lock, 0)
            ON CONFLICT (account_id, project_id, controller_subject_id) DO UPDATE SET target_count = c.target_count;
        END LOOP;

        UPDATE iori.controller_target_counts AS c SET target_count = c.target_count + 1
        WHERE (c.account_id, c.project_id, c.controller_subject_id) = (target_account, target_project, new_controller)
            AND c.target_count < 40;
        IF NOT FOUND THEN
            RAISE check_violation USING CONSTRAINT = 'assignment_controller_target_limit', MESSAGE = 'controller target limit exceeded';
        END IF;

        IF previous_controller IS NOT NULL THEN
            UPDATE iori.controller_target_counts AS c SET target_count = c.target_count - 1
            WHERE (c.account_id, c.project_id, c.controller_subject_id) = (target_account, target_project, previous_controller)
                AND c.target_count > 0;
            IF NOT FOUND THEN
                RAISE check_violation USING CONSTRAINT = 'assignment_controller_target_count', MESSAGE = 'controller target count is inconsistent';
            END IF;
            DELETE FROM iori.controller_target_counts AS c
            WHERE (c.account_id, c.project_id, c.controller_subject_id) = (target_account, target_project, previous_controller)
                AND c.target_count = 0;
        END IF;
    END IF;

    assigned_generation := expected_generation + 1;
    assigned_at := pg_catalog.date_trunc('second', pg_catalog.clock_timestamp());
    INSERT INTO iori.assignment_generations
        (account_id, project_id, application_id, environment_id, generation, controller_subject_id,
         requested_at, base_revision, targets, targets_digest, operation_id)
    VALUES (target_account, target_project, target_application, target_environment, assigned_generation, new_controller,
        assigned_at, current_revision, protected_targets, protected_targets_digest, request_operation_id);

    INSERT INTO iori.assignment_heads
        (account_id, project_id, application_id, environment_id, latest_generation, controller_subject_id)
    VALUES (target_account, target_project, target_application, target_environment, assigned_generation, new_controller)
    ON CONFLICT (account_id, project_id, application_id, environment_id) DO UPDATE
        SET latest_generation = EXCLUDED.latest_generation, controller_subject_id = EXCLUDED.controller_subject_id;

    RETURN NEXT;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.valid_assignment_plan(jsonb, text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION iori.request_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.request_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

DROP FUNCTION iori.request_assignment(text, text, text, text, text, bigint, bigint, jsonb, text, text);
ALTER TABLE iori.assignment_generations DROP CONSTRAINT assignment_generation_receipt_required;
ALTER TABLE iori.operation_receipts DROP CONSTRAINT assignment_receipt_generation_fk;
DROP TABLE iori.assignment_heads;
DROP TABLE iori.controller_target_counts;
DROP TABLE iori.assignment_activations;
DROP TABLE iori.assignment_generations;
DROP FUNCTION iori.valid_assignment_plan(jsonb, text);

DELETE FROM iori.audit_events AS a USING iori.operation_receipts AS r
    WHERE a.operation_id = r.operation_id AND r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.AssignController';
DELETE FROM iori.operation_receipts WHERE rpc = 'kacho.cloud.iori.v1.EnvironmentService.AssignController';
SET CONSTRAINTS iori.operation_audit_required IMMEDIATE;

ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT assignment_receipt_generation_unique,
    DROP CONSTRAINT operation_receipt_result_shape,
    DROP COLUMN assignment_generation,
    ADD CONSTRAINT operation_receipt_result_shape CHECK (
        (rpc = 'kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec'
            AND result IN ('saved', 'already_current') AND revision IS NOT NULL)
        OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
            AND result = 'reserved' AND revision IS NULL)
        OR (rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration',
            'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration')
            AND result IN ('confirmed', 'already_confirmed') AND revision IS NULL)
    );

SET CONSTRAINTS iori.operation_audit_required DEFERRED;
RESET ROLE;
