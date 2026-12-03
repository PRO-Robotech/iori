-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.operation_receipts
    ADD COLUMN status_generation bigint,
    ADD COLUMN status_sequence bigint,
    DROP CONSTRAINT operation_receipt_result_shape,
    ADD CONSTRAINT operation_receipt_result_shape CHECK (
        CASE rpc
            WHEN 'kacho.cloud.iori.v1.InternalControllerService.ReportStatus' THEN
                result IN ('accepted', 'accepted_history') AND audience = 'private' AND subject_kind = 'service_account'
                AND revision IS NOT NULL AND revision > 0
                AND committed_at = pg_catalog.date_trunc('second', committed_at)
                AND assignment_generation IS NULL AND barrier_generation IS NULL
                AND status_generation IS NOT NULL AND status_generation > 0
                AND status_sequence IS NOT NULL AND status_sequence > 0
            ELSE status_generation IS NULL AND status_sequence IS NULL AND (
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
            )
        END
    ),
    ADD CONSTRAINT status_receipt_identity
        UNIQUE (account_id, project_id, application_id, environment_id, status_generation, status_sequence, revision, operation_id);

CREATE POLICY status_receipt_guard ON iori.operation_receipts AS RESTRICTIVE FOR INSERT TO iori_runtime
    WITH CHECK (rpc <> 'kacho.cloud.iori.v1.InternalControllerService.ReportStatus');

CREATE TABLE iori.status_observations (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    sequence bigint NOT NULL CHECK (sequence > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    operation_id text NOT NULL,
    observed_at timestamptz NOT NULL CHECK (observed_at = pg_catalog.date_trunc('milliseconds', observed_at)),
    received_at timestamptz NOT NULL CHECK (received_at = pg_catalog.date_trunc('milliseconds', received_at)),
    view jsonb NOT NULL CHECK (pg_catalog.jsonb_typeof(view) = 'object'),
    complete boolean NOT NULL CHECK (NOT complete OR NOT terminal),
    terminal boolean NOT NULL,
    PRIMARY KEY (account_id, project_id, application_id, environment_id, generation, sequence),
    UNIQUE (account_id, project_id, application_id, environment_id, generation, sequence, revision),
    UNIQUE (account_id, project_id, application_id, environment_id, generation, sequence, revision, operation_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, generation)
        REFERENCES iori.assignment_activations (account_id, project_id, application_id, environment_id, generation) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, generation, sequence, revision, operation_id)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, status_generation, status_sequence, revision, operation_id)
        ON DELETE RESTRICT
);

ALTER TABLE iori.operation_receipts ADD CONSTRAINT status_observation_required
    FOREIGN KEY (account_id, project_id, application_id, environment_id, status_generation, status_sequence, revision, operation_id)
    REFERENCES iori.status_observations (account_id, project_id, application_id, environment_id, generation, sequence, revision, operation_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE INDEX status_latest_for_revision ON iori.status_observations
    (account_id, project_id, application_id, environment_id, revision, generation DESC, sequence DESC);
CREATE INDEX status_latest_verified ON iori.status_observations
    (account_id, project_id, application_id, environment_id, generation DESC, sequence DESC)
    WHERE complete;
CREATE INDEX status_observed_at ON iori.status_observations
    (account_id, project_id, application_id, environment_id, generation, observed_at DESC);

CREATE TABLE iori.status_receipt_keys (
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

CREATE TABLE iori.status_route_observations (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    generation bigint NOT NULL,
    sequence bigint NOT NULL,
    revision bigint NOT NULL,
    route_id text COLLATE pg_catalog."C" NOT NULL CHECK (route_id <> ''),
    route_version text COLLATE pg_catalog."C" NOT NULL CHECK (route_version <> ''),
    snapshot_id text COLLATE pg_catalog."C" NOT NULL CHECK (snapshot_id <> ''),
    removed_at_revision bigint NOT NULL CHECK (removed_at_revision BETWEEN 0 AND revision),
    installed_fence_revision bigint NOT NULL CHECK (installed_fence_revision >= 0),
    measured_at timestamptz NOT NULL,
    active_destination_count integer NOT NULL CHECK (active_destination_count >= 0),
    unattributed_destination_count integer NOT NULL CHECK (unattributed_destination_count BETWEEN 0 AND active_destination_count),
    has_previous_generation boolean NOT NULL CHECK (NOT has_previous_generation OR
        (removed_at_revision = 0 AND active_destination_count > unattributed_destination_count)),
    serving_revisions bigint[] NOT NULL,
    applicable boolean NOT NULL,
    PRIMARY KEY (account_id, project_id, application_id, environment_id, generation, sequence, route_id, route_version),
    UNIQUE (account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision, generation, sequence, revision),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, generation, sequence, revision)
        REFERENCES iori.status_observations (account_id, project_id, application_id, environment_id, generation, sequence, revision) ON DELETE RESTRICT
);
CREATE INDEX status_route_latest ON iori.status_route_observations
    (account_id, project_id, application_id, environment_id, generation, route_id, route_version, sequence DESC)
    WHERE applicable;
CREATE INDEX status_route_snapshot ON iori.status_route_observations
    (account_id, project_id, application_id, environment_id, generation, route_id, route_version, snapshot_id);

ALTER TABLE iori.route_retirements
    ADD COLUMN settled_at_revision bigint,
    ADD COLUMN settled_generation bigint,
    ADD COLUMN settled_sequence bigint,
    ADD CONSTRAINT route_retirement_settlement_shape CHECK (
        (settled_at_revision IS NULL AND settled_generation IS NULL AND settled_sequence IS NULL)
        OR (restored_at_revision IS NULL AND settled_at_revision IS NOT NULL AND settled_at_revision >= removed_at_revision
            AND settled_generation IS NOT NULL AND settled_sequence IS NOT NULL)
    ),
    ADD CONSTRAINT route_retirement_settlement_fact
        FOREIGN KEY (account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision,
            settled_generation, settled_sequence, settled_at_revision)
        REFERENCES iori.status_route_observations (account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision,
            generation, sequence, revision) ON DELETE RESTRICT;

DROP INDEX iori.route_retirement_one_open_ref;
CREATE UNIQUE INDEX route_retirement_one_open_ref ON iori.route_retirements
    (account_id, project_id, application_id, environment_id, route_id, route_version)
    WHERE restored_at_revision IS NULL AND settled_at_revision IS NULL;

ALTER TABLE iori.status_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.status_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.status_route_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.status_route_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.status_receipt_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.status_receipt_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.status_observations TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.status_route_observations TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.status_receipt_keys TO iori_owner USING (true);
CREATE POLICY tenant_scope ON iori.status_observations FOR SELECT TO iori_runtime USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true)
);
CREATE POLICY tenant_scope ON iori.status_route_observations FOR SELECT TO iori_runtime USING (
    account_id = pg_catalog.current_setting('iori.account_id', true)
    AND project_id = pg_catalog.current_setting('iori.project_id', true)
);
GRANT SELECT ON iori.status_observations, iori.status_route_observations TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.replay_status(
    target_account text, target_project text, target_application text, target_environment text,
    raw_controller text, expected_generation bigint, expected_sequence bigint, receipt_subject text,
    receipt_owner_account text, receipt_key text, receipt_hash bytea, receipt_rule_version bigint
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
        RAISE invalid_transaction_state USING MESSAGE = 'status writes require READ COMMITTED';
    END IF;
    IF target_account IS DISTINCT FROM pg_catalog.current_setting('iori.account_id', true)
        OR target_project IS DISTINCT FROM pg_catalog.current_setting('iori.project_id', true)
        OR receipt_subject <> 'service_account:' || raw_controller THEN
        RAISE check_violation USING CONSTRAINT = 'status_current_controller', MESSAGE = 'current controller scope required';
    END IF;

    SELECT l.confirmed INTO local_confirmed
    FROM iori.lock_environment(target_account, target_project, target_application, target_environment) AS l;
    SELECT h.latest_generation, h.active_generation, h.controller_subject_id
    INTO current_generation, active_generation, current_controller
    FROM iori.assignment_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
        (target_account, target_project, target_application, target_environment);
    IF local_confirmed IS DISTINCT FROM true OR current_controller IS DISTINCT FROM raw_controller
        OR current_generation IS DISTINCT FROM expected_generation THEN
        RAISE check_violation USING CONSTRAINT = 'status_current_controller', MESSAGE = 'current controller scope required';
    END IF;
    IF active_generation IS DISTINCT FROM current_generation THEN
        RAISE check_violation USING CONSTRAINT = 'status_barrier_required', MESSAGE = 'assignment barrier is required';
    END IF;

    SELECT r.* INTO accepted FROM iori.operation_receipts AS r
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
        (target_account, target_project, target_application, target_environment)
        AND r.rpc = 'kacho.cloud.iori.v1.InternalControllerService.ReportStatus'
        AND r.subject_id = receipt_subject AND (
            r.idempotency_key = receipt_key OR r.operation_id = (
                SELECT k.operation_id FROM iori.status_receipt_keys AS k
                WHERE (k.account_id, k.project_id, k.application_id, k.environment_id, k.subject_id, k.idempotency_key) =
                    (target_account, target_project, target_application, target_environment, receipt_subject, receipt_key)
            )
        );
    key_exists := FOUND;
    IF NOT key_exists THEN
        SELECT r.* INTO accepted FROM iori.status_observations AS o
        JOIN iori.operation_receipts AS r USING (account_id, project_id, application_id, environment_id, operation_id)
        WHERE (o.account_id, o.project_id, o.application_id, o.environment_id, o.generation, o.sequence) =
            (target_account, target_project, target_application, target_environment, expected_generation, expected_sequence);
        IF NOT FOUND THEN
            RETURN NULL;
        END IF;
    END IF;

    IF accepted.owner_account_id <> receipt_owner_account OR accepted.subject_id <> receipt_subject THEN
        RAISE check_violation USING CONSTRAINT = 'status_current_controller', MESSAGE = 'current controller scope required';
    END IF;
    IF accepted.request_hash <> receipt_hash OR accepted.rule_version <> receipt_rule_version
        OR accepted.status_generation <> expected_generation OR accepted.status_sequence <> expected_sequence THEN
        IF key_exists THEN
            RAISE check_violation USING CONSTRAINT = 'status_receipt_key', MESSAGE = 'status key is already bound';
        END IF;
        RAISE check_violation USING CONSTRAINT = 'status_observation_identity', MESSAGE = 'status sequence is already bound';
    END IF;

    IF NOT key_exists THEN
        INSERT INTO iori.status_receipt_keys
            (account_id, project_id, application_id, environment_id, subject_id, idempotency_key, operation_id)
        VALUES (target_account, target_project, target_application, target_environment, receipt_subject, receipt_key, accepted.operation_id);
    END IF;
    RETURN accepted.operation_id;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.accept_status(
    target_account text, target_project text, target_application text, target_environment text,
    raw_controller text, expected_generation bigint, expected_sequence bigint, receipt_subject text,
    receipt_owner_account text, receipt_key text, receipt_hash bytea, receipt_rule_version bigint,
    report_revision bigint, observed_seconds bigint, observed_nanos integer, report_view jsonb,
    report_complete boolean, report_terminal boolean, verified_routes jsonb,
    new_operation_id text, receipt_client text, new_request_id text
) RETURNS text
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    existing_operation text;
    current_revision bigint;
    report_spec jsonb;
    activated_boundary timestamptz;
    last_sequence bigint;
    last_observed timestamptz;
    observation_time timestamptz;
    received_clock timestamptz;
    received_time timestamptz;
    receipt_time timestamptz;
    receipt_result text;
    report_fresh boolean;
    route record;
    route_applicable boolean;
    last_measured timestamptz;
BEGIN
    existing_operation := iori.replay_status(target_account, target_project, target_application, target_environment,
        raw_controller, expected_generation, expected_sequence, receipt_subject, receipt_owner_account,
        receipt_key, receipt_hash, receipt_rule_version);
    IF existing_operation IS NOT NULL THEN
        RETURN existing_operation;
    END IF;

    SELECT h.revision INTO current_revision FROM iori.spec_heads AS h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
        (target_account, target_project, target_application, target_environment);
    SELECT s.spec INTO report_spec FROM iori.spec_revisions AS s
    WHERE (s.account_id, s.project_id, s.application_id, s.environment_id, s.revision) =
        (target_account, target_project, target_application, target_environment, report_revision)
        AND s.revision <= current_revision;

    SELECT COALESCE(a.activated_boundary, a.activated_at + interval '1 second') INTO STRICT activated_boundary
    FROM iori.assignment_activations AS a
    WHERE (a.account_id, a.project_id, a.application_id, a.environment_id, a.generation) =
        (target_account, target_project, target_application, target_environment, expected_generation);

    IF report_spec IS NULL OR expected_sequence <= 0 OR observed_seconds NOT BETWEEN -62135596800 AND 253402300799
        OR observed_nanos NOT BETWEEN 0 AND 999999999 OR observed_nanos % 1000000 <> 0
        OR pg_catalog.jsonb_typeof(report_view) <> 'object' OR pg_catalog.jsonb_typeof(verified_routes) <> 'array'
        OR (report_complete AND report_terminal) THEN
        RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'invalid observation shape';
    END IF;

    observation_time := pg_catalog.to_timestamp(observed_seconds) + (observed_nanos / 1000000) * interval '1 millisecond';
    received_clock := pg_catalog.clock_timestamp();
    received_time := pg_catalog.date_trunc('milliseconds', received_clock);
    receipt_time := pg_catalog.date_trunc('second', received_clock);
    IF observation_time < activated_boundary OR observation_time > received_clock + interval '5 seconds' THEN
        RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'invalid observation time';
    END IF;
    SELECT o.sequence, o.observed_at INTO last_sequence, last_observed
    FROM iori.status_observations AS o
    WHERE (o.account_id, o.project_id, o.application_id, o.environment_id, o.generation) =
        (target_account, target_project, target_application, target_environment, expected_generation)
    ORDER BY o.sequence DESC LIMIT 1;
    IF expected_sequence <= last_sequence OR observation_time <= last_observed THEN
        RAISE check_violation USING CONSTRAINT = 'status_observation_order', MESSAGE = 'status observation is out of order';
    END IF;

    receipt_result := CASE WHEN report_revision = current_revision THEN 'accepted' ELSE 'accepted_history' END;
    report_fresh := received_clock < observation_time + interval '120 seconds';
    INSERT INTO iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id,
        idempotency_key, subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at,
        result, revision, owner_account_id, status_generation, status_sequence)
    VALUES (target_account, target_project, target_application, target_environment, new_operation_id,
        receipt_key, receipt_subject, 'service_account', receipt_client, 'kacho.cloud.iori.v1.InternalControllerService.ReportStatus',
        'private', receipt_hash, receipt_rule_version, receipt_time, receipt_result, report_revision, receipt_owner_account,
        expected_generation, expected_sequence);

    INSERT INTO iori.audit_events (account_id, project_id, application_id, environment_id, operation_id, request_id)
    VALUES (target_account, target_project, target_application, target_environment, new_operation_id, new_request_id);

    INSERT INTO iori.status_observations (account_id, project_id, application_id, environment_id,
        generation, sequence, revision, operation_id, observed_at, received_at, view, complete, terminal)
    VALUES (target_account, target_project, target_application, target_environment,
        expected_generation, expected_sequence, report_revision, new_operation_id, observation_time, received_time,
        report_view, false, report_terminal);

    FOR route IN
        SELECT p.route_id, p.route_version, p.snapshot_id, p.removed_at_revision, p.installed_fence_revision,
            p.measured_at, p.active_destination_count, p.unattributed_destination_count, p.has_previous_generation,
            COALESCE(p.serving_revisions, ARRAY[]::bigint[]) AS serving_revisions
        FROM pg_catalog.jsonb_to_recordset(verified_routes) AS p(
            route_id text, route_version text, snapshot_id text, removed_at_revision bigint, installed_fence_revision bigint,
            measured_at timestamptz, active_destination_count integer, unattributed_destination_count integer,
            has_previous_generation boolean, serving_revisions bigint[])
    LOOP
        IF route.route_id IS NULL OR route.route_id = '' OR route.route_version IS NULL OR route.route_version = ''
            OR route.snapshot_id IS NULL OR route.snapshot_id = '' OR route.measured_at IS NULL
            OR NOT pg_catalog.isfinite(route.measured_at) OR route.measured_at < observation_time
            OR route.measured_at > received_clock + interval '5 seconds'
            OR route.removed_at_revision IS NULL OR route.removed_at_revision NOT BETWEEN 0 AND report_revision
            OR route.installed_fence_revision IS NULL OR route.installed_fence_revision NOT BETWEEN 0 AND current_revision
            OR route.active_destination_count IS NULL OR route.active_destination_count < 0
            OR route.unattributed_destination_count IS NULL
            OR route.unattributed_destination_count NOT BETWEEN 0 AND route.active_destination_count
            OR route.has_previous_generation IS NULL
            OR (route.has_previous_generation AND (route.removed_at_revision > 0 OR
                route.active_destination_count = route.unattributed_destination_count))
            OR pg_catalog.cardinality(route.serving_revisions) > route.active_destination_count - route.unattributed_destination_count
            OR (pg_catalog.cardinality(route.serving_revisions) = 0 AND route.active_destination_count > route.unattributed_destination_count)
            OR route.serving_revisions IS DISTINCT FROM ARRAY(
                SELECT DISTINCT number FROM pg_catalog.unnest(route.serving_revisions) AS v(number)
                WHERE number BETWEEN 1 AND current_revision ORDER BY number)
            OR EXISTS (
                SELECT 1 FROM iori.status_route_observations AS duplicate
                WHERE (duplicate.account_id, duplicate.project_id, duplicate.application_id, duplicate.environment_id,
                    duplicate.generation, duplicate.sequence, duplicate.route_id, duplicate.route_version) =
                    (target_account, target_project, target_application, target_environment, expected_generation, expected_sequence,
                    route.route_id, route.route_version)
            ) THEN
            RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'invalid route observation';
        END IF;

        IF route.removed_at_revision = 0 THEN
            IF NOT EXISTS (
                SELECT 1 FROM iori.spec_route_refs(report_spec) AS ref
                WHERE (ref.route_id, ref.route_version) = (route.route_id, route.route_version)
            ) THEN
                RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'route is outside the reported declaration';
            END IF;
        ELSIF NOT EXISTS (
            SELECT 1 FROM iori.route_retirements AS retirement
            WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id,
                retirement.route_id, retirement.route_version, retirement.removed_at_revision) =
                (target_account, target_project, target_application, target_environment,
                route.route_id, route.route_version, route.removed_at_revision)
                AND (retirement.restored_at_revision IS NULL OR retirement.restored_at_revision > report_revision)
                AND (retirement.settled_at_revision IS NULL OR
                    (report_revision < current_revision AND retirement.settled_at_revision >= report_revision))
        ) OR EXISTS (
            SELECT 1 FROM iori.spec_route_refs(report_spec) AS ref
            WHERE (ref.route_id, ref.route_version) = (route.route_id, route.route_version)
        ) THEN
            RAISE check_violation USING CONSTRAINT = 'status_evidence', MESSAGE = 'route retirement episode is outside the report';
        END IF;

        SELECT m.measured_at INTO last_measured FROM iori.status_route_observations AS m
        WHERE (m.account_id, m.project_id, m.application_id, m.environment_id, m.generation, m.route_id, m.route_version) =
            (target_account, target_project, target_application, target_environment, expected_generation, route.route_id, route.route_version)
            AND m.applicable
        ORDER BY m.sequence DESC LIMIT 1;
        route_applicable := (route.removed_at_revision = 0 OR report_revision = current_revision)
            AND (last_measured IS NULL OR route.measured_at > last_measured)
            AND NOT EXISTS (
                SELECT 1 FROM iori.status_route_observations AS m
                WHERE (m.account_id, m.project_id, m.application_id, m.environment_id, m.generation, m.route_id, m.route_version, m.snapshot_id) =
                    (target_account, target_project, target_application, target_environment, expected_generation,
                    route.route_id, route.route_version, route.snapshot_id)
            );

        INSERT INTO iori.status_route_observations (account_id, project_id, application_id, environment_id, generation,
            sequence, revision, route_id, route_version, snapshot_id, removed_at_revision, installed_fence_revision, measured_at,
            active_destination_count, unattributed_destination_count, has_previous_generation, serving_revisions, applicable)
        VALUES (target_account, target_project, target_application, target_environment, expected_generation,
            expected_sequence, report_revision, route.route_id, route.route_version, route.snapshot_id,
            route.removed_at_revision, route.installed_fence_revision, route.measured_at, route.active_destination_count,
            route.unattributed_destination_count, route.has_previous_generation, route.serving_revisions, route_applicable);

        IF route_applicable AND report_fresh AND route.removed_at_revision > 0 AND report_revision = current_revision
            AND route.active_destination_count = 0 AND route.installed_fence_revision = current_revision THEN
            UPDATE iori.route_retirements AS retirement SET settled_at_revision = report_revision,
                settled_generation = expected_generation, settled_sequence = expected_sequence
            WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id,
                retirement.route_id, retirement.route_version, retirement.removed_at_revision) =
                (target_account, target_project, target_application, target_environment,
                route.route_id, route.route_version, route.removed_at_revision)
                AND retirement.restored_at_revision IS NULL AND retirement.settled_at_revision IS NULL;
        END IF;
    END LOOP;

    IF report_complete AND report_fresh AND report_revision = current_revision AND NOT EXISTS (
        SELECT 1 FROM iori.route_retirements AS retirement
        WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
            (target_account, target_project, target_application, target_environment)
            AND retirement.restored_at_revision IS NULL AND retirement.settled_at_revision IS NULL
    ) AND NOT EXISTS (
        SELECT 1 FROM iori.spec_route_refs(report_spec) AS ref
        WHERE NOT EXISTS (
            SELECT 1 FROM iori.status_route_observations AS m
            WHERE (m.account_id, m.project_id, m.application_id, m.environment_id, m.generation, m.sequence, m.route_id, m.route_version) =
                (target_account, target_project, target_application, target_environment,
                expected_generation, expected_sequence, ref.route_id, ref.route_version)
                AND m.removed_at_revision = 0 AND m.applicable AND m.active_destination_count > 0
                AND m.unattributed_destination_count = 0 AND NOT m.has_previous_generation AND m.serving_revisions = ARRAY[report_revision]
        )
    ) THEN
        UPDATE iori.status_observations AS o SET complete = true
        WHERE (o.account_id, o.project_id, o.application_id, o.environment_id, o.generation, o.sequence) =
            (target_account, target_project, target_application, target_environment, expected_generation, expected_sequence);
    END IF;
    RETURN new_operation_id;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION
    iori.replay_status(text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint),
    iori.accept_status(text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint, bigint, bigint, integer, jsonb, boolean, boolean, jsonb, text, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    iori.replay_status(text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint),
    iori.accept_status(text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint, bigint, bigint, integer, jsonb, boolean, boolean, jsonb, text, text, text)
    TO iori_runtime;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.track_route_retirements() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    previous_spec jsonb;
    current_spec jsonb;
BEGIN
    -- The spec head write is already subject to RLS. Lock the same Environment
    -- row as ReplaceSpec and scope all ledger work to the changed head.
    PERFORM 1 FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;

    SELECT r.spec INTO STRICT current_spec FROM iori.spec_revisions AS r
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.revision);

    IF TG_OP = 'UPDATE' THEN
        SELECT r.spec INTO STRICT previous_spec FROM iori.spec_revisions AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
            (OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id, OLD.revision);
    END IF;

    UPDATE iori.route_retirements AS retirement SET restored_at_revision = NEW.revision
    FROM iori.spec_route_refs(current_spec) AS included
    WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        AND retirement.restored_at_revision IS NULL AND retirement.settled_at_revision IS NULL
        AND (retirement.route_id, retirement.route_version) = (included.route_id, included.route_version);

    INSERT INTO iori.route_retirements
        (account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision)
    SELECT NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, missing.route_id, missing.route_version, NEW.revision
    FROM (
        SELECT route_id COLLATE pg_catalog."C", route_version COLLATE pg_catalog."C"
        FROM iori.spec_route_refs(previous_spec)
        EXCEPT
        SELECT route_id COLLATE pg_catalog."C", route_version COLLATE pg_catalog."C"
        FROM iori.spec_route_refs(current_spec)
    ) AS missing;

    IF (SELECT count(*) FROM iori.route_retirements AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND r.restored_at_revision IS NULL AND r.settled_at_revision IS NULL) > 128 THEN
        RAISE check_violation USING CONSTRAINT = 'route_retirement_limit',
            MESSAGE = 'environment route retirement limit reached';
    END IF;

    RETURN NEW;
END;
$function$;
-- +goose StatementEnd


RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

-- Block concurrent status or ledger transitions between the guard and DDL.
LOCK TABLE iori.spec_heads, iori.route_retirements, iori.operation_receipts,
    iori.status_observations, iori.status_route_observations, iori.status_receipt_keys IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR EXISTS (SELECT FROM iori.status_observations)
        OR EXISTS (SELECT FROM iori.route_retirements WHERE settled_at_revision IS NOT NULL) THEN
        RAISE feature_not_supported USING MESSAGE =
            'status observation migration requires READ COMMITTED and no status observations or settlements for rollback';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP FUNCTION iori.accept_status(text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint, bigint, bigint, integer, jsonb, boolean, boolean, jsonb, text, text, text);
DROP FUNCTION iori.replay_status(text, text, text, text, text, bigint, bigint, text, text, text, bytea, bigint);
DROP POLICY status_receipt_guard ON iori.operation_receipts;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.track_route_retirements() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    previous_spec jsonb;
    current_spec jsonb;
BEGIN
    -- The spec head write is already subject to RLS. Lock the same Environment
    -- row as ReplaceSpec and scope all ledger work to the changed head.
    PERFORM 1 FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;

    SELECT r.spec INTO STRICT current_spec FROM iori.spec_revisions AS r
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.revision);

    IF TG_OP = 'UPDATE' THEN
        SELECT r.spec INTO STRICT previous_spec FROM iori.spec_revisions AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.revision) =
            (OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id, OLD.revision);
    END IF;

    UPDATE iori.route_retirements AS retirement SET restored_at_revision = NEW.revision
    FROM iori.spec_route_refs(current_spec) AS included
    WHERE (retirement.account_id, retirement.project_id, retirement.application_id, retirement.environment_id) =
        (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        AND retirement.restored_at_revision IS NULL
        AND (retirement.route_id, retirement.route_version) = (included.route_id, included.route_version);

    INSERT INTO iori.route_retirements
        (account_id, project_id, application_id, environment_id, route_id, route_version, removed_at_revision)
    SELECT NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, missing.route_id, missing.route_version, NEW.revision
    FROM (
        SELECT route_id COLLATE pg_catalog."C", route_version COLLATE pg_catalog."C"
        FROM iori.spec_route_refs(previous_spec)
        EXCEPT
        SELECT route_id COLLATE pg_catalog."C", route_version COLLATE pg_catalog."C"
        FROM iori.spec_route_refs(current_spec)
    ) AS missing;

    IF (SELECT count(*) FROM iori.route_retirements AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
            AND r.restored_at_revision IS NULL) > 128 THEN
        RAISE check_violation USING CONSTRAINT = 'route_retirement_limit',
            MESSAGE = 'environment route retirement limit reached';
    END IF;

    RETURN NEW;
END;
$function$;
-- +goose StatementEnd


DROP INDEX iori.route_retirement_one_open_ref;
ALTER TABLE iori.route_retirements
    DROP CONSTRAINT route_retirement_settlement_shape,
    DROP CONSTRAINT route_retirement_settlement_fact,
    DROP COLUMN settled_at_revision,
    DROP COLUMN settled_generation,
    DROP COLUMN settled_sequence;
CREATE UNIQUE INDEX route_retirement_one_open_ref ON iori.route_retirements
    (account_id, project_id, application_id, environment_id, route_id, route_version)
    WHERE restored_at_revision IS NULL;

ALTER TABLE iori.operation_receipts DROP CONSTRAINT status_observation_required;
DROP TABLE iori.status_route_observations;
DROP TABLE iori.status_receipt_keys;
DROP TABLE iori.status_observations;

ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT status_receipt_identity,
    DROP CONSTRAINT operation_receipt_result_shape,
    DROP COLUMN status_generation,
    DROP COLUMN status_sequence,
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
    );

RESET ROLE;
