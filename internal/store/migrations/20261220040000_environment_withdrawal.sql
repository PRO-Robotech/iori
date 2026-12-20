-- +goose Up
SET LOCAL ROLE iori_owner;

-- A prepared deletion fences writes but continues to hold the name.
ALTER TABLE iori.environments
    ADD COLUMN deletion_pending boolean NOT NULL DEFAULT false,
    DROP CONSTRAINT discarded_environment_unconfirmed,
    ADD CONSTRAINT discarded_environment_unconfirmed
        CHECK (discarded_at IS NULL OR (isfinite(discarded_at) AND (NOT confirmed OR deletion_pending)));
DROP POLICY active_environment_reads ON iori.environments;
CREATE POLICY active_environment_reads ON iori.environments AS RESTRICTIVE
    FOR SELECT TO iori_runtime, iori_resolver USING (discarded_at IS NULL AND NOT deletion_pending);

CREATE TABLE iori.environment_deletion_intents (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    operation_id text NOT NULL UNIQUE,
    subject_id text NOT NULL CHECK (subject_id ~ '^user:[^:[:space:]]+$'),
    client_id text NOT NULL CHECK (client_id <> ''),
    revision bigint NOT NULL CHECK (revision > 0),
    generation bigint NOT NULL CHECK (generation > 0),
    status_operation_id text NOT NULL,
    source_version timestamptz NOT NULL CHECK (isfinite(source_version)),
    prepared_at timestamptz NOT NULL CHECK (isfinite(prepared_at)),
    withdrawn_at timestamptz CHECK (isfinite(withdrawn_at)),
    PRIMARY KEY (account_id, project_id, application_id, environment_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, generation)
        REFERENCES iori.assignment_activations (account_id, project_id, application_id, environment_id, generation) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, status_operation_id)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id) ON DELETE RESTRICT
);
ALTER TABLE iori.environment_deletion_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.environment_deletion_intents FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.environment_deletion_intents TO iori_owner USING (true);
CREATE POLICY exact_environment ON iori.environment_deletion_intents TO iori_runtime USING (
    (account_id, project_id, application_id, environment_id) =
    (current_setting('iori.account_id', true), current_setting('iori.project_id', true),
     current_setting('iori.application_id', true), current_setting('iori.environment_id', true))
);
GRANT SELECT, INSERT ON iori.environment_deletion_intents TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.prepare_environment_deletion() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    target iori.environments%ROWTYPE;
    head iori.assignment_heads%ROWTYPE;
    assignment iori.assignment_generations%ROWTYPE;
    observation iori.status_observations%ROWTYPE;
    declaration jsonb;
    component jsonb;
BEGIN
    IF (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id) IS DISTINCT FROM
       (current_setting('iori.account_id', true), current_setting('iori.project_id', true),
        current_setting('iori.application_id', true), current_setting('iori.environment_id', true))
        OR current_setting('transaction_isolation') <> 'read committed' OR NEW.withdrawn_at IS NOT NULL THEN
        RAISE insufficient_privilege USING MESSAGE = 'invalid environment retirement write context';
    END IF;
    NEW.prepared_at := date_trunc('second', clock_timestamp());
    PERFORM 1 FROM iori.lock_application(NEW.account_id, NEW.project_id, NEW.application_id) WHERE confirmed;
    IF NOT FOUND THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'discard_environment_not_found';
    END IF;
    SELECT * INTO target FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id) FOR UPDATE;
    IF NOT FOUND OR NOT target.confirmed OR target.discarded_at IS NOT NULL OR target.deletion_pending
        OR (target.creator_id, target.creator_kind, target.creator_client_id)
           IS DISTINCT FROM (NEW.subject_id, 'user', NEW.client_id) OR NOT EXISTS (
               SELECT FROM iori.operation_receipts r
               WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
                     (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
                 AND r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration'
                 AND r.result = 'confirmed' AND r.native_source_version = NEW.source_version
           ) THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'discard_environment_not_found';
    END IF;
    IF NOT EXISTS (SELECT FROM iori.operation_receipts AS r
       WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.rpc, r.subject_id, r.client_id) =
             (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id,
              'kacho.cloud.iori.v1.EnvironmentService.Create', NEW.subject_id, NEW.client_id)
         AND r.committed_at = target.created_at) THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'retirement_dependencies';
    END IF;
    SELECT s.spec INTO declaration
    FROM iori.spec_heads h JOIN iori.spec_revisions s USING (account_id, project_id, application_id, environment_id, revision)
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id, h.revision) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.revision);
    IF NOT FOUND THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'retirement_revision_changed';
    END IF;
    component := declaration #> '{components,0}';
    IF component ->> 'kind' IS DISTINCT FROM 'worker' OR jsonb_array_length(declaration -> 'components') <> 1
        OR EXISTS (
            SELECT FROM iori.spec_revisions s
            WHERE (s.account_id, s.project_id, s.application_id, s.environment_id) =
                  (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
              AND (s.spec ? 'databaseRequests'
                   OR jsonb_array_length(s.spec -> 'components') <> 1
                   OR s.spec #>> '{components,0,kind}' IS DISTINCT FROM 'worker'
                   OR s.spec #>> '{components,0,componentId}' IS DISTINCT FROM component ->> 'componentId'
                   OR (s.spec #> '{components,0}') ?| ARRAY['bindings', 'route'])
        ) OR EXISTS (
            SELECT FROM iori.vault_items v
            WHERE (v.account_id, v.project_id, v.application_id, v.environment_id) =
                  (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        ) OR EXISTS (
            SELECT FROM iori.workload_retirements w
            WHERE (w.account_id, w.project_id, w.application_id, w.environment_id) =
                  (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        ) OR EXISTS (
            SELECT FROM iori.route_retirements r
            WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) =
                  (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        ) OR EXISTS (
            SELECT FROM iori.trusted_build_transitions b
            WHERE (b.account_id, b.project_id, b.application_id, b.environment_id) =
                  (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
        ) OR target.trusted_build_generation <> 0 THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'retirement_dependencies';
    END IF;
    SELECT * INTO head FROM iori.assignment_heads h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
    SELECT * INTO assignment FROM iori.assignment_generations g
    WHERE (g.account_id, g.project_id, g.application_id, g.environment_id, g.generation) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.generation);
    SELECT * INTO observation FROM iori.status_observations o
    WHERE (o.account_id, o.project_id, o.application_id, o.environment_id, o.generation) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.generation)
    ORDER BY o.sequence DESC LIMIT 1;
    IF head.latest_generation IS DISTINCT FROM NEW.generation OR head.active_generation IS DISTINCT FROM NEW.generation
       OR assignment.initial_workload_placement IS NOT TRUE OR observation.revision IS DISTINCT FROM NEW.revision
       OR observation.operation_id IS DISTINCT FROM NEW.status_operation_id OR observation.terminal
       OR component -> 'suspended' IS DISTINCT FROM 'true'::jsonb
       OR observation.view #>> '{lastObservation,components,0,state}' IS DISTINCT FROM 'suspended'
       OR observation.view #>> '{lastObservation,components,0,componentId}' IS DISTINCT FROM component ->> 'componentId'
       OR observation.observed_at > clock_timestamp()
       OR clock_timestamp() >= observation.observed_at + interval '120 seconds' THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'retirement_suspend_required';
    END IF;
    UPDATE iori.environments e SET deletion_pending = true
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.prepare_environment_deletion() FROM PUBLIC, iori_runtime, iori_resolver;
CREATE TRIGGER prepare_environment_deletion BEFORE INSERT ON iori.environment_deletion_intents
    FOR EACH ROW EXECUTE FUNCTION iori.prepare_environment_deletion();


DROP TRIGGER discard_environment_reservation ON iori.operation_receipts;
CREATE TRIGGER discard_environment_reservation BEFORE INSERT ON iori.operation_receipts
    FOR EACH ROW WHEN (NEW.rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete' AND NEW.result = 'discarded')
    EXECUTE FUNCTION iori.discard_environment_reservation();

-- +goose StatementBegin
CREATE FUNCTION iori.record_environment_withdrawal(intent_id text, actor text, actor_client text, withdrawn timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path = pg_catalog AS $function$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' OR NOT isfinite(withdrawn) OR
       withdrawn > clock_timestamp() + interval '2 seconds' THEN
        RAISE insufficient_privilege USING MESSAGE = 'invalid environment withdrawal write context';
    END IF;
    UPDATE iori.environment_deletion_intents d SET withdrawn_at = withdrawn
    WHERE (d.account_id, d.project_id, d.application_id, d.environment_id, d.operation_id, d.subject_id, d.client_id) =
          (current_setting('iori.account_id', true), current_setting('iori.project_id', true),
           current_setting('iori.application_id', true), current_setting('iori.environment_id', true), intent_id, actor, actor_client)
       AND d.withdrawn_at IS NULL AND withdrawn >= d.prepared_at;
    RETURN FOUND;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.record_environment_withdrawal(text,text,text,timestamptz) FROM PUBLIC, iori_resolver;
GRANT EXECUTE ON FUNCTION iori.record_environment_withdrawal(text,text,text,timestamptz) TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.finish_environment_deletion() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $function$
DECLARE
    intent iori.environment_deletion_intents%ROWTYPE;
    previous_controller text;
BEGIN
    SELECT * INTO intent FROM iori.environment_deletion_intents d
    WHERE (d.account_id, d.project_id, d.application_id, d.environment_id, d.operation_id, d.subject_id, d.client_id, d.revision) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.operation_id, NEW.subject_id, NEW.client_id, NEW.revision);
    IF NOT FOUND OR intent.withdrawn_at IS NULL OR
       (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id) IS DISTINCT FROM
       (current_setting('iori.account_id', true), current_setting('iori.project_id', true),
        current_setting('iori.application_id', true), current_setting('iori.environment_id', true)) THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'retirement_withdrawal_missing';
    END IF;
    PERFORM 1 FROM iori.lock_application(NEW.account_id, NEW.project_id, NEW.application_id) WHERE confirmed;
    IF NOT FOUND THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'discard_environment_not_found';
    END IF;
    UPDATE iori.environments e SET discarded_at = NEW.committed_at
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
      AND e.confirmed AND e.deletion_pending AND e.discarded_at IS NULL;
    IF NOT FOUND THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'discard_environment_not_found';
    END IF;
    DELETE FROM iori.assignment_heads h
    WHERE (h.account_id, h.project_id, h.application_id, h.environment_id, h.latest_generation, h.active_generation) =
          (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, intent.generation, intent.generation)
    RETURNING h.controller_subject_id INTO previous_controller;
    IF NOT FOUND THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'retirement_revision_changed';
    END IF;
    UPDATE iori.controller_target_counts c SET target_count = c.target_count - 1
    WHERE (c.account_id, c.project_id, c.controller_subject_id) = (NEW.account_id, NEW.project_id, previous_controller)
      AND c.target_count > 0;
    IF NOT FOUND THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'assignment_controller_target_count';
    END IF;
    DELETE FROM iori.controller_target_counts c
    WHERE (c.account_id, c.project_id, c.controller_subject_id) = (NEW.account_id, NEW.project_id, previous_controller)
      AND c.target_count = 0;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.finish_environment_deletion() FROM PUBLIC, iori_runtime, iori_resolver;
CREATE TRIGGER finish_environment_deletion BEFORE INSERT ON iori.operation_receipts
    FOR EACH ROW WHEN (NEW.rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete' AND NEW.result = 'retired')
    EXECUTE FUNCTION iori.finish_environment_deletion();

-- +goose StatementBegin
CREATE FUNCTION iori.require_environment_deletion_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $function$
BEGIN
    IF NOT EXISTS (SELECT FROM iori.operation_receipts r
      WHERE (r.account_id, r.project_id, r.application_id, r.environment_id, r.operation_id, r.revision, r.result) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.operation_id, NEW.revision, 'retired')) THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'retirement_receipt_missing';
    END IF;
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION iori.require_environment_deletion_receipt() FROM PUBLIC, iori_runtime, iori_resolver;
CREATE CONSTRAINT TRIGGER confirm_environment_deletion_receipt
    AFTER UPDATE ON iori.environment_deletion_intents DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (NEW.withdrawn_at IS NOT NULL)
    EXECUTE FUNCTION iori.require_environment_deletion_receipt();

ALTER TABLE iori.operation_receipts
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
                        OR (rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete'
                            AND result = 'discarded' AND audience = 'public' AND subject_kind = 'user'
                            AND subject_id ~ '^user:[^:[:space:]]+$' AND revision IS NULL)
                        OR (rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete'
                            AND result = 'retired' AND audience = 'public' AND subject_kind = 'user'
                            AND subject_id ~ '^user:[^:[:space:]]+$' AND revision > 0)
                        OR (rpc = 'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity'
                            AND result = 'enrolled' AND audience = 'public' AND subject_kind = 'user'
                            AND subject_id ~ '^user:[^:[:space:]]+$' AND revision IS NULL)
                    )
                END
            )
        END
    );
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.lock_environment(target_account text, target_project text, target_application text, target_environment text)
RETURNS TABLE (confirmed boolean, required_platforms text[])
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    application_confirmed boolean;
BEGIN
    IF target_account IS DISTINCT FROM current_setting('iori.account_id', true)
        OR target_project IS DISTINCT FROM current_setting('iori.project_id', true) THEN
        RETURN;
    END IF;

    SELECT a.confirmed INTO application_confirmed FROM iori.applications AS a
    WHERE (a.account_id, a.project_id, a.application_id) = (target_account, target_project, target_application)
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY SELECT e.confirmed AND application_confirmed, e.required_platforms FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
        = (target_account, target_project, target_application, target_environment)
      AND e.discarded_at IS NULL AND NOT e.deletion_pending
    FOR UPDATE;
END;
$function$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;

-- Freeze both the withdrawal ledger and the tables whose triggers, policies
-- or foreign keys will be removed. Report lock_not_available before DDL.
LOCK TABLE iori.environments, iori.operation_receipts, iori.spec_revisions,
    iori.assignment_activations, iori.environment_deletion_intents
    IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.environment_deletion_intents) THEN
        RAISE EXCEPTION 'cannot remove the environment withdrawal ledger after preparing a deletion';
    END IF;
END;
$guard$;
-- +goose StatementEnd
DROP TRIGGER finish_environment_deletion ON iori.operation_receipts;
DROP FUNCTION iori.finish_environment_deletion();
DROP FUNCTION iori.record_environment_withdrawal(text,text,text,timestamptz);
DROP TABLE iori.environment_deletion_intents;
DROP FUNCTION iori.prepare_environment_deletion();
DROP FUNCTION iori.require_environment_deletion_receipt();
DROP TRIGGER discard_environment_reservation ON iori.operation_receipts;
CREATE TRIGGER discard_environment_reservation BEFORE INSERT ON iori.operation_receipts
    FOR EACH ROW WHEN (NEW.rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete')
    EXECUTE FUNCTION iori.discard_environment_reservation();

DROP POLICY active_environment_reads ON iori.environments;
CREATE POLICY active_environment_reads ON iori.environments AS RESTRICTIVE
    FOR SELECT TO iori_runtime, iori_resolver USING (discarded_at IS NULL);
ALTER TABLE iori.environments
    DROP CONSTRAINT discarded_environment_unconfirmed,
    DROP COLUMN deletion_pending,
    ADD CONSTRAINT discarded_environment_unconfirmed CHECK (discarded_at IS NULL OR (NOT confirmed AND isfinite(discarded_at)));

ALTER TABLE iori.operation_receipts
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
                        OR (rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete'
                            AND result = 'discarded' AND audience = 'public' AND subject_kind = 'user'
                            AND subject_id ~ '^user:[^:[:space:]]+$' AND revision IS NULL)
                        OR (rpc = 'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity'
                            AND result = 'enrolled' AND audience = 'public' AND subject_kind = 'user'
                            AND subject_id ~ '^user:[^:[:space:]]+$' AND revision IS NULL)
                    )
                END
            )
        END
    );
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.lock_environment(target_account text, target_project text, target_application text, target_environment text)
RETURNS TABLE (confirmed boolean, required_platforms text[])
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    application_confirmed boolean;
BEGIN
    IF target_account IS DISTINCT FROM current_setting('iori.account_id', true)
        OR target_project IS DISTINCT FROM current_setting('iori.project_id', true) THEN
        RETURN;
    END IF;

    SELECT a.confirmed INTO application_confirmed FROM iori.applications AS a
    WHERE (a.account_id, a.project_id, a.application_id) = (target_account, target_project, target_application)
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY SELECT e.confirmed AND application_confirmed, e.required_platforms FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
        = (target_account, target_project, target_application, target_environment)
      AND e.discarded_at IS NULL
    FOR UPDATE;
END;
$function$;
-- +goose StatementEnd
