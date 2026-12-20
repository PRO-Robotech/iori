-- +goose Up
SET LOCAL ROLE iori_owner;

-- Keep the immutable ID and receipt lineage. Only live reservations hold a name.
ALTER TABLE iori.environments
    ADD COLUMN discarded_at timestamptz,
    ADD CONSTRAINT discarded_environment_unconfirmed CHECK (discarded_at IS NULL OR (NOT confirmed AND isfinite(discarded_at))),
    DROP CONSTRAINT environments_account_id_project_id_application_id_name_key;
CREATE UNIQUE INDEX environments_account_id_project_id_application_id_name_key
    ON iori.environments (account_id, project_id, application_id, name)
    WHERE discarded_at IS NULL;
CREATE POLICY active_environment_reads ON iori.environments AS RESTRICTIVE
    FOR SELECT TO iori_runtime, iori_resolver USING (discarded_at IS NULL);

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
CREATE UNIQUE INDEX discard_environment_receipt_idx
    ON iori.operation_receipts (account_id, project_id, application_id, environment_id)
    WHERE rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete';

-- A delete receipt without its audit row rolls the tombstone back as well.
-- +goose StatementBegin
CREATE FUNCTION iori.discard_environment_reservation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    address text[] := ARRAY[NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id];
    app_confirmed boolean;
    target iori.environments%ROWTYPE;
    reservation_count bigint;
    reservation_matches boolean;
    standalone boolean;
BEGIN
    IF address IS DISTINCT FROM ARRAY[current_setting('iori.account_id', true), current_setting('iori.project_id', true),
                                      current_setting('iori.application_id', true), current_setting('iori.environment_id', true)] THEN
        RAISE insufficient_privilege USING MESSAGE = 'environment deletion is outside the active tenant scope';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'environment deletion requires READ COMMITTED';
    END IF;

    -- Create locks the application; confirmation locks the application before the Environment.
    SELECT confirmed INTO app_confirmed FROM iori.lock_application(NEW.account_id, NEW.project_id, NEW.application_id);
    SELECT e.* INTO target FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
        = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    FOR UPDATE;
    SELECT count(*), bool_and(r.result = 'reserved' AND r.audience = 'public' AND r.committed_at = target.created_at
            AND (r.subject_id, r.subject_kind, r.client_id, r.owner_account_id)
                = (NEW.subject_id, NEW.subject_kind, NEW.client_id, NEW.owner_account_id)),
        bool_and(r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.Create')
    INTO reservation_count, reservation_matches, standalone
    FROM (
        SELECT r.rpc, r.result, r.audience, r.committed_at, r.subject_id, r.subject_kind, r.client_id, r.owner_account_id
        FROM iori.operation_receipts AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id)
            = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
          AND r.rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
        LIMIT 2
    ) AS r;
    IF reservation_count <> 1 OR reservation_matches IS NOT TRUE OR
        app_confirmed IS DISTINCT FROM true OR target.discarded_at IS NOT NULL OR
        (target.creator_id, target.creator_kind, target.creator_client_id)
            IS DISTINCT FROM (NEW.subject_id, NEW.subject_kind, NEW.client_id) THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'discard_environment_not_found',
            MESSAGE = 'environment reservation not found';
    END IF;

    IF target.confirmed OR NOT standalone OR EXISTS (
        SELECT FROM iori.operation_receipts AS r
        WHERE (r.account_id, r.project_id, r.application_id, r.environment_id)
            = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
          AND r.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration'
    ) OR EXISTS (
        SELECT FROM iori.spec_revisions AS s
        WHERE (s.account_id, s.project_id, s.application_id, s.environment_id)
            = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    ) OR EXISTS (
        SELECT FROM iori.assignment_generations AS g
        WHERE (g.account_id, g.project_id, g.application_id, g.environment_id)
            = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    ) OR EXISTS (
        SELECT FROM iori.vault_items AS v
        WHERE (v.account_id, v.project_id, v.application_id, v.environment_id)
            = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id)
    ) THEN
        RAISE check_violation USING SCHEMA = 'iori', CONSTRAINT = 'discard_environment_ineligible',
            MESSAGE = 'only unused standalone environment reservations can be discarded';
    END IF;

    UPDATE iori.environments AS e SET discarded_at = NEW.committed_at
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
        = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.discard_environment_reservation() FROM PUBLIC, iori_runtime, iori_resolver;
CREATE TRIGGER discard_environment_reservation BEFORE INSERT ON iori.operation_receipts
    FOR EACH ROW WHEN (NEW.rpc = 'kacho.cloud.iori.v1.EnvironmentService.Delete')
    EXECUTE FUNCTION iori.discard_environment_reservation();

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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.enforce_reservation_limit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    -- BEFORE INSERT triggers run ahead of the row's RLS WITH CHECK.
    IF NOT pg_catalog.pg_has_role(session_user, 'iori_owner', 'USAGE') THEN
        IF NEW.account_id IS DISTINCT FROM pg_catalog.current_setting('iori.account_id', true)
            OR NEW.project_id IS DISTINCT FROM pg_catalog.current_setting('iori.project_id', true) THEN
            RAISE insufficient_privilege USING MESSAGE = 'reservation is outside the active tenant scope';
        END IF;
        IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE invalid_transaction_state USING MESSAGE = 'resource reservation requires READ COMMITTED';
        END IF;
    END IF;
    IF TG_TABLE_NAME = 'applications' THEN
        PERFORM iori.lock_project(NEW.account_id, NEW.project_id);
        IF (SELECT count(*) FROM iori.applications AS a
            WHERE (a.account_id, a.project_id) = (NEW.account_id, NEW.project_id)) >= 500 THEN
            RAISE check_violation USING CONSTRAINT = 'application_reservation_limit', MESSAGE = 'application limit exceeded';
        END IF;
    ELSE
        PERFORM 1 FROM iori.applications AS a
        WHERE (a.account_id, a.project_id, a.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)
        FOR NO KEY UPDATE;
        IF (SELECT count(*) FROM iori.environments AS e
            WHERE (e.account_id, e.project_id, e.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)
              AND e.discarded_at IS NULL) >= 100 THEN
            RAISE check_violation USING CONSTRAINT = 'environment_reservation_limit', MESSAGE = 'environment limit exceeded';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;

-- Protect the discarded-name check until both table changes commit. An
-- active reader or writer must cause an immediate, retryable rollback error
-- before any trigger or constraint can be removed.
LOCK TABLE iori.environments, iori.operation_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;

-- Older layouts cannot preserve both a retired reservation and a reused name.
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.environments WHERE discarded_at IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot restore the previous environment layout after discarding reservations';
    END IF;
END;
$guard$;
-- +goose StatementEnd

DROP TRIGGER discard_environment_reservation ON iori.operation_receipts;
DROP FUNCTION iori.discard_environment_reservation();
DROP INDEX iori.discard_environment_receipt_idx;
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
                        OR (rpc = 'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity'
                            AND result = 'enrolled' AND audience = 'public' AND subject_kind = 'user'
                            AND subject_id ~ '^user:[^:[:space:]]+$' AND revision IS NULL)
                    )
                END
            )
        END
    );

DROP POLICY active_environment_reads ON iori.environments;
DROP INDEX iori.environments_account_id_project_id_application_id_name_key;
ALTER TABLE iori.environments
    DROP CONSTRAINT discarded_environment_unconfirmed,
    DROP COLUMN discarded_at,
    ADD UNIQUE (account_id, project_id, application_id, name);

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
    FOR UPDATE;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION iori.enforce_reservation_limit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    -- BEFORE INSERT triggers run ahead of the row's RLS WITH CHECK.
    IF NOT pg_catalog.pg_has_role(session_user, 'iori_owner', 'USAGE') THEN
        IF NEW.account_id IS DISTINCT FROM pg_catalog.current_setting('iori.account_id', true)
            OR NEW.project_id IS DISTINCT FROM pg_catalog.current_setting('iori.project_id', true) THEN
            RAISE insufficient_privilege USING MESSAGE = 'reservation is outside the active tenant scope';
        END IF;
        IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE invalid_transaction_state USING MESSAGE = 'resource reservation requires READ COMMITTED';
        END IF;
    END IF;
    IF TG_TABLE_NAME = 'applications' THEN
        PERFORM iori.lock_project(NEW.account_id, NEW.project_id);
        IF (SELECT count(*) FROM iori.applications AS a
            WHERE (a.account_id, a.project_id) = (NEW.account_id, NEW.project_id)) >= 500 THEN
            RAISE check_violation USING CONSTRAINT = 'application_reservation_limit', MESSAGE = 'application limit exceeded';
        END IF;
    ELSE
        PERFORM 1 FROM iori.applications AS a
        WHERE (a.account_id, a.project_id, a.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)
        FOR NO KEY UPDATE;
        IF (SELECT count(*) FROM iori.environments AS e
            WHERE (e.account_id, e.project_id, e.application_id) = (NEW.account_id, NEW.project_id, NEW.application_id)) >= 100 THEN
            RAISE check_violation USING CONSTRAINT = 'environment_reservation_limit', MESSAGE = 'environment limit exceeded';
        END IF;
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd
