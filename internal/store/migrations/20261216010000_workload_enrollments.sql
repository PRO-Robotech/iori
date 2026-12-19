-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT operation_receipt_result_shape,
    DROP CONSTRAINT operation_receipt_registration_address,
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
    ),
    ADD CONSTRAINT operation_receipt_registration_address CHECK (
        (environment_id = '') = (rpc IN ('kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration',
            'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity'))
    );

-- Each Kaname service account belongs to one Application for the lifetime of
-- that account. Multiple cluster placements retain the same Application owner
-- and the operation that created its service account.
CREATE TABLE iori.workload_enrollment_subjects (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    service_account_id text NOT NULL CHECK (service_account_id ~ '^sva[0-9a-hjkmnp-tv-z]{17}$'),
    service_account_operation_id text NOT NULL CHECK (service_account_operation_id ~ '^iop[0-9a-hjkmnp-tv-z]{17}$'),
    PRIMARY KEY (account_id, project_id, application_id),
    CONSTRAINT workload_enrollment_service_account_unique UNIQUE (service_account_id),
    CONSTRAINT workload_enrollment_service_account_operation_unique UNIQUE (service_account_operation_id),
    FOREIGN KEY (account_id, project_id, application_id)
        REFERENCES iori.applications (account_id, project_id, application_id) ON DELETE RESTRICT
);

CREATE TABLE iori.workload_enrollments (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    cluster_id text NOT NULL CHECK (cluster_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    generation bigint NOT NULL CHECK (generation > 0),
    client_id text NOT NULL CHECK (client_id ~ '^soc[0-9a-hjkmnp-tv-z]{17}$'),
    kaname_operation_id text NOT NULL CHECK (kaname_operation_id ~ '^iop[0-9a-hjkmnp-tv-z]{17}$'),
    audience text NOT NULL CHECK (octet_length(audience) BETWEEN 1 AND 512 AND audience !~ '[[:space:][:cntrl:]]'),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    native_source_version timestamptz NOT NULL CHECK (isfinite(native_source_version)),
    operation_id text NOT NULL UNIQUE CHECK (operation_id ~ '^ior[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text GENERATED ALWAYS AS (''::text) STORED,
    PRIMARY KEY (account_id, project_id, application_id, cluster_id, generation),
    CONSTRAINT workload_enrollment_client_unique UNIQUE (client_id),
    CONSTRAINT workload_enrollment_issue_unique UNIQUE (kaname_operation_id),
    FOREIGN KEY (account_id, project_id, application_id)
        REFERENCES iori.workload_enrollment_subjects (account_id, project_id, application_id) ON DELETE RESTRICT,
    FOREIGN KEY (account_id, project_id, application_id, environment_id, operation_id)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id) ON DELETE RESTRICT
);

ALTER TABLE iori.workload_enrollment_subjects ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.workload_enrollment_subjects FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.workload_enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.workload_enrollments FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.workload_enrollment_subjects TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.workload_enrollments TO iori_owner USING (true);
CREATE POLICY workload_enrollment_scope ON iori.workload_enrollment_subjects FOR SELECT TO iori_runtime USING (
    account_id = current_setting('iori.account_id', true) AND project_id = current_setting('iori.project_id', true)
    AND application_id = current_setting('iori.application_id', true) AND current_setting('iori.environment_id', true) = ''
);
CREATE POLICY workload_enrollment_scope ON iori.workload_enrollments FOR SELECT TO iori_runtime USING (
    account_id = current_setting('iori.account_id', true) AND project_id = current_setting('iori.project_id', true)
    AND application_id = current_setting('iori.application_id', true) AND current_setting('iori.environment_id', true) = ''
);
GRANT SELECT ON iori.workload_enrollment_subjects, iori.workload_enrollments TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.record_workload_enrollment(
    wanted_account text, wanted_project text, wanted_application text, wanted_cluster text,
    wanted_service_account text, wanted_service_account_operation text, wanted_client text, wanted_kaname_operation text, wanted_audience text,
    wanted_expiry timestamptz, wanted_native_source_version timestamptz, expected_client text, wanted_operation text
)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    app_confirmed boolean;
    previous_client text;
    previous_generation bigint;
BEGIN
    IF (wanted_account, wanted_project, wanted_application, '') IS DISTINCT FROM
        (current_setting('iori.account_id', true), current_setting('iori.project_id', true),
         current_setting('iori.application_id', true), current_setting('iori.environment_id', true)) THEN
        RAISE insufficient_privilege USING MESSAGE = 'workload enrollment is outside the active Application';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'workload enrollment requires READ COMMITTED';
    END IF;

    SELECT a.confirmed INTO app_confirmed
    FROM iori.lock_application(wanted_account, wanted_project, wanted_application) AS a;
    IF app_confirmed IS NOT TRUE OR NOT EXISTS (
        SELECT 1 FROM iori.applications AS a
        JOIN iori.operation_receipts AS confirmation USING (account_id, project_id, application_id)
        JOIN iori.operation_receipts AS enrollment USING (account_id, project_id, application_id)
        WHERE (a.account_id, a.project_id, a.application_id) = (wanted_account, wanted_project, wanted_application)
            AND confirmation.rpc = 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration'
            AND confirmation.environment_id = '' AND confirmation.result = 'confirmed'
            AND confirmation.native_source_version = wanted_native_source_version
            AND enrollment.rpc = 'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity'
            AND enrollment.environment_id = '' AND enrollment.operation_id = wanted_operation
            AND (a.creator_id, a.creator_kind, a.creator_client_id) =
                (enrollment.subject_id, enrollment.subject_kind, enrollment.client_id)
    ) THEN
        RAISE check_violation USING CONSTRAINT = 'workload_enrollment_registration',
            MESSAGE = 'workload enrollment has no matching native Application registration and creator';
    END IF;
    IF NOT isfinite(wanted_expiry) OR wanted_expiry <= clock_timestamp() THEN
        RAISE check_violation USING CONSTRAINT = 'workload_enrollment_expiry', MESSAGE = 'workload enrollment has expired';
    END IF;
    IF wanted_service_account_operation = wanted_kaname_operation THEN
        RAISE check_violation USING CONSTRAINT = 'workload_enrollment_distinct_operations',
            MESSAGE = 'service account creation and key issuance require distinct Kaname operations';
    END IF;

    SELECT e.client_id, e.generation INTO previous_client, previous_generation
    FROM iori.workload_enrollments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.cluster_id) =
        (wanted_account, wanted_project, wanted_application, wanted_cluster)
    ORDER BY e.generation DESC LIMIT 1;
    IF expected_client <> COALESCE(previous_client, '') OR wanted_client = expected_client THEN
        RAISE check_violation USING CONSTRAINT = 'workload_enrollment_cas', MESSAGE = 'workload enrollment CAS failed';
    END IF;

    INSERT INTO iori.workload_enrollment_subjects (account_id, project_id, application_id, service_account_id, service_account_operation_id)
    VALUES (wanted_account, wanted_project, wanted_application, wanted_service_account, wanted_service_account_operation)
    ON CONFLICT (account_id, project_id, application_id) DO NOTHING;
    IF NOT EXISTS (SELECT 1 FROM iori.workload_enrollment_subjects AS b
        WHERE (b.account_id, b.project_id, b.application_id, b.service_account_id, b.service_account_operation_id) =
            (wanted_account, wanted_project, wanted_application, wanted_service_account, wanted_service_account_operation)) THEN
        RAISE check_violation USING CONSTRAINT = 'workload_enrollment_subject_match',
            MESSAGE = 'workload enrollment conflicts with the Application service account';
    END IF;

    INSERT INTO iori.workload_enrollments (
        account_id, project_id, application_id, cluster_id, generation, client_id,
        kaname_operation_id, audience, expires_at, native_source_version, operation_id
    ) VALUES (
        wanted_account, wanted_project, wanted_application, wanted_cluster, COALESCE(previous_generation, 0) + 1, wanted_client,
        wanted_kaname_operation, wanted_audience, wanted_expiry, wanted_native_source_version, wanted_operation
    );
END;
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.record_workload_enrollment(text, text, text, text, text, text, text, text, text, timestamptz, timestamptz, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.record_workload_enrollment(text, text, text, text, text, text, text, text, text, timestamptz, timestamptz, text, text)
    TO iori_runtime;

-- The receipt and the binding must commit together. The binding's foreign key
-- enforces the other direction.
-- +goose StatementBegin
CREATE FUNCTION iori.require_workload_enrollment() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM iori.workload_enrollments AS e
        WHERE (e.account_id, e.project_id, e.application_id, e.operation_id) =
            (NEW.account_id, NEW.project_id, NEW.application_id, NEW.operation_id)
    ) THEN
        RAISE check_violation USING MESSAGE = 'workload enrollment receipt has no binding';
    END IF;
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.require_workload_enrollment() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER require_workload_enrollment AFTER INSERT ON iori.operation_receipts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (NEW.rpc = 'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity')
    EXECUTE FUNCTION iori.require_workload_enrollment();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

-- DROP TRIGGER and ALTER TABLE both require an exclusive lock. Refuse
-- rollback immediately while a reader still holds the receipt ledger.
LOCK TABLE iori.operation_receipts IN ACCESS EXCLUSIVE MODE NOWAIT;
DROP TRIGGER require_workload_enrollment ON iori.operation_receipts;
DROP FUNCTION iori.require_workload_enrollment();
DROP FUNCTION iori.record_workload_enrollment(text, text, text, text, text, text, text, text, text, timestamptz, timestamptz, text, text);
DROP TABLE iori.workload_enrollments;
DROP TABLE iori.workload_enrollment_subjects;

DELETE FROM iori.audit_events AS a USING iori.operation_receipts AS r
WHERE r.rpc = 'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity' AND a.operation_id = r.operation_id;
DELETE FROM iori.operation_receipts WHERE rpc = 'kacho.cloud.iori.v1.ApplicationService.EnrollWorkloadIdentity';

ALTER TABLE iori.operation_receipts
    DROP CONSTRAINT operation_receipt_result_shape,
    DROP CONSTRAINT operation_receipt_registration_address,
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
    ADD CONSTRAINT operation_receipt_registration_address CHECK (
        (environment_id = '') = (rpc = 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration')
    );

RESET ROLE;
