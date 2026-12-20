-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.operation_receipts
    ADD COLUMN recovery_profile text,
    ADD COLUMN workload_recovery_claim text,
    ADD COLUMN federation_recovery_claim text,
    ADD COLUMN federation_service_account_id text,
    ADD COLUMN federation_service_account_operation_id text,
    ADD CONSTRAINT operation_receipts_recovery_profile_check CHECK (
        recovery_profile IS NULL OR (
            recovery_profile ~ '^v1-[0-9a-f]{64}$'
            AND subject_kind = 'user'
            AND rpc IN ('kacho.cloud.iori.v1.ApplicationService.Create', 'kacho.cloud.iori.v1.EnvironmentService.Create')
        )
    ),
    ADD CONSTRAINT operation_receipts_workload_recovery_claim_check CHECK (
        workload_recovery_claim IS NULL OR (
            recovery_profile IS NOT NULL
            AND rpc = 'kacho.cloud.iori.v1.ApplicationService.Create'
            AND workload_recovery_claim ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{15,127}$'
        )
    ),
    ADD CONSTRAINT operation_receipts_federation_recovery_claim_check CHECK (
        (
            federation_recovery_claim IS NULL AND federation_service_account_id IS NULL
            AND federation_service_account_operation_id IS NULL
        ) OR (
            workload_recovery_claim IS NOT NULL
            AND federation_recovery_claim IS NOT NULL
            AND federation_service_account_id IS NOT NULL
            AND federation_service_account_operation_id IS NOT NULL
            AND federation_recovery_claim ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{15,127}$'
            AND federation_service_account_id ~ '^sva[0-9a-hjkmnp-tv-z]{17}$'
            AND federation_service_account_operation_id ~ '^iop[0-9a-hjkmnp-tv-z]{17}$'
        )
    );
GRANT INSERT (recovery_profile) ON iori.operation_receipts TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.lock_registration_workload(p_account text, p_project text, p_app text)
RETURNS boolean LANGUAGE plpgsql STRICT SET search_path = pg_catalog
AS $function$
DECLARE
    app_confirmed boolean;
BEGIN
    IF p_account IS DISTINCT FROM current_setting('iori.account_id', true)
        OR p_project IS DISTINCT FROM current_setting('iori.project_id', true)
        OR p_app IS DISTINCT FROM current_setting('iori.application_id', true)
        OR '' IS DISTINCT FROM current_setting('iori.environment_id', true)
    THEN
        RAISE insufficient_privilege USING MESSAGE = 'workload claim is outside the Application scope';
    END IF;

    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE invalid_transaction_state USING MESSAGE = 'workload claim requires READ COMMITTED';
    END IF;

    -- Enrollment and both claims take the same Application row lock before
    -- checking for an existing enrollment in a fresh statement snapshot.
    SELECT a.confirmed INTO app_confirmed
    FROM iori.lock_application(p_account, p_project, p_app) AS a;
    RETURN app_confirmed IS TRUE;
END;
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.lock_registration_workload(text,text,text) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION iori.claim_registration_workload(
    p_account text, p_project text, p_app text, p_env text, p_operation text,
    p_owner text, p_subject text, p_client text, p_profile text, p_claim text
) RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF NOT iori.lock_registration_workload(p_account, p_project, p_app) THEN
        RETURN false;
    END IF;

    UPDATE iori.operation_receipts AS r SET workload_recovery_claim = p_claim
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) = (p_account, p_project, p_app, p_env)
        AND r.operation_id = p_operation AND r.owner_account_id = p_owner AND r.subject_id = p_subject AND r.client_id = p_client
        AND r.recovery_profile = p_profile AND (r.workload_recovery_claim IS NULL OR r.workload_recovery_claim = p_claim)
        AND r.rpc = 'kacho.cloud.iori.v1.ApplicationService.Create' AND r.result = 'reserved' AND r.audience = 'public'
        AND EXISTS (
            SELECT 1 FROM iori.environments AS e
            WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = (p_account, p_project, p_app, p_env)
                AND e.confirmed
        )
        AND NOT EXISTS (
            SELECT 1 FROM iori.workload_enrollment_subjects AS enrolled
            WHERE (enrolled.account_id, enrolled.project_id, enrolled.application_id) = (p_account, p_project, p_app)
        );
    RETURN FOUND;
END;
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.claim_registration_workload(text,text,text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.claim_registration_workload(text,text,text,text,text,text,text,text,text,text) TO iori_runtime;

-- The live Kaname read proving this ServiceAccount belongs to the original
-- Application precedes the claim. Its exact pair becomes immutable here.
-- +goose StatementBegin
CREATE FUNCTION iori.claim_registration_federation(
    p_account text, p_project text, p_app text, p_env text, p_operation text,
    p_owner text, p_subject text, p_client text, p_profile text, p_claim text,
    p_service_account text, p_service_account_operation text
) RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF NOT iori.lock_registration_workload(p_account, p_project, p_app) THEN
        RETURN false;
    END IF;

    UPDATE iori.operation_receipts AS r SET
        federation_recovery_claim = p_claim,
        federation_service_account_id = p_service_account,
        federation_service_account_operation_id = p_service_account_operation
    WHERE (r.account_id, r.project_id, r.application_id, r.environment_id) = (p_account, p_project, p_app, p_env)
        AND r.operation_id = p_operation AND r.owner_account_id = p_owner AND p_owner = p_account
        AND r.subject_id = p_subject AND r.subject_kind = 'user' AND r.client_id = p_client
        AND r.recovery_profile = p_profile AND r.workload_recovery_claim IS NOT NULL
        AND r.rpc = 'kacho.cloud.iori.v1.ApplicationService.Create' AND r.result = 'reserved' AND r.audience = 'public'
        AND p_claim ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{15,127}$'
        AND p_service_account ~ '^sva[0-9a-hjkmnp-tv-z]{17}$'
        AND p_service_account_operation ~ '^iop[0-9a-hjkmnp-tv-z]{17}$'
        AND (
            r.federation_recovery_claim IS NULL OR
            (r.federation_recovery_claim, r.federation_service_account_id, r.federation_service_account_operation_id)
                = (p_claim, p_service_account, p_service_account_operation)
        )
        AND EXISTS (
            SELECT 1 FROM iori.operation_receipts AS a
            WHERE (a.account_id, a.project_id, a.application_id, a.environment_id) = (p_account, p_project, p_app, '')
                AND a.rpc = 'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration'
                AND a.result = 'confirmed' AND a.audience = 'public' AND a.native_source_version IS NOT NULL
                AND (a.owner_account_id, a.subject_id, a.subject_kind, a.client_id)
                    = (r.owner_account_id, r.subject_id, r.subject_kind, r.client_id)
                AND a.committed_at >= r.committed_at
        )
        AND EXISTS (
            SELECT 1 FROM iori.environments AS e
            JOIN iori.operation_receipts AS confirmation USING (account_id, project_id, application_id, environment_id)
            WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = (p_account, p_project, p_app, p_env)
                AND e.confirmed AND e.created_at = r.committed_at
                AND confirmation.rpc = 'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration'
                AND confirmation.result = 'confirmed' AND confirmation.audience = 'public'
                AND confirmation.native_source_version IS NOT NULL
                AND (confirmation.owner_account_id, confirmation.subject_id, confirmation.subject_kind, confirmation.client_id)
                    = (r.owner_account_id, r.subject_id, r.subject_kind, r.client_id)
                AND confirmation.committed_at >= r.committed_at
        )
        AND NOT EXISTS (
            SELECT 1 FROM iori.workload_enrollment_subjects AS enrolled
            WHERE (enrolled.account_id, enrolled.project_id, enrolled.application_id) = (p_account, p_project, p_app)
        );
    RETURN FOUND;
END;
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.claim_registration_federation(text,text,text,text,text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.claim_registration_federation(text,text,text,text,text,text,text,text,text,text,text,text) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP FUNCTION iori.claim_registration_federation(text,text,text,text,text,text,text,text,text,text,text,text);
DROP FUNCTION iori.claim_registration_workload(text,text,text,text,text,text,text,text,text,text);
DROP FUNCTION iori.lock_registration_workload(text,text,text);
ALTER TABLE iori.operation_receipts
    DROP COLUMN federation_service_account_operation_id,
    DROP COLUMN federation_service_account_id,
    DROP COLUMN federation_recovery_claim,
    DROP COLUMN workload_recovery_claim,
    DROP COLUMN recovery_profile;
RESET ROLE;
