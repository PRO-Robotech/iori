-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.operation_receipts
    ADD COLUMN recovery_profile text,
    ADD COLUMN workload_recovery_claim text,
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
    );
GRANT INSERT (recovery_profile) ON iori.operation_receipts TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.claim_registration_workload(
    p_account text, p_project text, p_app text, p_env text, p_operation text,
    p_owner text, p_subject text, p_client text, p_profile text, p_claim text
) RETURNS boolean
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF p_account IS DISTINCT FROM current_setting('iori.account_id', true)
        OR p_project IS DISTINCT FROM current_setting('iori.project_id', true)
        OR p_app IS DISTINCT FROM current_setting('iori.application_id', true)
        OR '' IS DISTINCT FROM current_setting('iori.environment_id', true)
    THEN
        RAISE insufficient_privilege USING MESSAGE = 'workload claim is outside the Application scope';
    END IF;

    -- Share the Application lock used by workload enrollment. After obtaining
    -- it, the UPDATE sees an enrollment committed by a preceding claimant.
    PERFORM 1 FROM iori.applications AS a
    WHERE (a.account_id, a.project_id, a.application_id) = (p_account, p_project, p_app) AND a.confirmed
    FOR UPDATE;
    IF NOT FOUND THEN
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

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP FUNCTION iori.claim_registration_workload(text,text,text,text,text,text,text,text,text,text);
ALTER TABLE iori.operation_receipts
    DROP COLUMN workload_recovery_claim,
    DROP COLUMN recovery_profile;
RESET ROLE;
