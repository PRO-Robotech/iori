-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply after native Job issuance. The terminal observer uses a separate
-- EXECUTE-only login and must already know the digest on the Prepare marker.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION iori_job_issuance_native.confirm_native_receipt(
    p_account text, p_project text, p_application text, p_environment text, p_component text,
    p_attempt uuid, p_run_key text, p_job uuid, p_pod uuid, p_receipt_digest text)
RETURNS TABLE(recorded_at timestamptz, metadata bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $readback$
    SELECT receipt.recorded_at, receipt.metadata
      FROM ONLY iori_job_issuance_native.receipts AS receipt
     WHERE receipt.installation_id = 'iori-mvp' AND receipt.account_id = p_account
       AND receipt.project_id = p_project AND receipt.application_id = p_application
       AND receipt.environment_id = p_environment AND receipt.component_id = p_component
       AND receipt.attempt_id = p_attempt AND receipt.run_key = p_run_key
       AND receipt.job_uid = p_job AND receipt.pod_uid = p_pod AND receipt.receipt_digest = p_receipt_digest;
$readback$;

REVOKE ALL ON TABLE iori_job_issuance_native.receipts FROM PUBLIC, iori_job_issuance_native_reader;
REVOKE ALL ON FUNCTION iori_job_issuance_native.confirm_native_receipt(text,text,text,text,text,uuid,text,uuid,uuid,text)
    FROM PUBLIC, iori_job_issuance_native_runtime;
REVOKE ALL ON FUNCTION iori_job_issuance_native.record_native_receipt(bytea) FROM iori_job_issuance_native_reader;
GRANT USAGE ON SCHEMA iori_job_issuance_native TO iori_job_issuance_native_reader;
GRANT EXECUTE ON FUNCTION iori_job_issuance_native.confirm_native_receipt(text,text,text,text,text,uuid,text,uuid,uuid,text)
    TO iori_job_issuance_native_reader;
COMMIT;
