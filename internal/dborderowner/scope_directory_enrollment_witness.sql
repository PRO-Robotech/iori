-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply after scope_directory_enrollment.sql, as part of the same installed
-- database order bootstrap. Keep the discovery functions read-only.
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE FUNCTION iori_db_order.lock_scope_enrollment_witness_pair(
    target_installation text, target_account text, target_project text, target_application text, target_environment text,
    expected_openbao_generation uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $pair$
DECLARE
    exact boolean;
BEGIN
    IF session_user <> 'iori_api' OR expected_openbao_generation IS NULL
        OR pg_catalog.current_setting('transaction_read_only') <> 'off' THEN
        RETURN false;
    END IF;
    SELECT p.outcome = 'ok' AND p.openbao_enrollment_generation = expected_openbao_generation
        INTO STRICT exact FROM iori_db_order.lookup_scope_directory_pair($1,$2,$3,$4,$5) AS p;
    RETURN exact IS TRUE;
END
$pair$;

ALTER FUNCTION iori_db_order.lock_scope_enrollment_witness_pair(text, text, text, text, text, uuid) OWNER TO iori_db_order_scope_provider;
REVOKE ALL ON FUNCTION iori_db_order.lock_scope_enrollment_witness_pair(text, text, text, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_db_order.lock_scope_enrollment_witness_pair(text, text, text, text, text, uuid) TO iori_api;
