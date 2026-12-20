-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Install as the bootstrap DBA after scope_provider.sql in the same
-- transaction. An existing allocation needs its original OpenBao identity.
SET LOCAL search_path = pg_catalog, pg_temp;
LOCK TABLE iori_db_order.scope_provider_pairs IN ACCESS EXCLUSIVE MODE;

DO $empty$
BEGIN
    IF EXISTS (SELECT FROM iori_db_order.scope_provider_pairs) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'existing database order pairs require their original OpenBao enrollment';
    END IF;
END
$empty$;

ALTER TABLE iori_db_order.scope_provider_pairs
    ADD COLUMN openbao_enrollment_generation uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    ADD CONSTRAINT scope_provider_openbao_generation_key UNIQUE (openbao_enrollment_generation);

CREATE FUNCTION iori_db_order.confirm_scope_provider_openbao_generation(
    target_installation text, target_account text, target_project text, target_application text, target_environment text,
    target_generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text
) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET createrole_self_grant = ''
AS $generation$
    SELECT pair.openbao_enrollment_generation FROM iori_db_order.scope_provider_pairs AS pair
    WHERE iori_db_order.scope_provider_caller()
        AND pg_catalog.current_setting('transaction_read_only') = 'on'
        AND pg_catalog.current_setting('transaction_isolation') = 'read committed'
        AND (pair.installation_id, pair.account_id, pair.project_id, pair.application_id, pair.environment_id,
            pair.generation, pair.writer_oid, pair.writer_name, pair.reader_oid, pair.reader_name) =
            ($1, $2, $3, $4, $5, $6, $7, $8::name, $9, $10::name)
        AND pair.writer_name::text = $8 AND pair.reader_name::text = $10
        AND iori_db_order.confirm_scope_provider_pair($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        AND 2 = (SELECT count(*) FROM iori_db_order.scope_provider_enrollments AS enrolled
            WHERE (enrolled.installation_id, enrolled.account_id, enrolled.project_id, enrolled.application_id,
                enrolled.environment_id, enrolled.enrollment_generation) = ($1, $2, $3, $4, $5, $6)
                AND (enrolled.login_kind, enrolled.login_oid, enrolled.login_name) IN
                    (('writer', $7, $8::name), ('reader', $9, $10::name))
                AND NOT enrolled.retired);
$generation$;

ALTER FUNCTION iori_db_order.confirm_scope_provider_openbao_generation(text, text, text, text, text, bigint, oid, text, oid, text)
    OWNER TO iori_db_order_scope_provider;
REVOKE ALL ON FUNCTION iori_db_order.confirm_scope_provider_openbao_generation(text, text, text, text, text, bigint, oid, text, oid, text)
    FROM PUBLIC, iori_db_order_runtime, iori_db_order_effect_runtime, iori_db_order_metadata;
GRANT EXECUTE ON FUNCTION iori_db_order.confirm_scope_provider_openbao_generation(text, text, text, text, text, bigint, oid, text, oid, text)
    TO iori_db_order_scope_registrar;
