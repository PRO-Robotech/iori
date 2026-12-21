-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Add after scope_directory.sql as the bootstrap DBA, in the same
-- transaction. The installation must already have its certificate-only
-- iori_api login. This addendum leaves the existing directory ACL intact.
SET LOCAL search_path = pg_catalog, pg_temp;

DO $api$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_authid AS role
        WHERE role.rolname = 'iori_api' AND role.rolcanlogin AND role.rolpassword IS NULL
          AND NOT (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)) THEN
        RAISE EXCEPTION 'the restricted certificate-only Iori API login is required';
    END IF;
END
$api$;

-- Both entry points apply the same lifecycle lock and exact catalog checks.
-- This implementation is callable only by their non-login owner.
CREATE FUNCTION iori_db_order.lookup_scope_directory_pair(
    target_installation text, target_account text, target_project text, target_application text, target_environment text
) RETURNS TABLE (outcome text, generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text,
    openbao_enrollment_generation uuid)
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, pg_temp
AS $lookup$
DECLARE
    pair record;
BEGIN
    outcome := 'unavailable';
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR (target_installation COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND target_account COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND target_project COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND target_application COLLATE "C" ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'
            AND target_environment COLLATE "C" ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$') IS NOT TRUE THEN
        RETURN NEXT;
        RETURN;
    END IF;

    -- A VOLATILE lookup takes a fresh snapshot after acquiring the same
    -- shared transaction lock used by the existing directory.
    IF NOT pg_catalog.pg_try_advisory_xact_lock_shared(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
        'iori/database-order/scope-enrollment/v1', target_installation, target_account, target_project,
        target_application, target_environment)::text, 0)) THEN
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT p.generation, p.writer_oid, p.writer_name, p.reader_oid, p.reader_name, p.openbao_enrollment_generation, CASE
        WHEN NOT iori_db_order.scope_provider_environment(target_installation, target_account, target_project,
            target_application, target_environment) THEN 'not_found'
        WHEN EXISTS (SELECT FROM iori_db_order.scope_provider_enrollments AS newer
            WHERE (newer.installation_id, newer.account_id, newer.project_id, newer.application_id, newer.environment_id) =
                (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id)
                AND newer.enrollment_generation > p.generation) THEN 'unavailable'
        WHEN enrolled.total = 0 OR (enrolled.total = 2 AND enrolled.exact = 2 AND enrolled.retired = 2) THEN 'not_found'
        WHEN enrolled.total <> 2 OR enrolled.exact <> 2 OR enrolled.retired <> 0 THEN 'unavailable'
        WHEN iori_db_order.scope_provider_login_matches(p.writer_oid, p.writer_name, 'writer', true)
            AND iori_db_order.scope_provider_login_matches(p.reader_oid, p.reader_name, 'reader', true) THEN 'ok'
        ELSE 'unavailable'
    END AS status INTO pair
    FROM (SELECT provider.* FROM iori_db_order.scope_provider_pairs AS provider
        WHERE (provider.installation_id, provider.account_id, provider.project_id, provider.application_id, provider.environment_id) =
            (target_installation, target_account, target_project, target_application, target_environment)
        ORDER BY provider.generation DESC LIMIT 1) AS p
    CROSS JOIN LATERAL (
        SELECT count(*) AS total, count(*) FILTER (WHERE e.retired) AS retired,
            count(*) FILTER (WHERE (e.login_kind, e.login_oid, e.login_name) IN
                (('writer', p.writer_oid, p.writer_name), ('reader', p.reader_oid, p.reader_name))) AS exact
        FROM iori_db_order.scope_provider_enrollments AS e
        WHERE (e.installation_id, e.account_id, e.project_id, e.application_id, e.environment_id, e.enrollment_generation) =
            (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id, p.generation)
    ) AS enrolled;

    IF NOT FOUND THEN
        outcome := 'not_found';
    ELSE
        outcome := pair.status;
        IF outcome = 'ok' THEN
            generation := pair.generation;
            writer_oid := pair.writer_oid;
            writer_name := pair.writer_name;
            reader_oid := pair.reader_oid;
            reader_name := pair.reader_name;
            openbao_enrollment_generation := pair.openbao_enrollment_generation;
        END IF;
    END IF;
    RETURN NEXT;
END
$lookup$;

ALTER FUNCTION iori_db_order.lookup_scope_directory_pair(text, text, text, text, text) OWNER TO iori_db_order_scope_provider;
REVOKE ALL ON FUNCTION iori_db_order.lookup_scope_directory_pair(text, text, text, text, text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION iori_db_order.lookup_scope_directory(
    target_installation text, target_account text, target_project text, target_application text, target_environment text
) RETURNS TABLE (outcome text, generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text,
    qualifier_oid oid, qualifier_name text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $lookup$
BEGIN
    IF iori_db_order.directory_authorized() IS NOT TRUE THEN
        outcome := 'unavailable';
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT p.outcome, p.generation, p.writer_oid, p.writer_name, p.reader_oid, p.reader_name
        INTO STRICT outcome, generation, writer_oid, writer_name, reader_oid, reader_name
    FROM iori_db_order.lookup_scope_directory_pair($1,$2,$3,$4,$5) AS p;
    IF outcome = 'ok' THEN
        SELECT q.qualifier_oid, q.qualifier_name::text INTO qualifier_oid, qualifier_name
        FROM iori_db_order.current_scope_qualification($1,$2,$3,$4,$5) AS q
        WHERE q.generation = lookup_scope_directory.generation;
    END IF;
    RETURN NEXT;
END
$lookup$;

CREATE FUNCTION iori_db_order.lookup_scope_directory_enrollment(
    target_installation text, target_account text, target_project text, target_application text, target_environment text
) RETURNS TABLE (outcome text, openbao_enrollment_generation uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $enrollment$
BEGIN
    IF session_user <> 'iori_api' OR pg_catalog.current_setting('transaction_read_only') <> 'on' THEN
        outcome := 'unavailable';
        RETURN NEXT;
        RETURN;
    END IF;
    RETURN QUERY SELECT p.outcome, p.openbao_enrollment_generation
        FROM iori_db_order.lookup_scope_directory_pair($1,$2,$3,$4,$5) AS p;
END
$enrollment$;

-- Candidate discovery does not take lifecycle locks or read live assignments.
-- The exact lookup must recheck every candidate before the API confirms it.
CREATE FUNCTION iori_db_order.list_scope_directory_enrollment_candidates(
    target_installation text, after_account text, after_project text, after_application text, after_environment text,
    page_limit integer
) RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $candidates$
BEGIN
    IF session_user <> 'iori_api' OR pg_catalog.pg_is_in_recovery()
        OR pg_catalog.current_setting('transaction_read_only') <> 'on'
        OR (page_limit BETWEEN 1 AND 32 AND (
            (after_account, after_project, after_application, after_environment) = ('', '', '', '') OR
            (after_account COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
             AND after_project COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
             AND after_application COLLATE "C" ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'
             AND after_environment COLLATE "C" ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$')
        )) IS NOT TRUE THEN
        RAISE insufficient_privilege USING MESSAGE = 'database order enrollment candidate query denied';
    END IF;

    RETURN QUERY
        SELECT p.account_id, p.project_id, p.application_id, p.environment_id
        FROM iori_db_order.scope_provider_pairs AS p
        JOIN iori_db_order.scope_provider_installation AS i USING (installation_id)
        WHERE i.singleton AND p.installation_id = target_installation
            AND (p.account_id, p.project_id, p.application_id, p.environment_id) >
                (after_account COLLATE "C", after_project COLLATE "C", after_application COLLATE "C", after_environment COLLATE "C")
            AND NOT EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS newer
                WHERE (newer.installation_id, newer.account_id, newer.project_id, newer.application_id, newer.environment_id) =
                    (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id)
                    AND newer.generation > p.generation)
            AND 2 = (SELECT count(*) FROM iori_db_order.scope_provider_enrollments AS e
                WHERE (e.installation_id, e.account_id, e.project_id, e.application_id, e.environment_id, e.enrollment_generation) =
                    (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id, p.generation)
                    AND (e.login_kind, e.login_oid, e.login_name) IN
                        (('writer', p.writer_oid, p.writer_name), ('reader', p.reader_oid, p.reader_name))
                    AND NOT e.retired)
        ORDER BY p.account_id, p.project_id, p.application_id, p.environment_id
        LIMIT page_limit;
END
$candidates$;

ALTER FUNCTION iori_db_order.lookup_scope_directory_enrollment(text, text, text, text, text) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.list_scope_directory_enrollment_candidates(text, text, text, text, text, integer)
    OWNER TO iori_db_order_scope_provider;
REVOKE ALL ON FUNCTION iori_db_order.lookup_scope_directory_enrollment(text, text, text, text, text),
    iori_db_order.list_scope_directory_enrollment_candidates(text, text, text, text, text, integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_db_order TO iori_api;
GRANT EXECUTE ON FUNCTION iori_db_order.lookup_scope_directory_enrollment(text, text, text, text, text),
    iori_db_order.list_scope_directory_enrollment_candidates(text, text, text, text, text, integer) TO iori_api;
