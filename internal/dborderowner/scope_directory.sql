-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Install as the bootstrap DBA after scope_provider.sql, in the same
-- transaction. The dedicated certificate login and its WAL grant are
-- provisioned by the database bootstrap.
SET LOCAL search_path = pg_catalog, pg_temp;

DO $directory$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_authid AS role
        WHERE role.rolname = 'iori_db_order_scope_directory' AND role.rolcanlogin AND role.rolpassword IS NULL
            AND NOT (role.rolinherit OR role.rolsuper OR role.rolbypassrls OR role.rolcreaterole
                OR role.rolcreatedb OR role.rolreplication)
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS membership
                WHERE role.oid IN (membership.member, membership.roleid))
            AND pg_catalog.has_database_privilege(role.oid, current_database(), 'CONNECT')
            AND NOT pg_catalog.has_database_privilege(role.oid, current_database(), 'CREATE, TEMPORARY')
            AND pg_catalog.has_function_privilege(role.oid, 'pg_catalog.pg_control_system()', 'EXECUTE')) THEN
        RAISE EXCEPTION 'the restricted database order scope directory is required';
    END IF;
END
$directory$;

-- This predicate never reads tenant data. The controller calls it before
-- advertising PostgreSQL. Both versions of the lookup also apply it to the
-- authenticated login, independently of any previous successful offer.
CREATE FUNCTION iori_db_order.directory_authorized() RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp
AS $allowed$
    SELECT session_user = 'iori_db_order_scope_directory'
            AND EXISTS (SELECT FROM pg_catalog.pg_roles AS role WHERE role.rolname = session_user AND role.rolcanlogin
                AND NOT (role.rolinherit OR role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
                AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS membership
                    WHERE role.oid IN (membership.member, membership.roleid)))
            AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE, TEMPORARY')
            AND pg_catalog.has_schema_privilege(session_user, 'iori_db_order', 'USAGE')
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_namespace AS ns WHERE ns.nspname !~ '^pg_'
                AND pg_catalog.has_schema_privilege(session_user, ns.oid, 'CREATE'))
            AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
            AND (SELECT count(*) = 2 AND pg_catalog.bool_and(
                    fn.proowner = 'iori_db_order_scope_provider'::pg_catalog.regrole
                    AND ((fn.prosecdef AND fn.oid = pg_catalog.to_regprocedure('iori_db_order.lookup_scope_directory(text,text,text,text,text)'))
                        OR (NOT fn.prosecdef AND fn.oid = 'iori_db_order.directory_authorized()'::pg_catalog.regprocedure)))
                FROM pg_catalog.pg_proc AS fn JOIN pg_catalog.pg_namespace AS ns ON ns.oid = fn.pronamespace
                WHERE ns.nspname = 'iori_db_order' AND pg_catalog.has_function_privilege(session_user, fn.oid, 'EXECUTE'))
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
                WHERE ns.nspname !~ '^pg_' AND ns.nspname <> 'information_schema' AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
                AND pg_catalog.has_schema_privilege(session_user, ns.oid, 'USAGE')
                AND (pg_catalog.has_any_column_privilege(session_user, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
                    OR pg_catalog.has_table_privilege(session_user, rel.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')));
$allowed$;
ALTER FUNCTION iori_db_order.directory_authorized() OWNER TO iori_db_order_scope_provider;
REVOKE ALL ON FUNCTION iori_db_order.directory_authorized() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_db_order.directory_authorized() TO iori_db_order_scope_directory;

CREATE FUNCTION iori_db_order.lookup_scope_directory(
    target_installation text, target_account text, target_project text, target_application text, target_environment text
) RETURNS TABLE (outcome text, generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text,
    qualifier_oid oid, qualifier_name text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $lookup$
DECLARE
    pair record;
BEGIN
    outcome := 'unavailable';
    IF iori_db_order.directory_authorized() IS NOT TRUE OR pg_catalog.pg_is_in_recovery()
        OR pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN NEXT;
        RETURN;
    END IF;
    IF (target_installation COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        AND target_account COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        AND target_project COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        AND target_application COLLATE "C" ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'
        AND target_environment COLLATE "C" ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$') IS NOT TRUE THEN
        RETURN NEXT;
        RETURN;
    END IF;

    -- Share the lifecycle lock with allocation, enrollment and fencing.
    -- The VOLATILE function reads a fresh snapshot after taking the lock.
    IF NOT pg_catalog.pg_try_advisory_xact_lock_shared(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
        'iori/database-order/scope-enrollment/v1', target_installation, target_account, target_project,
        target_application, target_environment)::text, 0)) THEN
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT p.generation, p.writer_oid, p.writer_name, p.reader_oid, p.reader_name, CASE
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
            SELECT q.qualifier_oid, q.qualifier_name::text INTO qualifier_oid, qualifier_name
            FROM iori_db_order.current_scope_qualification(target_installation, target_account, target_project,
                target_application, target_environment) AS q WHERE q.generation = pair.generation;
        END IF;
    END IF;
    RETURN NEXT;
END
$lookup$;

REVOKE ALL ON FUNCTION iori_db_order.lookup_scope_directory(text, text, text, text, text) FROM PUBLIC;
ALTER FUNCTION iori_db_order.lookup_scope_directory(text, text, text, text, text) OWNER TO iori_db_order_scope_provider;
GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_scope_directory;
GRANT EXECUTE ON FUNCTION iori_db_order.lookup_scope_directory(text, text, text, text, text) TO iori_db_order_scope_directory;
