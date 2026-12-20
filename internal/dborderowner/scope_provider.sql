-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Install as the bootstrap DBA in the surrounding transaction, after the
-- order registry schema and grants. The Iori migration grants the provider
-- USAGE on iori and EXECUTE on its exact Environment registration resolver.
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE ROLE iori_db_order_scope_provider NOLOGIN NOINHERIT NOSUPERUSER
    NOCREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;

DO $groups$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_roles AS role
        WHERE role.rolname IN ('iori_db_order_runtime', 'iori_db_order_effect_runtime', 'iori_db_order_metadata')
            AND NOT (role.rolcanlogin OR role.rolinherit OR role.rolsuper OR role.rolbypassrls
                OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS nested WHERE nested.member = role.oid)) <> 3 THEN
        RAISE EXCEPTION 'the restricted order registry role groups are required';
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_policy AS policy JOIN pg_catalog.pg_class AS rel ON rel.oid = policy.polrelid
        WHERE rel.relnamespace = 'iori_db_order'::pg_catalog.regnamespace AND policy.polname = 'scoped_qualification') THEN
        IF 3 <> (SELECT count(*) FROM pg_catalog.pg_policy AS policy JOIN pg_catalog.pg_class AS rel ON rel.oid = policy.polrelid
            WHERE rel.relnamespace = 'iori_db_order'::pg_catalog.regnamespace
                AND rel.relname IN ('orders', 'effect_plans', 'effect_closures') AND policy.polname = 'scoped_qualification'
                AND policy.polcmd = 'r' AND policy.polpermissive AND policy.polwithcheck IS NULL
                AND policy.polroles = ARRAY[pg_catalog.to_regrole('iori_db_order_qualification')::oid]
                AND pg_catalog.pg_get_expr(policy.polqual, policy.polrelid) =
                    'iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id)')
            OR NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role WHERE role.rolname = 'iori_db_order_qualification'
            AND NOT (role.rolcanlogin OR role.rolinherit OR role.rolsuper OR role.rolbypassrls
                OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS nested WHERE nested.member = role.oid)) THEN
            RAISE EXCEPTION 'the restricted qualification role group is required';
        END IF;
        GRANT iori_db_order_qualification TO iori_db_order_scope_provider WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
    END IF;
END
$groups$;

GRANT iori_db_order_runtime, iori_db_order_effect_runtime, iori_db_order_metadata
    TO iori_db_order_scope_provider WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_scope_provider;

CREATE TABLE iori_db_order.scope_provider_installation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    qualification_enabled boolean NOT NULL
);
INSERT INTO iori_db_order.scope_provider_installation (singleton, installation_id, qualification_enabled)
    VALUES (true, pg_catalog.current_setting('iori.database_order_installation_id'),
        EXISTS (SELECT FROM pg_catalog.pg_policy AS policy
            WHERE policy.polrelid = 'iori_db_order.orders'::pg_catalog.regclass AND policy.polname = 'scoped_qualification'));

CREATE TABLE iori_db_order.scope_provider_pairs (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    writer_oid oid NOT NULL UNIQUE CHECK (writer_oid <> 0),
    writer_name name NOT NULL UNIQUE CHECK (writer_name::text COLLATE "C" ~ '^iori_dbo_w_[0-9a-f]{48}$'),
    reader_oid oid NOT NULL UNIQUE CHECK (reader_oid <> 0 AND reader_oid <> writer_oid),
    reader_name name NOT NULL UNIQUE CHECK (reader_name::text COLLATE "C" ~ '^iori_dbo_r_[0-9a-f]{48}$'),
    allocated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, generation)
);

CREATE TRIGGER scope_provider_immutable BEFORE UPDATE OR DELETE ON iori_db_order.scope_provider_pairs
    FOR EACH ROW EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.scope_provider_pairs ENABLE ALWAYS TRIGGER scope_provider_immutable;
CREATE TRIGGER scope_provider_no_truncate BEFORE TRUNCATE ON iori_db_order.scope_provider_pairs
    FOR EACH STATEMENT EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.scope_provider_pairs ENABLE ALWAYS TRIGGER scope_provider_no_truncate;

-- The immutable parent row carries the exact scope and generation. Keep the
-- qualification identity separate from the writer/reader enrollment protocol.
CREATE TABLE iori_db_order.scope_provider_qualifications (
    parent_writer_oid oid PRIMARY KEY REFERENCES iori_db_order.scope_provider_pairs (writer_oid),
    qualifier_oid oid NOT NULL UNIQUE CHECK (qualifier_oid <> 0 AND qualifier_oid <> parent_writer_oid),
    qualifier_name name NOT NULL UNIQUE CHECK (qualifier_name::text COLLATE "C" ~ '^iori_dbo_q_[0-9a-f]{48}$')
);
CREATE TRIGGER scope_provider_qualification_immutable BEFORE UPDATE OR DELETE ON iori_db_order.scope_provider_qualifications
    FOR EACH ROW EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.scope_provider_qualifications ENABLE ALWAYS TRIGGER scope_provider_qualification_immutable;
CREATE TRIGGER scope_provider_qualification_no_truncate BEFORE TRUNCATE ON iori_db_order.scope_provider_qualifications
    FOR EACH STATEMENT EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.scope_provider_qualifications ENABLE ALWAYS TRIGGER scope_provider_qualification_no_truncate;
REVOKE ALL ON iori_db_order.scope_provider_qualifications FROM PUBLIC;
GRANT SELECT, INSERT ON iori_db_order.scope_provider_qualifications TO iori_db_order_scope_provider;

-- The view owner can see the password catalog. The private registry owners
-- can see only OIDs of provider roles with NULL passwords, through the barrier.
CREATE VIEW iori_db_order.scope_provider_passwordless WITH (security_barrier = true) AS
    SELECT oid, rolname FROM pg_catalog.pg_authid
    WHERE rolname::text COLLATE "C" ~ '^iori_dbo_[qrw]_[0-9a-f]{48}$' AND rolpassword IS NULL;

CREATE VIEW iori_db_order.scope_provider_enrollments WITH (security_barrier = true) AS
    SELECT enrolled.installation_id, enrolled.account_id, enrolled.project_id, enrolled.application_id, enrolled.environment_id,
        enrolled.enrollment_generation, enrolled.login_kind, enrolled.login_oid, enrolled.login_name, retired.login_oid IS NOT NULL AS retired
    FROM iori_db_order.runtime_scopes AS enrolled
    LEFT JOIN iori_db_order.runtime_scope_retirements AS retired USING (login_oid);

REVOKE ALL ON iori_db_order.scope_provider_installation, iori_db_order.scope_provider_pairs,
    iori_db_order.scope_provider_passwordless, iori_db_order.scope_provider_enrollments
    FROM PUBLIC, iori_db_order_scope_registrar, iori_db_order_runtime, iori_db_order_effect_runtime, iori_db_order_metadata;
GRANT SELECT ON iori_db_order.scope_provider_installation, iori_db_order.scope_provider_pairs,
    iori_db_order.scope_provider_passwordless, iori_db_order.scope_provider_enrollments TO iori_db_order_scope_provider;
GRANT INSERT ON iori_db_order.scope_provider_pairs TO iori_db_order_scope_provider;

CREATE FUNCTION iori_db_order.scope_provider_caller() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $caller$
    -- The HBA and the registrar's connection check authenticate this session.
    SELECT session_user = 'iori_db_order_scope_registrar' AND NOT pg_catalog.pg_is_in_recovery();
$caller$;

CREATE FUNCTION iori_db_order.scope_provider_installation_matches(target_installation text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $installation$
    SELECT iori_db_order.scope_provider_caller()
        AND EXISTS (SELECT FROM iori_db_order.scope_provider_installation AS installation
            WHERE installation.singleton AND installation.installation_id = target_installation);
$installation$;

CREATE FUNCTION iori_db_order.scope_provider_environment(
    target_installation text, target_account text, target_project text, target_application text, target_environment text
) RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp
AS $environment$
BEGIN
    RETURN EXISTS (SELECT FROM iori_db_order.scope_provider_installation AS installation
        WHERE installation.installation_id = target_installation)
        AND EXISTS (SELECT FROM iori.locate_environment_registration(target_environment) AS env
            WHERE (env.account_id, env.project_id, env.application_id, env.environment_id) =
                (target_account, target_project, target_application, target_environment)
                AND env.confirmed AND env.parent_confirmed AND env.native_source_version IS NOT NULL);
END
$environment$;

-- Check catalog identity, credential drift, the exact grants and their options.
-- The implicit PostgreSQL creator grant points from the LOGIN to the provider,
-- with ADMIN only, without SET or INHERIT.
CREATE FUNCTION iori_db_order.scope_provider_login_matches(
    target_oid oid, target_name name, target_kind text, login_enabled boolean, require_passwordless boolean DEFAULT true
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET createrole_self_grant = ''
AS $matches$
    SELECT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS role
        WHERE role.oid = target_oid AND role.rolname = target_name AND role.rolinherit
            AND (login_enabled IS NULL OR role.rolcanlogin = login_enabled)
            AND (NOT require_passwordless OR EXISTS (SELECT FROM iori_db_order.scope_provider_passwordless AS passwordless
                WHERE (passwordless.oid, passwordless.rolname) = (role.oid, role.rolname)))
            AND NOT (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
            AND pg_catalog.has_database_privilege(role.oid, pg_catalog.current_database(), 'CONNECT')
            AND NOT pg_catalog.has_database_privilege(role.oid, pg_catalog.current_database(), 'CREATE, TEMPORARY')
            AND NOT pg_catalog.has_schema_privilege(role.oid, 'iori_db_order', 'CREATE')
            AND pg_catalog.has_function_privilege(role.oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
            AND (SELECT count(*) = 1 AND pg_catalog.bool_and(creator.admin_option
                    AND NOT creator.inherit_option AND NOT creator.set_option
                    -- The automatic creator grant comes from the bootstrap superuser (OID 10).
                    AND creator.grantor = 10::oid AND creator.member = 'iori_db_order_scope_provider'::pg_catalog.regrole)
                FROM pg_catalog.pg_auth_members AS creator WHERE creator.roleid = role.oid)
            AND (SELECT count(*) = CASE WHEN target_kind = 'writer' THEN 2 ELSE 1 END
                AND count(DISTINCT permitted.oid) = count(*)
                AND pg_catalog.bool_and(membership.inherit_option AND NOT membership.admin_option AND NOT membership.set_option
                    AND membership.grantor = 'iori_db_order_scope_provider'::pg_catalog.regrole
                    AND NOT (permitted.rolcanlogin OR permitted.rolinherit OR permitted.rolsuper OR permitted.rolbypassrls
                        OR permitted.rolcreaterole OR permitted.rolcreatedb OR permitted.rolreplication)
                    AND CASE target_kind
                        WHEN 'writer' THEN permitted.rolname IN ('iori_db_order_runtime', 'iori_db_order_effect_runtime')
                        WHEN 'reader' THEN permitted.rolname = 'iori_db_order_metadata'
                        WHEN 'qualification' THEN permitted.rolname = 'iori_db_order_qualification'
                        ELSE false
                    END
                    AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS parent WHERE parent.member = permitted.oid))
                FROM pg_catalog.pg_auth_members AS membership
                JOIN pg_catalog.pg_roles AS permitted ON permitted.oid = membership.roleid
                WHERE membership.member = role.oid)
    );
$matches$;

-- The allocator proves the role is new before recording it. A missing row
-- can be added to a previously allocated pair, but never adopts a role that
-- happens to have its derived name.
CREATE FUNCTION iori_db_order.allocate_scope_qualification(parent_writer oid, writer_name name) RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET createrole_self_grant = ''
AS $qualification$
DECLARE
    login iori_db_order.scope_provider_qualifications%ROWTYPE;
    expected name := 'iori_dbo_q_' || pg_catalog.substr(writer_name::text, 12);
BEGIN
    IF NOT EXISTS (SELECT FROM iori_db_order.scope_provider_installation WHERE singleton AND qualification_enabled) THEN
        RETURN true;
    END IF;
    SELECT q.* INTO login FROM iori_db_order.scope_provider_qualifications AS q WHERE q.parent_writer_oid = parent_writer;
    IF FOUND THEN
        RETURN login.qualifier_name = expected
            AND iori_db_order.scope_provider_login_matches(login.qualifier_oid, expected, 'qualification', true);
    END IF;

    EXECUTE pg_catalog.format('CREATE ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL',
        expected);
    EXECUTE pg_catalog.format('GRANT iori_db_order_qualification TO %I WITH ADMIN FALSE, INHERIT TRUE, SET FALSE', expected);
    SELECT role.oid INTO STRICT login.qualifier_oid FROM pg_catalog.pg_roles AS role WHERE role.rolname = expected;
    IF EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS pair
        WHERE login.qualifier_oid IN (pair.writer_oid, pair.reader_oid)) OR
        NOT iori_db_order.scope_provider_login_matches(login.qualifier_oid, expected, 'qualification', true) THEN
        RAISE check_violation USING MESSAGE = 'database qualification role policy could not be enforced';
    END IF;
    INSERT INTO iori_db_order.scope_provider_qualifications (parent_writer_oid, qualifier_oid, qualifier_name)
        VALUES (parent_writer, login.qualifier_oid, expected);
    RETURN true;
END
$qualification$;

CREATE FUNCTION iori_db_order.current_scope_qualification(text, text, text, text, text)
RETURNS TABLE (generation bigint, qualifier_oid oid, qualifier_name name)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $current$
    SELECT p.generation, q.qualifier_oid, q.qualifier_name
    FROM iori_db_order.scope_provider_pairs AS p
    JOIN iori_db_order.scope_provider_qualifications AS q ON q.parent_writer_oid = p.writer_oid
    JOIN iori_db_order.scope_provider_installation AS installed ON installed.installation_id = p.installation_id
    WHERE (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id) = ($1, $2, $3, $4, $5)
        AND installed.singleton AND installed.qualification_enabled
        AND q.qualifier_name = ('iori_dbo_q_' || pg_catalog.substr(p.writer_name::text, 12))::name
        AND q.qualifier_oid NOT IN (p.writer_oid, p.reader_oid)
        AND iori_db_order.scope_provider_environment($1, $2, $3, $4, $5)
        AND iori_db_order.scope_provider_login_matches(p.writer_oid, p.writer_name, 'writer', true)
        AND iori_db_order.scope_provider_login_matches(p.reader_oid, p.reader_name, 'reader', true)
        AND iori_db_order.scope_provider_login_matches(q.qualifier_oid, q.qualifier_name, 'qualification', true)
        AND NOT EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS newer
            WHERE (newer.installation_id, newer.account_id, newer.project_id, newer.application_id, newer.environment_id) =
                ($1, $2, $3, $4, $5) AND newer.generation > p.generation)
        AND NOT EXISTS (SELECT FROM iori_db_order.scope_provider_enrollments AS newer
            WHERE (newer.installation_id, newer.account_id, newer.project_id, newer.application_id, newer.environment_id) =
                ($1, $2, $3, $4, $5) AND newer.enrollment_generation > p.generation)
        AND (SELECT count(*) FROM iori_db_order.scope_provider_enrollments AS enrolled
            WHERE (enrolled.installation_id, enrolled.account_id, enrolled.project_id, enrolled.application_id,
                enrolled.environment_id, enrolled.enrollment_generation) = ($1, $2, $3, $4, $5, p.generation)
            AND (enrolled.login_kind, enrolled.login_oid, enrolled.login_name) IN
                (('writer', p.writer_oid, p.writer_name), ('reader', p.reader_oid, p.reader_name))
            AND NOT enrolled.retired) = 2;
$current$;

CREATE FUNCTION iori_db_order.fence_scope_qualification(parent_writer oid, writer_name name) RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET createrole_self_grant = ''
AS $fence_qualification$
DECLARE
    login iori_db_order.scope_provider_qualifications%ROWTYPE;
    expected name := 'iori_dbo_q_' || pg_catalog.substr(writer_name::text, 12);
BEGIN
    SELECT q.* INTO login FROM iori_db_order.scope_provider_qualifications AS q WHERE q.parent_writer_oid = parent_writer;
    IF NOT FOUND THEN
        RETURN NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role WHERE role.rolname = expected);
    END IF;
    IF login.qualifier_name <> expected
        OR NOT iori_db_order.scope_provider_login_matches(login.qualifier_oid, expected, 'qualification', NULL, false) THEN
        RETURN false;
    END IF;
    IF NOT iori_db_order.scope_provider_login_matches(login.qualifier_oid, expected, 'qualification', false) THEN
        EXECUTE pg_catalog.format('ALTER ROLE %I NOLOGIN PASSWORD NULL', expected);
    END IF;
    RETURN iori_db_order.scope_provider_login_matches(login.qualifier_oid, expected, 'qualification', false);
END
$fence_qualification$;

CREATE FUNCTION iori_db_order.scope_qualification_is_drained(parent_writer oid, writer_name name) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $drained$
DECLARE
    login iori_db_order.scope_provider_qualifications%ROWTYPE;
    expected name := 'iori_dbo_q_' || pg_catalog.substr(writer_name::text, 12);
BEGIN
    SELECT q.* INTO login FROM iori_db_order.scope_provider_qualifications AS q WHERE q.parent_writer_oid = parent_writer;
    IF NOT FOUND THEN
        RETURN NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role WHERE role.rolname = expected);
    END IF;
    PERFORM pg_catalog.pg_stat_clear_snapshot();
    RETURN login.qualifier_name = expected
        AND iori_db_order.scope_provider_login_matches(login.qualifier_oid, expected, 'qualification', false)
        AND NOT EXISTS (SELECT FROM pg_catalog.pg_stat_activity AS connection WHERE connection.usesysid = login.qualifier_oid);
END
$drained$;

CREATE FUNCTION iori_db_order.allocate_scope_provider_pair(
    target_installation text, target_account text, target_project text, target_application text, target_environment text
) RETURNS TABLE (outcome text, generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp SET createrole_self_grant = ''
AS $allocate$
DECLARE
    pair iori_db_order.scope_provider_pairs%ROWTYPE;
    retired_logins integer;
    latest_enrollment bigint;
    suffix text;
BEGIN
    outcome := 'denied';
    generation := 0;
    writer_oid := 0;
    writer_name := '';
    reader_oid := 0;
    reader_name := '';
    IF NOT iori_db_order.scope_provider_caller()
        OR pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR (target_installation COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND target_account COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND target_project COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
            AND target_application COLLATE "C" ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'
            AND target_environment COLLATE "C" ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$') IS NOT TRUE THEN
        RETURN NEXT;
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
        'iori/database-order/scope-enrollment/v1', target_installation, target_account, target_project,
        target_application, target_environment)::text, 0));
    IF NOT iori_db_order.scope_provider_environment(target_installation, target_account, target_project,
        target_application, target_environment) THEN
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT p.* INTO pair FROM iori_db_order.scope_provider_pairs AS p
    WHERE (p.installation_id, p.account_id, p.project_id, p.application_id, p.environment_id) =
        (target_installation, target_account, target_project, target_application, target_environment)
    ORDER BY p.generation DESC LIMIT 1;

    outcome := 'conflict';
    IF pair.generation IS NOT NULL THEN
        SELECT count(*) INTO retired_logins FROM iori_db_order.scope_provider_enrollments AS enrolled
        WHERE enrolled.retired AND (enrolled.installation_id, enrolled.account_id, enrolled.project_id,
            enrolled.application_id, enrolled.environment_id, enrolled.enrollment_generation) =
            (target_installation, target_account, target_project, target_application, target_environment, pair.generation)
            AND (enrolled.login_kind, enrolled.login_oid, enrolled.login_name) IN
                (('writer', pair.writer_oid, pair.writer_name), ('reader', pair.reader_oid, pair.reader_name));
        IF retired_logins = 0 THEN
            IF iori_db_order.scope_provider_login_matches(pair.writer_oid, pair.writer_name, 'writer', true)
                AND iori_db_order.scope_provider_login_matches(pair.reader_oid, pair.reader_name, 'reader', true)
                AND iori_db_order.allocate_scope_qualification(pair.writer_oid, pair.writer_name) THEN
                outcome := 'ok';
                generation := pair.generation;
                writer_oid := pair.writer_oid;
                writer_name := pair.writer_name;
                reader_oid := pair.reader_oid;
                reader_name := pair.reader_name;
            END IF;
            RETURN NEXT;
            RETURN;
        END IF;
        IF retired_logins <> 2
            OR NOT iori_db_order.scope_provider_login_matches(pair.writer_oid, pair.writer_name, 'writer', false)
            OR NOT iori_db_order.scope_provider_login_matches(pair.reader_oid, pair.reader_name, 'reader', false)
            OR NOT iori_db_order.scope_qualification_is_drained(pair.writer_oid, pair.writer_name) THEN
            RETURN NEXT;
            RETURN;
        END IF;
    END IF;

    SELECT coalesce(max(enrolled.enrollment_generation), 0) INTO latest_enrollment
    FROM iori_db_order.scope_provider_enrollments AS enrolled
    WHERE (enrolled.installation_id, enrolled.account_id, enrolled.project_id, enrolled.application_id, enrolled.environment_id) =
        (target_installation, target_account, target_project, target_application, target_environment)
    HAVING count(*) FILTER (WHERE NOT enrolled.retired) = 0;
    IF latest_enrollment IS NULL OR latest_enrollment = 9223372036854775807
        OR (pair.generation IS NOT NULL AND pair.generation <> latest_enrollment) THEN
        RETURN NEXT;
        RETURN;
    END IF;

    pair.generation := latest_enrollment + 1;
    suffix := pg_catalog.substr(pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        pg_catalog.concat_ws(E'\n', 'iori/database-order/scope-provider/v1', target_installation, target_account,
            target_project, target_application, target_environment, pair.generation::text), 'UTF8')), 'hex'), 1, 48);
    pair.writer_name := 'iori_dbo_w_' || suffix;
    pair.reader_name := 'iori_dbo_r_' || suffix;

    -- Let CREATE ROLE prove non-existence. A conflict rolls back both roles
    -- and all grants, including when only the second name was occupied.
    EXECUTE pg_catalog.format('CREATE ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL',
        pair.writer_name);
    EXECUTE pg_catalog.format('CREATE ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL',
        pair.reader_name);
    EXECUTE pg_catalog.format('GRANT iori_db_order_runtime, iori_db_order_effect_runtime TO %I WITH ADMIN FALSE, INHERIT TRUE, SET FALSE',
        pair.writer_name);
    EXECUTE pg_catalog.format('GRANT iori_db_order_metadata TO %I WITH ADMIN FALSE, INHERIT TRUE, SET FALSE',
        pair.reader_name);
    SELECT role.oid INTO STRICT pair.writer_oid FROM pg_catalog.pg_roles AS role WHERE role.rolname = pair.writer_name;
    SELECT role.oid INTO STRICT pair.reader_oid FROM pg_catalog.pg_roles AS role WHERE role.rolname = pair.reader_name;
    IF EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS original
        WHERE original.writer_oid IN (pair.writer_oid, pair.reader_oid) OR original.reader_oid IN (pair.writer_oid, pair.reader_oid)) THEN
        RAISE unique_violation USING MESSAGE = 'database order role identity already recorded';
    END IF;
    IF NOT iori_db_order.scope_provider_login_matches(pair.writer_oid, pair.writer_name, 'writer', true)
        OR NOT iori_db_order.scope_provider_login_matches(pair.reader_oid, pair.reader_name, 'reader', true) THEN
        RAISE check_violation USING MESSAGE = 'database order role policy could not be enforced';
    END IF;
    INSERT INTO iori_db_order.scope_provider_pairs
        (installation_id, account_id, project_id, application_id, environment_id, generation, writer_oid, writer_name, reader_oid, reader_name)
        VALUES (target_installation, target_account, target_project, target_application, target_environment,
            pair.generation, pair.writer_oid, pair.writer_name, pair.reader_oid, pair.reader_name);
    IF NOT iori_db_order.allocate_scope_qualification(pair.writer_oid, pair.writer_name) THEN
        RAISE check_violation USING MESSAGE = 'database qualification role could not be allocated';
    END IF;
    outcome := 'ok';
    generation := pair.generation;
    writer_oid := pair.writer_oid;
    writer_name := pair.writer_name;
    reader_oid := pair.reader_oid;
    reader_name := pair.reader_name;
    RETURN NEXT;
EXCEPTION WHEN duplicate_object OR unique_violation THEN
    outcome := 'conflict';
    generation := 0;
    writer_oid := 0;
    writer_name := '';
    reader_oid := 0;
    reader_name := '';
    RETURN NEXT;
END
$allocate$;

CREATE FUNCTION iori_db_order.confirm_scope_provider_pair(
    target_installation text, target_account text, target_project text, target_application text, target_environment text,
    target_generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET createrole_self_grant = ''
AS $confirm$
    SELECT iori_db_order.scope_provider_caller()
        AND EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS pair
            WHERE (pair.installation_id, pair.account_id, pair.project_id, pair.application_id, pair.environment_id,
                pair.generation, pair.writer_oid, pair.writer_name, pair.reader_oid, pair.reader_name) =
                ($1, $2, $3, $4, $5, $6, $7, $8::name, $9, $10::name)
                AND pair.writer_name::text = $8 AND pair.reader_name::text = $10)
        AND NOT EXISTS (SELECT FROM iori_db_order.scope_provider_enrollments AS enrolled
            WHERE enrolled.login_oid IN ($7, $9) AND enrolled.retired)
        AND iori_db_order.scope_provider_environment($1, $2, $3, $4, $5)
        AND iori_db_order.scope_provider_login_matches($7, $8::name, 'writer', true)
        AND iori_db_order.scope_provider_login_matches($9, $10::name, 'reader', true);
$confirm$;

CREATE FUNCTION iori_db_order.fence_scope_provider_pair(
    target_installation text, target_account text, target_project text, target_application text, target_environment text,
    target_generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET createrole_self_grant = ''
AS $fence$
BEGIN
    IF NOT iori_db_order.scope_provider_caller()
        OR pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN 'denied';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
        'iori/database-order/scope-enrollment/v1', target_installation, target_account, target_project,
        target_application, target_environment)::text, 0));
    IF NOT EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS pair
        WHERE (pair.installation_id, pair.account_id, pair.project_id, pair.application_id, pair.environment_id,
            pair.generation, pair.writer_oid, pair.writer_name, pair.reader_oid, pair.reader_name) =
            (target_installation, target_account, target_project, target_application, target_environment,
                target_generation, $7, $8::name, $9, $10::name)
            AND pair.writer_name::text = $8 AND pair.reader_name::text = $10)
        OR (SELECT count(*) FROM iori_db_order.scope_provider_enrollments AS enrolled
            WHERE (enrolled.installation_id, enrolled.account_id, enrolled.project_id, enrolled.application_id,
                enrolled.environment_id, enrolled.enrollment_generation) =
                (target_installation, target_account, target_project, target_application, target_environment, target_generation)
                AND (enrolled.login_kind, enrolled.login_oid, enrolled.login_name) IN
                    (('writer', writer_oid, writer_name::name), ('reader', reader_oid, reader_name::name))) <> 2 THEN
        RETURN 'denied';
    END IF;

    IF iori_db_order.scope_provider_login_matches(writer_oid, writer_name::name, 'writer', false)
        AND iori_db_order.scope_provider_login_matches(reader_oid, reader_name::name, 'reader', false) THEN
        RETURN CASE WHEN iori_db_order.fence_scope_qualification(writer_oid, writer_name::name) THEN 'ok' ELSE 'conflict' END;
    END IF;
    -- Password drift blocks all active uses. Fencing may remove it only after
    -- both recorded identities and all their remaining role attributes match.
    IF NOT iori_db_order.scope_provider_login_matches(writer_oid, writer_name::name, 'writer', NULL, false)
        OR NOT iori_db_order.scope_provider_login_matches(reader_oid, reader_name::name, 'reader', NULL, false)
        OR NOT iori_db_order.fence_scope_qualification(writer_oid, writer_name::name) THEN
        RETURN 'conflict';
    END IF;

    EXECUTE pg_catalog.format('ALTER ROLE %I NOLOGIN PASSWORD NULL', writer_name);
    EXECUTE pg_catalog.format('ALTER ROLE %I NOLOGIN PASSWORD NULL', reader_name);
    IF NOT iori_db_order.scope_provider_login_matches(writer_oid, writer_name::name, 'writer', false)
        OR NOT iori_db_order.scope_provider_login_matches(reader_oid, reader_name::name, 'reader', false) THEN
        RAISE check_violation USING MESSAGE = 'database order role identity changed during fencing';
    END IF;
    RETURN 'ok';
EXCEPTION WHEN check_violation OR undefined_object OR insufficient_privilege THEN
    RETURN 'conflict';
END
$fence$;

CREATE OR REPLACE FUNCTION iori_db_order.scope_provider_active_login(oid, name) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $provider$
    SELECT CASE WHEN $2::text COLLATE "C" ~ '^iori_dbo_[wr]_' THEN
        EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS pair
            JOIN iori_db_order.scope_provider_passwordless AS writer ON (writer.oid, writer.rolname) = (pair.writer_oid, pair.writer_name)
            JOIN iori_db_order.scope_provider_passwordless AS reader ON (reader.oid, reader.rolname) = (pair.reader_oid, pair.reader_name)
            WHERE (pair.writer_oid, pair.writer_name) = ($1, $2) OR (pair.reader_oid, pair.reader_name) = ($1, $2))
        ELSE true
    END;
$provider$;

CREATE OR REPLACE FUNCTION iori_db_order.scope_provider_allows(
    retire boolean, target_installation text, target_account text, target_project text, target_application text, target_environment text,
    target_generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text
) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $guard$
    SELECT CASE WHEN $9 COLLATE "C" ~ '^iori_dbo_[wr]_' OR $11 COLLATE "C" ~ '^iori_dbo_[wr]_'
        THEN EXISTS (SELECT FROM iori_db_order.scope_provider_pairs AS pair
            WHERE (pair.installation_id, pair.account_id, pair.project_id, pair.application_id, pair.environment_id,
                pair.generation, pair.writer_oid, pair.writer_name, pair.reader_oid, pair.reader_name) =
                ($2, $3, $4, $5, $6, $7, $8, $9::name, $10, $11::name)
                AND pair.writer_name::text = $9 AND pair.reader_name::text = $11)
            AND CASE WHEN $1 THEN iori_db_order.scope_provider_login_matches($8, $9::name, 'writer', false)
                AND iori_db_order.scope_provider_login_matches($10, $11::name, 'reader', false)
                ELSE iori_db_order.confirm_scope_provider_pair($2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            END
        ELSE (SELECT count(*) = 2 FROM iori_db_order.runtime_scopes AS enrolled
            WHERE (enrolled.installation_id, enrolled.account_id, enrolled.project_id, enrolled.application_id,
                enrolled.environment_id, enrolled.enrollment_generation) = ($2, $3, $4, $5, $6, $7)
                AND (enrolled.login_kind, enrolled.login_oid, enrolled.login_name) IN
                    (('writer', $8, $9::name), ('reader', $10, $11::name)))
    END;
$guard$;

-- Replace the legacy guard only when the schema installer enrolled the
-- qualification group and its policies. The dynamic path binds the SQL
-- session identity to the exact live parent enrollment.
DO $qualification_rls$
BEGIN
    IF (SELECT qualification_enabled FROM iori_db_order.scope_provider_installation WHERE singleton) THEN
        CREATE OR REPLACE FUNCTION iori_db_order.qualification_scope_matches(text, text, text, text, text) RETURNS boolean
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $scope$
            SELECT NOT pg_catalog.pg_is_in_recovery()
                AND EXISTS (SELECT FROM iori_db_order.current_scope_qualification($1,$2,$3,$4,$5) AS q
                    JOIN pg_catalog.pg_roles AS role ON (role.oid, role.rolname) = (q.qualifier_oid, q.qualifier_name)
                    WHERE role.rolname = session_user);
        $scope$;
        ALTER FUNCTION iori_db_order.qualification_scope_matches(text, text, text, text, text) OWNER TO iori_db_order_scope_provider;
    END IF;
END
$qualification_rls$;

CREATE OR REPLACE FUNCTION iori_db_order.scope_qualification_retirement_ready(writer_oid oid, writer_name name) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $retirement$
    SELECT CASE WHEN writer_name::text COLLATE "C" ~ '^iori_dbo_w_' THEN
        iori_db_order.scope_qualification_is_drained(writer_oid, writer_name)
    ELSE true END;
$retirement$;

REVOKE ALL ON FUNCTION iori_db_order.scope_provider_caller(),
    iori_db_order.scope_provider_installation_matches(text),
    iori_db_order.scope_provider_environment(text, text, text, text, text),
    iori_db_order.scope_provider_login_matches(oid, name, text, boolean, boolean),
    iori_db_order.allocate_scope_qualification(oid, name),
    iori_db_order.current_scope_qualification(text, text, text, text, text),
    iori_db_order.fence_scope_qualification(oid, name),
    iori_db_order.scope_qualification_is_drained(oid, name),
    iori_db_order.scope_qualification_retirement_ready(oid, name),
    iori_db_order.allocate_scope_provider_pair(text, text, text, text, text),
    iori_db_order.confirm_scope_provider_pair(text, text, text, text, text, bigint, oid, text, oid, text),
    iori_db_order.fence_scope_provider_pair(text, text, text, text, text, bigint, oid, text, oid, text)
    FROM PUBLIC, iori_db_order_runtime, iori_db_order_effect_runtime, iori_db_order_metadata;

ALTER FUNCTION iori_db_order.scope_provider_caller() OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.scope_provider_installation_matches(text) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.scope_provider_environment(text, text, text, text, text) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.scope_provider_login_matches(oid, name, text, boolean, boolean) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.allocate_scope_qualification(oid, name) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.current_scope_qualification(text, text, text, text, text) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.fence_scope_qualification(oid, name) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.scope_qualification_is_drained(oid, name) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.scope_qualification_retirement_ready(oid, name) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.allocate_scope_provider_pair(text, text, text, text, text) OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.confirm_scope_provider_pair(text, text, text, text, text, bigint, oid, text, oid, text)
    OWNER TO iori_db_order_scope_provider;
ALTER FUNCTION iori_db_order.fence_scope_provider_pair(text, text, text, text, text, bigint, oid, text, oid, text)
    OWNER TO iori_db_order_scope_provider;

GRANT EXECUTE ON FUNCTION iori_db_order.scope_provider_installation_matches(text),
    iori_db_order.allocate_scope_provider_pair(text, text, text, text, text),
    iori_db_order.confirm_scope_provider_pair(text, text, text, text, text, bigint, oid, text, oid, text),
    iori_db_order.fence_scope_provider_pair(text, text, text, text, text, bigint, oid, text, oid, text)
    TO iori_db_order_scope_registrar;

DO $schema_owner$
DECLARE
    installer name;
BEGIN
    SELECT role.rolname INTO STRICT installer FROM pg_catalog.pg_namespace AS schema
    JOIN pg_catalog.pg_roles AS role ON role.oid = schema.nspowner
    WHERE schema.nspname = 'iori_db_order';
    EXECUTE pg_catalog.format(
        'GRANT SELECT ON iori_db_order.scope_provider_pairs, iori_db_order.scope_provider_passwordless TO %I', installer);
    EXECUTE pg_catalog.format(
        'GRANT EXECUTE ON FUNCTION iori_db_order.scope_provider_login_matches(oid, name, text, boolean, boolean) TO %I', installer);
    EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION iori_db_order.confirm_scope_provider_pair(text, text, text, text, text, bigint, oid, text, oid, text) TO %I', installer);
    EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION iori_db_order.scope_qualification_retirement_ready(oid, name) TO %I', installer);
    EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION iori_db_order.qualification_scope_matches(text, text, text, text, text) TO %I', installer);
END
$schema_owner$;
