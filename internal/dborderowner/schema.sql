-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Install in the dedicated schema provisioned to the restricted SQL installer.
-- The operator creates the NOLOGIN groups. The separate registrar enrolls
-- CNPG-managed logins for confirmed Environments.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_roles
        WHERE rolname IN ('iori_db_order_runtime', 'iori_db_order_metadata')
            AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
    ) <> 2 THEN
        RAISE EXCEPTION 'restricted database order runtime and metadata groups are required';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_namespace
        WHERE nspname = 'iori_db_order' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'the database order installer must own the dedicated schema';
    END IF;
END
$roles$;

-- Identity is the role's current OID and name. Automated enrollment adds an
-- immutable generation and kind to both logins. Existing operator enrollments
-- keep their original scope and are separate from the automated generations.
CREATE TABLE iori_db_order.runtime_scopes (
    login_oid oid PRIMARY KEY,
    login_name name NOT NULL UNIQUE,
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    enrollment_generation bigint,
    login_kind text COLLATE "C",
    enrollment_proof_digest text COLLATE "C",
    enrolled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (installation_id, account_id, project_id, application_id, environment_id, enrollment_generation, login_kind),
    CHECK ((enrollment_generation IS NULL AND login_kind IS NULL AND enrollment_proof_digest IS NULL)
        OR (enrollment_generation IS NOT NULL AND enrollment_generation > 0 AND login_kind IS NOT NULL
            AND login_kind IN ('writer', 'reader') AND enrollment_proof_digest IS NOT NULL
            AND enrollment_proof_digest ~ '^sha256:[0-9a-f]{64}$'))
);

CREATE TABLE iori_db_order.runtime_scope_retirements (
    login_oid oid PRIMARY KEY REFERENCES iori_db_order.runtime_scopes (login_oid),
    proof_digest text COLLATE "C" NOT NULL CHECK (proof_digest ~ '^sha256:[0-9a-f]{64}$'),
    retired_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION iori_db_order.protect_scope_enrollment() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $immutable$
BEGIN
    RAISE check_violation USING MESSAGE = 'database order runtime scope enrollments are immutable';
END
$immutable$;
CREATE TRIGGER protect_scope_enrollment BEFORE UPDATE OR DELETE ON iori_db_order.runtime_scopes
    FOR EACH ROW EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.runtime_scopes ENABLE ALWAYS TRIGGER protect_scope_enrollment;
CREATE TRIGGER protect_scope_enrollment_truncate BEFORE TRUNCATE ON iori_db_order.runtime_scopes
    FOR EACH STATEMENT EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.runtime_scopes ENABLE ALWAYS TRIGGER protect_scope_enrollment_truncate;
CREATE TRIGGER protect_scope_retirement BEFORE UPDATE OR DELETE ON iori_db_order.runtime_scope_retirements
    FOR EACH ROW EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.runtime_scope_retirements ENABLE ALWAYS TRIGGER protect_scope_retirement;
CREATE TRIGGER protect_scope_retirement_truncate BEFORE TRUNCATE ON iori_db_order.runtime_scope_retirements
    FOR EACH STATEMENT EXECUTE FUNCTION iori_db_order.protect_scope_enrollment();
ALTER TABLE iori_db_order.runtime_scope_retirements ENABLE ALWAYS TRIGGER protect_scope_retirement_truncate;

-- Only the schema owner, via the checked functions, uses these tables. With
-- no policies an incidental table grant cannot expose or mutate enrollments.
ALTER TABLE iori_db_order.runtime_scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.runtime_scope_retirements ENABLE ROW LEVEL SECURITY;

-- CNPG grants the named NOLOGIN groups directly to an INHERIT login. Reject
-- extra authorities, group nesting, and administrative membership options.
CREATE FUNCTION iori_db_order.scope_login_matches(oid, name, text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $login$
    SELECT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS login
        WHERE login.oid = $1 AND login.rolname = $2 AND login.rolcanlogin AND login.rolinherit
            AND NOT (login.rolsuper OR login.rolbypassrls OR login.rolcreaterole OR login.rolcreatedb OR login.rolreplication)
            AND (SELECT count(DISTINCT granted.oid) = CASE WHEN $3 = 'writer' THEN 2 ELSE 1 END
                AND bool_and(membership.inherit_option AND NOT membership.admin_option
                    AND ($2::text COLLATE "C" !~ '^iori_dbo_[wr]_' OR NOT membership.set_option)
                    AND NOT (granted.rolcanlogin OR granted.rolsuper OR granted.rolbypassrls
                        OR granted.rolcreaterole OR granted.rolcreatedb OR granted.rolreplication)
                    AND CASE $3
                        WHEN 'writer' THEN granted.rolname IN ('iori_db_order_runtime', 'iori_db_order_effect_runtime')
                        WHEN 'reader' THEN granted.rolname = 'iori_db_order_metadata'
                        ELSE false
                    END
                    AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS parent WHERE parent.member = granted.oid))
                FROM pg_catalog.pg_auth_members AS membership
                JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
                WHERE membership.member = login.oid)
    );
$login$;

-- Provider installations replace this guard to check current credentials.
CREATE FUNCTION iori_db_order.scope_provider_active_login(oid, name) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $provider$
    SELECT $2::text COLLATE "C" !~ '^iori_dbo_[wr]_';
$provider$;

-- A dynamic qualification login requires a provider-specific identity and
-- enrollment check. The legacy schema grants no access to the reserved role
-- prefix until that authority is installed.
CREATE FUNCTION iori_db_order.qualification_scope_matches(text, text, text, text, text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $qualification$
    SELECT false;
$qualification$;
REVOKE ALL ON FUNCTION iori_db_order.qualification_scope_matches(text, text, text, text, text) FROM PUBLIC;

CREATE FUNCTION iori_db_order.runtime_scope_matches(text, text, text, text, text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $runtime_scope$
    SELECT NOT pg_catalog.pg_is_in_recovery() AND EXISTS (
        SELECT FROM iori_db_order.runtime_scopes AS enrolled
        JOIN pg_catalog.pg_roles AS login ON login.oid = enrolled.login_oid AND login.rolname = enrolled.login_name
        WHERE login.rolname = session_user AND login.rolcanlogin
            AND (enrolled.installation_id, enrolled.account_id, enrolled.project_id, enrolled.application_id, enrolled.environment_id)
                = ($1, $2, $3, $4, $5)
            AND NOT EXISTS (SELECT FROM iori_db_order.runtime_scope_retirements AS retired WHERE retired.login_oid = enrolled.login_oid)
            AND iori_db_order.scope_provider_active_login(login.oid, login.rolname)
            AND (enrolled.login_kind IS NULL OR iori_db_order.scope_login_matches(login.oid, login.rolname, enrolled.login_kind))
    );
$runtime_scope$;

-- TLS activity is visible to the authenticated login. Evaluate it before
-- the private enrollment checks run under their separate SQL owners.
CREATE FUNCTION iori_db_order.scope_matches(text, text, text, text, text) RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp
AS $scope$
BEGIN
    IF session_user::text COLLATE "C" ~ '^iori_dbo_q_' THEN
        RETURN EXISTS (SELECT FROM pg_catalog.pg_stat_ssl AS connection
            WHERE connection.pid = pg_catalog.pg_backend_pid() AND connection.ssl AND connection.client_dn IS NOT NULL)
            AND iori_db_order.qualification_scope_matches($1,$2,$3,$4,$5);
    END IF;
    RETURN iori_db_order.runtime_scope_matches($1,$2,$3,$4,$5);
END
$scope$;

-- The optional provider replaces this guard with exact ledger verification.
-- Keep its namespace reserved even in installations with only native enrollment.
CREATE FUNCTION iori_db_order.scope_provider_allows(
    retire boolean, target_installation text, target_account text, target_project text, target_application text, target_environment text,
    target_generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text
) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $guard$
    SELECT writer_name COLLATE "C" !~ '^iori_dbo_[wr]_' AND reader_name COLLATE "C" !~ '^iori_dbo_[wr]_';
$guard$;

-- Only the separate registrar may call this function. The registrar verifies
-- fresh external evidence for the exact scope, generation, and both native
-- identities before calling SQL. Its login has no access to the protected
-- rows, role administration, or credential issuance.
CREATE FUNCTION iori_db_order.scope_qualification_retirement_ready(writer_oid oid, writer_name name) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp
AS $retirement$
    SELECT writer_name::text COLLATE "C" !~ '^iori_dbo_w_';
$retirement$;
REVOKE ALL ON FUNCTION iori_db_order.scope_qualification_retirement_ready(oid, name) FROM PUBLIC;

CREATE FUNCTION iori_db_order.change_scope_enrollment(
    retire boolean, target_installation text, target_account text, target_project text, target_application text, target_environment text,
    target_generation bigint, writer_oid oid, writer_name text, reader_oid oid, reader_name text, evidence_digest text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $enroll$
DECLARE
    latest_generation bigint;
    matching_logins integer;
    retired_logins integer;
BEGIN
    IF session_user <> 'iori_db_order_scope_registrar' OR pg_catalog.pg_is_in_recovery() THEN
        RETURN 'denied';
    END IF;
    IF (retire IS NOT NULL AND target_generation > 0 AND writer_oid <> 0 AND reader_oid <> 0 AND writer_oid <> reader_oid
        AND writer_name <> reader_name AND writer_name COLLATE "C" ~ '^[a-z0-9][a-z0-9_-]{0,62}$'
        AND reader_name COLLATE "C" ~ '^[a-z0-9][a-z0-9_-]{0,62}$'
        AND target_installation COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        AND target_account COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        AND target_project COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
        AND target_application COLLATE "C" ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'
        AND target_environment COLLATE "C" ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'
        AND evidence_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$') IS NOT TRUE THEN
        RETURN 'invalid';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(pg_catalog.jsonb_build_array(
        'iori/database-order/scope-enrollment/v1', target_installation, target_account, target_project,
        target_application, target_environment)::text, 0));
    IF NOT iori_db_order.scope_provider_allows(retire, target_installation, target_account, target_project,
        target_application, target_environment, target_generation, writer_oid, writer_name, reader_oid, reader_name) THEN
        RETURN 'denied';
    END IF;

    SELECT coalesce(max(s.enrollment_generation), 0) INTO latest_generation
    FROM iori_db_order.runtime_scopes AS s
    WHERE (s.installation_id, s.account_id, s.project_id, s.application_id, s.environment_id) =
        (target_installation, target_account, target_project, target_application, target_environment);

    SELECT count(*), count(r.login_oid) INTO matching_logins, retired_logins
    FROM iori_db_order.runtime_scopes AS s
    LEFT JOIN iori_db_order.runtime_scope_retirements AS r ON r.login_oid = s.login_oid
    WHERE (s.installation_id, s.account_id, s.project_id, s.application_id, s.environment_id, s.enrollment_generation) =
        (target_installation, target_account, target_project, target_application, target_environment, target_generation)
        AND (s.login_kind, s.login_oid, s.login_name) IN
            (('writer', writer_oid, writer_name::name), ('reader', reader_oid, reader_name::name));

    IF retire THEN
        IF matching_logins <> 2 THEN
            RETURN 'conflict';
        END IF;
        IF retired_logins = 2 THEN
            RETURN 'ok';
        END IF;
        -- The provisioner first disables the native logins and closes all of
        -- their sessions. An old repeatable-read snapshot may outlive a marker.
        PERFORM pg_catalog.pg_stat_clear_snapshot();
        IF retired_logins <> 0
            OR NOT iori_db_order.scope_qualification_retirement_ready(writer_oid, writer_name::name)
            OR EXISTS (SELECT FROM pg_catalog.pg_roles AS login WHERE login.oid IN (writer_oid, reader_oid) AND login.rolcanlogin)
            OR EXISTS (SELECT FROM pg_catalog.pg_stat_activity AS connection WHERE connection.usesysid IN (writer_oid, reader_oid)) THEN
            RETURN 'unavailable';
        END IF;
        INSERT INTO iori_db_order.runtime_scope_retirements (login_oid, proof_digest)
            VALUES (writer_oid, evidence_digest), (reader_oid, evidence_digest);
        RETURN 'ok';
    END IF;

    IF (target_generation = latest_generation AND (matching_logins <> 2 OR retired_logins <> 0))
        OR (target_generation <> latest_generation AND target_generation - 1 <> latest_generation) THEN
        RETURN 'conflict';
    END IF;
    IF NOT iori_db_order.scope_login_matches(writer_oid, writer_name::name, 'writer')
        OR NOT iori_db_order.scope_login_matches(reader_oid, reader_name::name, 'reader')
        OR EXISTS (SELECT FROM pg_catalog.pg_roles AS login WHERE login.oid IN (writer_oid, reader_oid)
            AND (NOT pg_catalog.has_database_privilege(login.oid, current_database(), 'CONNECT')
                OR pg_catalog.has_database_privilege(login.oid, current_database(), 'CREATE, TEMPORARY')
                OR pg_catalog.has_schema_privilege(login.oid, 'iori_db_order', 'CREATE')
                OR NOT pg_catalog.has_function_privilege(login.oid, 'pg_catalog.pg_control_system()', 'EXECUTE'))) THEN
        RETURN 'denied';
    END IF;
    IF matching_logins = 2 THEN
        RETURN 'ok';
    END IF;
    BEGIN
        INSERT INTO iori_db_order.runtime_scopes (login_oid, login_name, installation_id, account_id, project_id,
            application_id, environment_id, enrollment_generation, login_kind, enrollment_proof_digest)
        VALUES (writer_oid, writer_name, target_installation, target_account, target_project, target_application,
                target_environment, target_generation, 'writer', evidence_digest),
               (reader_oid, reader_name, target_installation, target_account, target_project, target_application,
                target_environment, target_generation, 'reader', evidence_digest);
    EXCEPTION WHEN unique_violation THEN
        RETURN 'conflict';
    END;
    RETURN 'ok';
END
$enroll$;

CREATE TABLE iori_db_order.orders (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    request_id text COLLATE "C" NOT NULL CHECK (request_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    class text COLLATE "C" NOT NULL CHECK (class = 'postgres-small'),
    attempt_id uuid NOT NULL,
    decision_id uuid NOT NULL,
    controller_subject_id text COLLATE "C" NOT NULL CHECK (controller_subject_id ~ '^service_account:[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0),
    spec_revision bigint NOT NULL CHECK (spec_revision > 0),
    spec_digest text COLLATE "C" NOT NULL CHECK (spec_digest ~ '^sha256:[0-9a-f]{64}$'),
    targets_digest text COLLATE "C" NOT NULL CHECK (targets_digest ~ '^sha256:[0-9a-f]{64}$'),
    evidence_digest text COLLATE "C" NOT NULL CHECK (evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, request_id),
    UNIQUE (installation_id, attempt_id),
    UNIQUE (installation_id, decision_id),
    UNIQUE (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
);

CREATE TABLE iori_db_order.resources (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    cluster_id text COLLATE "C" NOT NULL CHECK (cluster_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    namespace_uid uuid NOT NULL,
    database_cluster_uid uuid NOT NULL,
    database_uid uuid NOT NULL,
    runtime_role_uid uuid NOT NULL,
    evidence_digest text COLLATE "C" NOT NULL CHECK (evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
        REFERENCES iori_db_order.orders (installation_id, account_id, project_id, application_id, environment_id, attempt_id),
    UNIQUE (installation_id, cluster_id, database_cluster_uid),
    UNIQUE (installation_id, cluster_id, database_uid),
    UNIQUE (installation_id, cluster_id, runtime_role_uid),
    CHECK (database_cluster_uid <> database_uid AND database_cluster_uid <> runtime_role_uid AND database_uid <> runtime_role_uid)
);

CREATE TABLE iori_db_order.publications (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    source_id text COLLATE "C" NOT NULL CHECK (source_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    logical_version text COLLATE "C" NOT NULL CHECK (logical_version = 'initial'),
    vault_origin text COLLATE "C" NOT NULL CHECK (octet_length(vault_origin) BETWEEN 1 AND 2048),
    vault_namespace text COLLATE "C" NOT NULL CHECK (octet_length(vault_namespace) <= 1024),
    vault_kv_mount text COLLATE "C" NOT NULL CHECK (octet_length(vault_kv_mount) BETWEEN 1 AND 1024),
    vault_path text COLLATE "C" NOT NULL CHECK (octet_length(vault_path) BETWEEN 1 AND 2048),
    kv_version bigint NOT NULL CHECK (kv_version = 1),
    evidence_digest text COLLATE "C" NOT NULL CHECK (evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
    openbao_generation text COLLATE "C" NOT NULL DEFAULT '',
    openbao_namespace_id text COLLATE "C" NOT NULL DEFAULT '',
    openbao_mount_accessor text COLLATE "C" NOT NULL DEFAULT '',
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
        REFERENCES iori_db_order.resources (installation_id, account_id, project_id, application_id, environment_id, attempt_id),
    UNIQUE (installation_id, source_id),
    UNIQUE (installation_id, vault_origin, vault_namespace, vault_path, kv_version),
    CHECK (octet_length(vault_origin) + octet_length(vault_namespace) + octet_length(vault_path) <= 1024),
    CONSTRAINT publication_openbao_enrollment CHECK (
        (openbao_generation = '' AND openbao_namespace_id = '' AND openbao_mount_accessor = '') OR
        (openbao_generation ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' AND
         openbao_namespace_id <> 'root' AND openbao_namespace_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$' AND
         openbao_mount_accessor ~ '^kv_[A-Za-z0-9._~-]{1,125}$'))
);

ALTER TABLE iori_db_order.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.orders FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.resources FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.publications FORCE ROW LEVEL SECURITY;

CREATE POLICY scoped_runtime ON iori_db_order.orders TO iori_db_order_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.resources TO iori_db_order_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.publications TO iori_db_order_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_metadata ON iori_db_order.orders FOR SELECT TO iori_db_order_metadata
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_metadata ON iori_db_order.resources FOR SELECT TO iori_db_order_metadata
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_metadata ON iori_db_order.publications FOR SELECT TO iori_db_order_metadata
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));

-- Authorize one authenticated registry session for exactly one scope.
-- This is evaluated with the caller's rights even when the same connection
-- is reused after changes to role membership or row security.
CREATE FUNCTION iori_db_order.authorize_scope(
    target_installation text, target_account text, target_project text, target_application text, target_environment text,
    metadata_only boolean
) RETURNS boolean
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog, pg_temp
AS $authority$
    SELECT current_user = session_user
            AND pg_catalog.pg_has_role(session_user,
                (CASE WHEN metadata_only::boolean THEN 'iori_db_order_metadata' ELSE 'iori_db_order_runtime' END)::pg_catalog.name, 'USAGE')
            AND pg_catalog.has_schema_privilege(session_user, 'iori_db_order', 'USAGE')
            AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
            AND iori_db_order.scope_matches($1,$2,$3,$4,$5)
            AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
                WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
                AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
                    OR role.rolname IN ('pg_database_owner','pg_read_all_data','pg_write_all_data','pg_read_server_files','pg_write_server_files','pg_execute_server_program')
                    OR role.rolname = 'iori_openbao_lease_manager'
                    OR (metadata_only AND role.rolname IN ('iori_db_order_runtime', 'iori_db_order_effect_runtime'))
                    OR pg_catalog.has_schema_privilege(role.oid, 'iori_db_order', 'CREATE')
                    OR pg_catalog.has_table_privilege(role.oid, 'iori_db_order.runtime_scopes', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
                    OR pg_catalog.has_any_column_privilege(role.oid, 'iori_db_order.runtime_scopes', 'SELECT, INSERT, UPDATE')))
            AND (SELECT count(*) = 3 AND bool_and(rel.relkind = 'r' AND rel.relpersistence = 'p'
                AND rel.relrowsecurity AND rel.relforcerowsecurity
                AND pg_catalog.has_table_privilege(session_user, rel.oid, 'SELECT')
                AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
                    WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
                    AND (role.oid = rel.relowner OR pg_catalog.has_table_privilege(role.oid, rel.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
                        OR pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'UPDATE')
                        OR (metadata_only AND pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'INSERT'))))
                AND (SELECT count(*) FILTER (WHERE p.polname <> 'scoped_qualification') = 2
                    AND bool_and(p.polpermissive AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) =
                        'iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id)'
                    AND ((p.polname = 'scoped_runtime' AND p.polcmd = '*'
                        AND p.polroles = ARRAY[('iori_db_order_runtime'::pg_catalog.regrole)::oid]
                        AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) = pg_catalog.pg_get_expr(p.polqual, p.polrelid))
                    OR (p.polname = 'scoped_metadata' AND p.polcmd = 'r'
                        AND p.polroles = ARRAY[('iori_db_order_metadata'::pg_catalog.regrole)::oid] AND p.polwithcheck IS NULL)
                    OR (rel.relname = 'orders' AND (p.polname = 'scoped_qualification' AND p.polcmd = 'r'
                        AND p.polroles = ARRAY[pg_catalog.to_regrole('iori_db_order_qualification')::oid] AND p.polwithcheck IS NULL))))
                    FROM pg_catalog.pg_policy AS p WHERE p.polrelid = rel.oid))
                FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
                WHERE ns.nspname = 'iori_db_order' AND rel.relname IN ('orders','resources','publications'))
            AND (NOT metadata_only OR NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel
                JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
                CROSS JOIN pg_catalog.pg_roles AS role
                WHERE ns.nspname = 'iori_db_order' AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
                    AND rel.relname NOT IN ('orders','resources','publications')
                    AND pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
                    AND (role.oid = rel.relowner OR pg_catalog.has_table_privilege(role.oid, rel.oid, 'DELETE, TRUNCATE, TRIGGER')
                        OR pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'SELECT, INSERT, UPDATE'))))
            AND NOT pg_catalog.has_column_privilege(session_user, 'iori_db_order.orders', 'accepted_at', 'INSERT')
            AND NOT pg_catalog.has_column_privilege(session_user, 'iori_db_order.publications', 'published_at', 'INSERT');
$authority$;

REVOKE ALL ON SCHEMA iori_db_order FROM PUBLIC, iori_db_order_runtime, iori_db_order_metadata;
REVOKE ALL ON ALL TABLES IN SCHEMA iori_db_order FROM PUBLIC, iori_db_order_runtime, iori_db_order_metadata;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA iori_db_order FROM PUBLIC, iori_db_order_runtime, iori_db_order_metadata;
GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_runtime, iori_db_order_metadata;
GRANT EXECUTE ON FUNCTION iori_db_order.scope_matches(text, text, text, text, text),
    iori_db_order.authorize_scope(text, text, text, text, text, boolean),
    iori_db_order.runtime_scope_matches(text, text, text, text, text) TO iori_db_order_runtime, iori_db_order_metadata;
GRANT SELECT ON iori_db_order.orders, iori_db_order.resources, iori_db_order.publications TO iori_db_order_runtime, iori_db_order_metadata;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, request_id,
    class, attempt_id, decision_id, controller_subject_id, assignment_generation, spec_revision, spec_digest, targets_digest, evidence_digest)
    ON iori_db_order.orders TO iori_db_order_runtime;
GRANT INSERT ON iori_db_order.resources TO iori_db_order_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id,
    source_id, logical_version, vault_origin, vault_namespace, vault_kv_mount, vault_path, kv_version, evidence_digest,
    openbao_generation, openbao_namespace_id, openbao_mount_accessor)
    ON iori_db_order.publications TO iori_db_order_runtime;

-- A reader can ask about its own active enrollment for one exact scope.
CREATE FUNCTION iori_db_order.metadata_scope_login(text, text, text, text, text) RETURNS boolean
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $metadata_login$
    SELECT session_user::text COLLATE "C" !~ '^iori_dbo_q_'
        AND EXISTS (
            SELECT FROM iori_db_order.runtime_scopes AS enrolled
            WHERE enrolled.login_name = session_user
                AND (enrolled.login_kind = 'reader' OR (enrolled.login_kind IS NULL AND
                    iori_db_order.scope_login_matches(enrolled.login_oid, enrolled.login_name, 'reader')))
                -- A dedicated reader has no direct grants or owned objects.
                -- Look up this identity by OID, including column ACLs, without
                -- enumerating the relations or logins in the installation.
                AND NOT EXISTS (SELECT FROM pg_catalog.pg_shdepend AS dep
                    WHERE dep.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass
                        AND dep.refobjid = enrolled.login_oid
                        AND dep.dbid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
                        AND dep.classid IN ('pg_catalog.pg_class'::pg_catalog.regclass,
                            'pg_catalog.pg_proc'::pg_catalog.regclass, 'pg_catalog.pg_namespace'::pg_catalog.regclass,
                            'pg_catalog.pg_policy'::pg_catalog.regclass)))
        AND iori_db_order.runtime_scope_matches($1,$2,$3,$4,$5);
$metadata_login$;
REVOKE ALL ON FUNCTION iori_db_order.metadata_scope_login(text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_db_order.metadata_scope_login(text, text, text, text, text) TO iori_db_order_metadata;

-- Evaluate the login and the three fixed relations with the invoker's rights
-- in the same read-only transaction that reads the scoped records.
CREATE FUNCTION iori_db_order.authorize_metadata_read(text, text, text, text, text) RETURNS boolean
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path = pg_catalog, pg_temp
AS $metadata_read$
    SELECT current_user = session_user
        AND pg_catalog.pg_has_role(session_user, 'iori_db_order_metadata', 'USAGE')
        AND iori_db_order.metadata_scope_login($1,$2,$3,$4,$5)
        AND (SELECT count(*) = 3 AND bool_and(rel.relforcerowsecurity AND pg_catalog.row_security_active(rel.oid)
            AND pg_catalog.has_table_privilege(session_user, rel.oid, 'SELECT')
            AND NOT pg_catalog.pg_has_role(session_user, rel.relowner, 'MEMBER')
            AND NOT pg_catalog.has_table_privilege(session_user, rel.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
            AND NOT pg_catalog.has_any_column_privilege(session_user, rel.oid, 'INSERT, UPDATE, REFERENCES'))
            FROM pg_catalog.pg_class AS rel WHERE rel.oid IN (
                'iori_db_order.orders'::pg_catalog.regclass,
                'iori_db_order.resources'::pg_catalog.regclass,
                'iori_db_order.publications'::pg_catalog.regclass));
$metadata_read$;
REVOKE ALL ON FUNCTION iori_db_order.authorize_metadata_read(text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_db_order.authorize_metadata_read(text, text, text, text, text) TO iori_db_order_metadata;

COMMIT;
