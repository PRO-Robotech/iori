-- +goose Up
-- +goose StatementBegin
DO $roles$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_owner') THEN
        CREATE ROLE iori_owner NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_runtime') THEN
        CREATE ROLE iori_runtime NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_resolver') THEN
        CREATE ROLE iori_resolver NOLOGIN NOBYPASSRLS;
    END IF;
    IF EXISTS (
        SELECT FROM pg_catalog.pg_roles
        WHERE rolname IN ('iori_owner', 'iori_runtime', 'iori_resolver')
          AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
    ) OR pg_catalog.pg_has_role('iori_runtime', 'iori_owner', 'MEMBER')
      OR pg_catalog.pg_has_role('iori_runtime', 'iori_resolver', 'MEMBER')
      OR pg_catalog.pg_has_role('iori_resolver', 'iori_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'Iori group roles violate database isolation';
    END IF;
END
$roles$;
-- +goose StatementEnd

CREATE SCHEMA iori AUTHORIZATION iori_owner;
REVOKE ALL ON SCHEMA iori FROM PUBLIC;
GRANT USAGE ON SCHEMA iori TO iori_runtime, iori_resolver;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_runtime;

SET LOCAL ROLE iori_owner;

CREATE TABLE iori.schema_migrations (
    version bigint PRIMARY KEY CHECK (version > 0),
    checksum bytea NOT NULL CHECK (octet_length(checksum) = 32)
);

CREATE TABLE iori.applications (
    account_id text NOT NULL CHECK (account_id <> ''),
    project_id text NOT NULL CHECK (project_id <> ''),
    application_id text NOT NULL UNIQUE CHECK (application_id <> ''),
    name text NOT NULL CHECK (name <> ''),
    confirmed boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT date_trunc('second', clock_timestamp()),
    PRIMARY KEY (account_id, project_id, application_id),
    UNIQUE (account_id, project_id, name)
);

CREATE TABLE iori.environments (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL UNIQUE CHECK (environment_id <> ''),
    name text NOT NULL CHECK (name <> ''),
    confirmed boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT date_trunc('second', clock_timestamp()),
    required_platforms text[] NOT NULL DEFAULT ARRAY['linux/amd64']::text[]
        CHECK (array_ndims(required_platforms) = 1 AND cardinality(required_platforms) > 0
            AND array_position(required_platforms, NULL) IS NULL AND array_position(required_platforms, '') IS NULL),
    PRIMARY KEY (account_id, project_id, application_id, environment_id),
    UNIQUE (account_id, project_id, application_id, name),
    FOREIGN KEY (account_id, project_id, application_id)
        REFERENCES iori.applications (account_id, project_id, application_id) ON DELETE RESTRICT
);

CREATE TABLE iori.spec_revisions (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    normalization_version bigint NOT NULL CHECK (normalization_version > 0),
    created_at timestamptz NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    spec jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    component_fingerprints jsonb NOT NULL CHECK (jsonb_typeof(component_fingerprints) = 'object'),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, revision),
    FOREIGN KEY (account_id, project_id, application_id, environment_id)
        REFERENCES iori.environments (account_id, project_id, application_id, environment_id) ON DELETE RESTRICT
);

CREATE TABLE iori.spec_heads (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    PRIMARY KEY (account_id, project_id, application_id, environment_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT
);

CREATE TABLE iori.operation_receipts (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    operation_id text PRIMARY KEY CHECK (operation_id <> ''),
    idempotency_key text NOT NULL CHECK (idempotency_key <> ''),
    subject_id text NOT NULL CHECK (subject_id <> ''),
    subject_kind text NOT NULL,
    client_id text NOT NULL CHECK (client_id <> ''),
    rpc text NOT NULL CHECK (rpc <> ''),
    audience text NOT NULL CHECK (audience <> ''),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    rule_version bigint NOT NULL CHECK (rule_version > 0),
    committed_at timestamptz NOT NULL,
    result text NOT NULL CHECK (result IN ('saved', 'already_current')),
    revision bigint NOT NULL,
    UNIQUE (account_id, project_id, application_id, environment_id, subject_id, rpc, idempotency_key),
    UNIQUE (account_id, project_id, application_id, environment_id, operation_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, revision)
        REFERENCES iori.spec_revisions (account_id, project_id, application_id, environment_id, revision) ON DELETE RESTRICT
);

CREATE TABLE iori.audit_events (
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    operation_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id <> ''),
    PRIMARY KEY (account_id, project_id, application_id, environment_id, operation_id),
    FOREIGN KEY (account_id, project_id, application_id, environment_id, operation_id)
        REFERENCES iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id) ON DELETE RESTRICT
);

ALTER TABLE iori.operation_receipts ADD CONSTRAINT operation_audit_required
    FOREIGN KEY (account_id, project_id, application_id, environment_id, operation_id)
    REFERENCES iori.audit_events (account_id, project_id, application_id, environment_id, operation_id)
    DEFERRABLE INITIALLY DEFERRED;

-- +goose StatementBegin
DO $policies$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'applications', 'environments', 'spec_revisions', 'spec_heads', 'operation_receipts', 'audit_events'
    ] LOOP
        EXECUTE format('ALTER TABLE iori.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE iori.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format('CREATE POLICY tenant_scope ON iori.%I TO iori_runtime USING (
            account_id = current_setting(''iori.account_id'', true)
            AND project_id = current_setting(''iori.project_id'', true)
        )', table_name);
        EXECUTE format('CREATE POLICY schema_owner ON iori.%I TO iori_owner USING (true)', table_name);
    END LOOP;
END
$policies$;
-- +goose StatementEnd

CREATE POLICY locate_metadata ON iori.applications FOR SELECT TO iori_resolver USING (true);
CREATE POLICY locate_metadata ON iori.environments FOR SELECT TO iori_resolver USING (true);
CREATE POLICY locate_metadata ON iori.operation_receipts FOR SELECT TO iori_resolver USING (true);

GRANT SELECT (account_id, project_id, application_id, confirmed) ON iori.applications TO iori_resolver;
GRANT SELECT (account_id, project_id, application_id, environment_id, name, created_at, confirmed, required_platforms)
    ON iori.environments TO iori_resolver;
GRANT SELECT (account_id, project_id, application_id, environment_id, operation_id, subject_id, subject_kind, client_id, rpc, audience)
    ON iori.operation_receipts TO iori_resolver;

GRANT SELECT ON iori.applications, iori.environments, iori.spec_revisions, iori.spec_heads, iori.operation_receipts TO iori_runtime;
GRANT INSERT ON iori.spec_revisions, iori.spec_heads, iori.operation_receipts, iori.audit_events TO iori_runtime;
GRANT UPDATE (revision) ON iori.spec_heads TO iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.locate_environment(target_id text)
RETURNS TABLE (account_id text, project_id text, application_id text, environment_id text,
    name text, created_at timestamptz, confirmed boolean, required_platforms text[])
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
        e.name, e.created_at, e.confirmed AND a.confirmed, e.required_platforms
    FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
    WHERE e.environment_id = target_id;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.locate_receipt(target_id text)
RETURNS TABLE (operation_id text, subject_id text, subject_kind text, client_id text, rpc text, audience text,
    account_id text, project_id text, application_id text, environment_id text)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
    SELECT r.operation_id, r.subject_id, r.subject_kind, r.client_id, r.rpc, r.audience,
        r.account_id, r.project_id, r.application_id, r.environment_id
    FROM iori.operation_receipts AS r WHERE r.operation_id = target_id;
$function$;
-- +goose StatementEnd

-- Row locks require UPDATE privilege. The function grants a scoped lock without granting registration writes.
-- +goose StatementBegin
CREATE FUNCTION iori.lock_environment(target_account text, target_project text, target_application text, target_environment text)
RETURNS TABLE (confirmed boolean, required_platforms text[])
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    application_confirmed boolean;
BEGIN
    IF target_account IS DISTINCT FROM current_setting('iori.account_id', true)
        OR target_project IS DISTINCT FROM current_setting('iori.project_id', true) THEN
        RETURN;
    END IF;

    SELECT a.confirmed INTO application_confirmed FROM iori.applications AS a
    WHERE (a.account_id, a.project_id, a.application_id) = (target_account, target_project, target_application)
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY SELECT e.confirmed AND application_confirmed, e.required_platforms FROM iori.environments AS e
    WHERE (e.account_id, e.project_id, e.application_id, e.environment_id)
        = (target_account, target_project, target_application, target_environment)
    FOR UPDATE;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.require_next_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.revision = 1 THEN
            RETURN NEW;
        END IF;
    ELSIF NEW.revision - 1 = OLD.revision THEN
        RETURN NEW;
    END IF;
    RAISE check_violation USING MESSAGE = 'declaration pointer must advance to the next revision';
END;
$function$;
-- +goose StatementEnd

-- INSERT … ON CONFLICT fires BEFORE INSERT even when the target will be updated.
CREATE TRIGGER advance_spec_head BEFORE UPDATE ON iori.spec_heads
    FOR EACH ROW EXECUTE FUNCTION iori.require_next_revision();
CREATE TRIGGER establish_spec_head AFTER INSERT ON iori.spec_heads
    FOR EACH ROW EXECUTE FUNCTION iori.require_next_revision();

REVOKE EXECUTE ON FUNCTION iori.locate_environment(text), iori.locate_receipt(text),
    iori.lock_environment(text, text, text, text), iori.require_next_revision() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.locate_environment(text), iori.locate_receipt(text),
    iori.lock_environment(text, text, text, text) TO iori_runtime;

RESET ROLE;
ALTER FUNCTION iori.locate_environment(text) OWNER TO iori_resolver;
ALTER FUNCTION iori.locate_receipt(text) OWNER TO iori_resolver;

-- +goose Down
DROP FUNCTION iori.locate_environment(text);
DROP FUNCTION iori.locate_receipt(text);
DROP FUNCTION iori.lock_environment(text, text, text, text);
ALTER TABLE iori.operation_receipts DROP CONSTRAINT operation_audit_required;
DROP TABLE iori.audit_events;
DROP TABLE iori.operation_receipts;
DROP TABLE iori.spec_heads;
DROP FUNCTION iori.require_next_revision();
DROP TABLE iori.spec_revisions;
DROP TABLE iori.environments;
DROP TABLE iori.applications;
DROP TABLE iori.schema_migrations;
REVOKE EXECUTE ON FUNCTION pg_catalog.pg_control_system() FROM iori_runtime;
DROP SCHEMA iori;
