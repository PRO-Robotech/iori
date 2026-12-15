-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.cli_login_sessions (
    scope bytea NOT NULL CHECK (octet_length(scope) = 32),
    session_hash bytea NOT NULL CHECK (octet_length(session_hash) = 32),
    oauth_state_hash bytea CHECK (octet_length(oauth_state_hash) = 32),
    revision_browser_hash bytea CHECK (octet_length(revision_browser_hash) = 32),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    version bigint NOT NULL CHECK (version > 0),
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 32 AND 49152),
    PRIMARY KEY (scope, session_hash)
);

CREATE UNIQUE INDEX cli_login_session_oauth ON iori.cli_login_sessions (scope, oauth_state_hash)
    WHERE oauth_state_hash IS NOT NULL;
CREATE UNIQUE INDEX cli_login_session_revision ON iori.cli_login_sessions (scope, revision_browser_hash)
    WHERE revision_browser_hash IS NOT NULL;
CREATE INDEX cli_login_live_session ON iori.cli_login_sessions (scope, expires_at);
CREATE INDEX cli_login_expired_session ON iori.cli_login_sessions (expires_at);

CREATE TABLE iori.cli_login_windows (
    scope bytea NOT NULL CHECK (octet_length(scope) = 32),
    peer_hash bytea NOT NULL CHECK (octet_length(peer_hash) IN (0, 32)),
    ends_at timestamptz NOT NULL CHECK (isfinite(ends_at)),
    hits integer NOT NULL CHECK (hits BETWEEN 0 AND 240),
    PRIMARY KEY (scope, peer_hash)
);

CREATE INDEX cli_login_expired_peer_window ON iori.cli_login_windows (ends_at) WHERE octet_length(peer_hash) != 0;

ALTER TABLE iori.cli_login_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.cli_login_sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE iori.cli_login_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.cli_login_windows FORCE ROW LEVEL SECURITY;

CREATE POLICY schema_owner ON iori.cli_login_sessions TO iori_owner USING (true);
CREATE POLICY schema_owner ON iori.cli_login_windows TO iori_owner USING (true);
CREATE POLICY cli_login_scope ON iori.cli_login_sessions TO iori_runtime
    USING (pg_catalog.encode(scope, 'hex') = pg_catalog.current_setting('iori.cli_login_scope', true))
    WITH CHECK (pg_catalog.encode(scope, 'hex') = pg_catalog.current_setting('iori.cli_login_scope', true));
CREATE POLICY cli_login_scope ON iori.cli_login_windows TO iori_runtime
    USING (pg_catalog.encode(scope, 'hex') = pg_catalog.current_setting('iori.cli_login_scope', true))
    WITH CHECK (pg_catalog.encode(scope, 'hex') = pg_catalog.current_setting('iori.cli_login_scope', true));

REVOKE ALL ON iori.cli_login_sessions, iori.cli_login_windows FROM PUBLIC, iori_resolver;
GRANT SELECT, INSERT, UPDATE, DELETE ON iori.cli_login_sessions, iori.cli_login_windows TO iori_runtime;

-- Expired rows from a retired OAuth profile must be prunable even after all its
-- replicas have stopped. The function exposes only the size of a bounded batch.
-- +goose StatementBegin
CREATE FUNCTION iori.prune_cli_login() RETURNS bigint
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    WITH expired_sessions AS (
        SELECT scope, session_hash FROM iori.cli_login_sessions WHERE expires_at <= pg_catalog.now()
        ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED
    ), expired_windows AS (
        SELECT scope, peer_hash FROM iori.cli_login_windows WHERE ends_at <= pg_catalog.now() AND octet_length(peer_hash) != 0
        ORDER BY ends_at LIMIT 64 FOR UPDATE SKIP LOCKED
    ), deleted_sessions AS (
        DELETE FROM iori.cli_login_sessions AS s USING expired_sessions AS e
        WHERE (s.scope, s.session_hash) = (e.scope, e.session_hash) RETURNING 1
    ), deleted_windows AS (
        DELETE FROM iori.cli_login_windows AS w USING expired_windows AS e
        WHERE (w.scope, w.peer_hash) = (e.scope, e.peer_hash) RETURNING 1
    ) SELECT (SELECT count(*) FROM deleted_sessions) + (SELECT count(*) FROM deleted_windows)
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.prune_cli_login() FROM PUBLIC, iori_resolver;
GRANT EXECUTE ON FUNCTION iori.prune_cli_login() TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;

DROP FUNCTION iori.prune_cli_login();
DROP TABLE iori.cli_login_windows, iori.cli_login_sessions;
