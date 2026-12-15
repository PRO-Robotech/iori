-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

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
