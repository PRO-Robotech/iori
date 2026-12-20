-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.application_image_imports (
    installation_id text NOT NULL,
    account_id text NOT NULL,
    project_id text NOT NULL,
    application_id text NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    source text NOT NULL CHECK (octet_length(source) <= 512 AND right(source, 72) = '@' || digest),
    requested_by text NOT NULL,
    permit_id text NOT NULL,
    permit_subject text NOT NULL,
    permit_token_id text NOT NULL CHECK (octet_length(permit_token_id) <= 128),
    permit_until timestamptz NOT NULL CHECK (isfinite(permit_until)),
    registration_version timestamptz NOT NULL CHECK (isfinite(registration_version)),
    state text NOT NULL CHECK (state IN ('pending', 'running', 'published', 'failed')),
    next_attempt timestamptz CHECK (next_attempt IS NULL OR isfinite(next_attempt)),
    claim_id text,
    claim_until timestamptz,
    CHECK ((claim_id IS NULL) = (claim_until IS NULL)),
    CHECK (claim_until IS NULL OR isfinite(claim_until)),
    CHECK (state = 'pending' OR permit_token_id = ''),
    PRIMARY KEY (installation_id, account_id, application_id, digest)
);
CREATE INDEX application_image_imports_due ON iori.application_image_imports
    (installation_id, next_attempt) WHERE next_attempt IS NOT NULL;

REVOKE ALL ON iori.application_image_imports FROM PUBLIC;
GRANT SELECT, INSERT ON iori.application_image_imports TO iori_runtime;
GRANT UPDATE (permit_id, permit_subject, permit_token_id, permit_until, registration_version,
              state, next_attempt, claim_id, claim_until)
    ON iori.application_image_imports TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.application_image_imports IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM iori.application_image_imports) THEN
        RAISE EXCEPTION 'cannot remove persisted application image imports';
    END IF;
END
$$;
-- +goose StatementEnd
DROP TABLE iori.application_image_imports;
