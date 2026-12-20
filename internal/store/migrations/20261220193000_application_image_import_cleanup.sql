-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.application_image_imports
    ADD COLUMN owns_publisher_account boolean NOT NULL DEFAULT false,
    ADD COLUMN publisher_account_uid text,
    ADD COLUMN publisher_job_uid text,
    ADD CONSTRAINT application_image_import_publisher_identity CHECK (
        (publisher_account_uid IS NULL AND publisher_job_uid IS NULL)
        OR (publisher_account_uid IS NOT NULL AND publisher_job_uid IS NOT NULL
            AND publisher_account_uid ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            AND publisher_job_uid ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
    );

-- The Zot identity is shared by the digests of one application. Retain its
-- exclusive ownership through terminal readback and foreground Job deletion.
CREATE UNIQUE INDEX application_image_imports_publisher_account
    ON iori.application_image_imports (installation_id, account_id, application_id)
    WHERE owns_publisher_account;

GRANT UPDATE (owns_publisher_account, publisher_account_uid, publisher_job_uid)
    ON iori.application_image_imports TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.application_image_imports IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM iori.application_image_imports
        WHERE owns_publisher_account OR publisher_job_uid IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'cannot remove persisted application image publisher receipts';
    END IF;
END
$$;
-- +goose StatementEnd
DROP INDEX iori.application_image_imports_publisher_account;
ALTER TABLE iori.application_image_imports
    DROP CONSTRAINT application_image_import_publisher_identity,
    DROP COLUMN publisher_job_uid,
    DROP COLUMN publisher_account_uid,
    DROP COLUMN owns_publisher_account;
