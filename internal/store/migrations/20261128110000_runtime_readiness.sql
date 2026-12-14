-- +goose Up
SET LOCAL ROLE iori_owner;

GRANT SELECT ON iori.schema_migrations TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;

REVOKE SELECT ON iori.schema_migrations FROM iori_runtime;
