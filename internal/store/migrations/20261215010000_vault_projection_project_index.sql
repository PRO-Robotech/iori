-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE INDEX vault_projection_project_environments_idx
    ON iori.environments
    (account_id, project_id, application_id COLLATE pg_catalog."C", environment_id COLLATE pg_catalog."C")
    WHERE confirmed;

-- +goose Down
SET LOCAL ROLE iori_owner;

DROP INDEX iori.vault_projection_project_environments_idx;
