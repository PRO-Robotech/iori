-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.audit_events
    ADD COLUMN event_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    ADD CONSTRAINT audit_event_id_unique UNIQUE (event_id);

CREATE INDEX operation_receipts_audit_time_idx ON iori.operation_receipts
    (account_id, project_id, application_id, environment_id, committed_at DESC);

GRANT SELECT (account_id, project_id, application_id, environment_id, operation_id, request_id, event_id)
    ON iori.audit_events TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

REVOKE SELECT (account_id, project_id, application_id, environment_id, operation_id, request_id, event_id)
    ON iori.audit_events FROM iori_runtime;

DROP INDEX iori.operation_receipts_audit_time_idx;
ALTER TABLE iori.audit_events DROP COLUMN event_id;

RESET ROLE;
