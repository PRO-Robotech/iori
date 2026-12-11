BEGIN;

CREATE SCHEMA IF NOT EXISTS iori_example;

CREATE TABLE iori_example.notes (
    id text PRIMARY KEY CHECK (id ~ '^[A-Z2-7]{26,80}$'),
    body text NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX notes_by_creation ON iori_example.notes (created_at DESC, id DESC);

GRANT USAGE ON SCHEMA iori_example TO iori_example_app;
GRANT SELECT, INSERT ON TABLE iori_example.notes TO iori_example_app;

COMMIT;
