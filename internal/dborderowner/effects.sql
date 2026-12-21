-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Install after schema.sql in the external database owner's database.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_db_order_effect_runtime'
        AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN
        RAISE EXCEPTION 'a restricted iori_db_order_effect_runtime group is required';
    END IF;
END
$roles$;

CREATE TABLE iori_db_order.effect_plans (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    provider_plan_digest text COLLATE "C" NOT NULL CHECK (provider_plan_digest ~ '^sha256:[0-9a-f]{64}$'),
    plan bytea NOT NULL CHECK (octet_length(plan) BETWEEN 1 AND 8192),
    frozen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id),
    UNIQUE (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
        REFERENCES iori_db_order.orders (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
);

CREATE TABLE iori_db_order.effect_binding_claims (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    provider_plan_digest text COLLATE "C" NOT NULL,
    binding_payload_digest text COLLATE "C" NOT NULL CHECK (binding_payload_digest ~ '^sha256:[0-9a-f]{64}$'),
    request_id uuid NOT NULL,
    permit_id uuid NOT NULL,
    permit_proof_digest text COLLATE "C" NOT NULL CHECK (permit_proof_digest ~ '^sha256:[0-9a-f]{64}$'),
    permit_expires_at timestamptz NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, request_id),
    UNIQUE (installation_id, request_id),
    UNIQUE (installation_id, permit_id),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest)
        REFERENCES iori_db_order.effect_plans (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest),
    CHECK (claimed_at < permit_expires_at)
);

CREATE TABLE iori_db_order.effect_binding_issuances (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    provider_plan_digest text COLLATE "C" NOT NULL,
    target_digest text COLLATE "C" NOT NULL CHECK (target_digest ~ '^sha256:[0-9a-f]{64}$'),
    plan_digest text COLLATE "C" NOT NULL CHECK (plan_digest ~ '^sha256:[0-9a-f]{64}$'),
    principal text COLLATE "C" NOT NULL CHECK (octet_length(principal) BETWEEN 1 AND 256 AND principal !~ '[^!-~]'),
    principal_uid uuid NOT NULL,
    binding_payload_digest text COLLATE "C" NOT NULL CHECK (binding_payload_digest ~ '^sha256:[0-9a-f]{64}$'),
    request_id uuid NOT NULL,
    permit_id uuid NOT NULL,
    permit_proof_digest text COLLATE "C" NOT NULL CHECK (permit_proof_digest ~ '^sha256:[0-9a-f]{64}$'),
    source_digest text COLLATE "C" NOT NULL CHECK (source_digest ~ '^sha256:[0-9a-f]{64}$'),
    accessor_hash text COLLATE "C" NOT NULL CHECK (accessor_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    correlation_hash text COLLATE "C" NOT NULL CHECK (correlation_hash ~ '^hmac-sha256:[0-9a-f]{64}$'),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    proof_digest text COLLATE "C" NOT NULL CHECK (proof_digest ~ '^sha256:[0-9a-f]{64}$'),
    openbao_generation text COLLATE "C" NOT NULL DEFAULT '',
    openbao_namespace_id text COLLATE "C" NOT NULL DEFAULT '',
    openbao_mount_accessor text COLLATE "C" NOT NULL DEFAULT '',
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, request_id),
    UNIQUE (installation_id, request_id),
    UNIQUE (installation_id, permit_id),
    UNIQUE (installation_id, source_digest, accessor_hash),
    UNIQUE (installation_id, source_digest, correlation_hash),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest)
        REFERENCES iori_db_order.effect_plans (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, request_id)
        REFERENCES iori_db_order.effect_binding_claims (installation_id, account_id, project_id, application_id, environment_id, attempt_id, request_id),
    CHECK (issued_at <= recorded_at AND recorded_at < expires_at AND expires_at <= issued_at + interval '30 seconds'),
    CONSTRAINT issuance_openbao_enrollment CHECK (
        (openbao_generation = '' AND openbao_namespace_id = '' AND openbao_mount_accessor = '') OR
        (openbao_generation ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' AND
         openbao_namespace_id <> 'root' AND openbao_namespace_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$' AND
         openbao_mount_accessor ~ '^kv_[A-Za-z0-9._~-]{1,125}$'))
);

CREATE TABLE iori_db_order.effect_cnpg_create_claims (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    operation text COLLATE "C" NOT NULL CHECK (operation IN ('create_cluster', 'create_database', 'create_migration_role', 'create_runtime_role')),
    generation bigint NOT NULL CHECK (generation > 0),
    previous_generation bigint GENERATED ALWAYS AS (NULLIF(generation - 1, 0)) STORED,
    cnpg_attempt_id uuid NOT NULL,
    provider_plan_digest text COLLATE "C" NOT NULL,
    target_digest text COLLATE "C" NOT NULL CHECK (target_digest ~ '^sha256:[0-9a-f]{64}$'),
    plan_digest text COLLATE "C" NOT NULL CHECK (plan_digest ~ '^sha256:[0-9a-f]{64}$'),
    principal text COLLATE "C" NOT NULL CHECK (octet_length(principal) BETWEEN 1 AND 256 AND principal !~ '[^!-~]'),
    principal_uid uuid NOT NULL,
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, generation),
    UNIQUE (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, cnpg_attempt_id),
    UNIQUE (installation_id, cnpg_attempt_id),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest)
        REFERENCES iori_db_order.effect_plans (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest)
);

CREATE TABLE iori_db_order.effect_cnpg_create_retirements (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    operation text COLLATE "C" NOT NULL,
    generation bigint NOT NULL,
    retired_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, generation),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, generation)
        REFERENCES iori_db_order.effect_cnpg_create_claims (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, generation)
);

-- Only the first claim has no predecessor. Each successor requires the
-- immediately preceding retirement in the same physical operation scope.
ALTER TABLE iori_db_order.effect_cnpg_create_claims ADD FOREIGN KEY (
    installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, previous_generation
) REFERENCES iori_db_order.effect_cnpg_create_retirements (
    installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, generation
);

CREATE TABLE iori_db_order.effect_dispatches (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    provider_plan_digest text COLLATE "C" NOT NULL,
    operation text COLLATE "C" NOT NULL CHECK (operation IN ('create_cluster', 'create_database', 'create_migration_role', 'create_runtime_role', 'create_binding')),
    target_digest text COLLATE "C" NOT NULL CHECK (target_digest ~ '^sha256:[0-9a-f]{64}$'),
    plan_digest text COLLATE "C" NOT NULL CHECK (plan_digest ~ '^sha256:[0-9a-f]{64}$'),
    principal text COLLATE "C" NOT NULL CHECK (octet_length(principal) BETWEEN 1 AND 256 AND principal !~ '[^!-~]'),
    principal_uid uuid NOT NULL,
    permit_id uuid NOT NULL,
    request_id uuid NOT NULL,
    cnpg_attempt_id uuid,
    expires_at timestamptz NOT NULL,
    proof_digest text COLLATE "C" NOT NULL CHECK (proof_digest ~ '^sha256:[0-9a-f]{64}$'),
    binding_payload_digest text COLLATE "C" NOT NULL CHECK (
        (operation = 'create_binding' AND binding_payload_digest ~ '^sha256:[0-9a-f]{64}$')
        OR (operation <> 'create_binding' AND binding_payload_digest = '')
    ),
    consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation),
    UNIQUE (installation_id, permit_id),
    UNIQUE (installation_id, request_id),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest)
        REFERENCES iori_db_order.effect_plans (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, cnpg_attempt_id)
        REFERENCES iori_db_order.effect_cnpg_create_claims (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, cnpg_attempt_id),
    CHECK ((operation = 'create_binding') = (cnpg_attempt_id IS NULL)),
    CHECK (consumed_at < expires_at)
);

CREATE TABLE iori_db_order.effect_resolutions (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    operation text COLLATE "C" NOT NULL,
    disposition text COLLATE "C" NOT NULL CHECK (disposition IN ('applied', 'rejected')),
    native_digest text COLLATE "C" NOT NULL CHECK (native_digest ~ '^sha256:[0-9a-f]{64}$'),
    proof_digest text COLLATE "C" NOT NULL CHECK (proof_digest ~ '^sha256:[0-9a-f]{64}$'),
    published_material_digest text COLLATE "C" CHECK (published_material_digest IS NULL OR
        (operation = 'create_binding' AND disposition = 'applied' AND published_material_digest ~ '^sha256:[0-9a-f]{64}$')),
    resolved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation)
        REFERENCES iori_db_order.effect_dispatches (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation)
);

CREATE TABLE iori_db_order.effect_closures (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    attempt_id uuid NOT NULL,
    proof_digest text COLLATE "C" NOT NULL CHECK (proof_digest ~ '^sha256:[0-9a-f]{64}$'),
    closed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
        REFERENCES iori_db_order.orders (installation_id, account_id, project_id, application_id, environment_id, attempt_id)
);

ALTER TABLE iori_db_order.effect_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_plans FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_binding_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_binding_claims FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_binding_issuances ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_binding_issuances FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_cnpg_create_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_cnpg_create_claims FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_cnpg_create_retirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_cnpg_create_retirements FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_dispatches ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_dispatches FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_resolutions ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_resolutions FORCE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_closures ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori_db_order.effect_closures FORCE ROW LEVEL SECURITY;

CREATE POLICY scoped_runtime ON iori_db_order.effect_plans TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.effect_binding_claims TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.effect_binding_issuances TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.effect_cnpg_create_claims TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.effect_cnpg_create_retirements TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.effect_dispatches TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.effect_resolutions TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));
CREATE POLICY scoped_runtime ON iori_db_order.effect_closures TO iori_db_order_effect_runtime
    USING (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id))
    WITH CHECK (iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id));

REVOKE ALL ON iori_db_order.effect_plans, iori_db_order.effect_dispatches, iori_db_order.effect_resolutions,
    iori_db_order.effect_closures, iori_db_order.effect_binding_claims, iori_db_order.effect_binding_issuances,
    iori_db_order.effect_cnpg_create_claims, iori_db_order.effect_cnpg_create_retirements
    FROM PUBLIC, iori_db_order_runtime, iori_db_order_metadata, iori_db_order_effect_runtime;
REVOKE ALL ON iori_db_order.runtime_scopes, iori_db_order.runtime_scope_retirements FROM iori_db_order_effect_runtime;
REVOKE ALL ON FUNCTION iori_db_order.scope_login_matches(oid, name, text),
    iori_db_order.change_scope_enrollment(boolean, text, text, text, text, text, bigint, oid, text, oid, text, text)
    FROM iori_db_order_effect_runtime;
GRANT SELECT ON iori_db_order.effect_plans, iori_db_order.effect_dispatches, iori_db_order.effect_resolutions,
    iori_db_order.effect_closures, iori_db_order.effect_binding_claims, iori_db_order.effect_binding_issuances,
    iori_db_order.effect_cnpg_create_claims, iori_db_order.effect_cnpg_create_retirements
    TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id, provider_plan_digest, plan)
    ON iori_db_order.effect_plans TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id,
    provider_plan_digest, binding_payload_digest, request_id, permit_id, permit_proof_digest, permit_expires_at)
    ON iori_db_order.effect_binding_claims TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id,
    provider_plan_digest, target_digest, plan_digest, principal, principal_uid, binding_payload_digest,
    request_id, permit_id, permit_proof_digest, source_digest, accessor_hash, correlation_hash, issued_at, expires_at, proof_digest,
    openbao_generation, openbao_namespace_id, openbao_mount_accessor)
    ON iori_db_order.effect_binding_issuances TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation,
    generation, cnpg_attempt_id, provider_plan_digest, target_digest, plan_digest, principal, principal_uid)
    ON iori_db_order.effect_cnpg_create_claims TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation, generation)
    ON iori_db_order.effect_cnpg_create_retirements TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id, operation,
    provider_plan_digest, target_digest, plan_digest, principal, principal_uid, permit_id, request_id, cnpg_attempt_id,
    expires_at, proof_digest, binding_payload_digest)
    ON iori_db_order.effect_dispatches TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id,
    operation, disposition, native_digest, proof_digest, published_material_digest)
    ON iori_db_order.effect_resolutions TO iori_db_order_effect_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, attempt_id, proof_digest)
    ON iori_db_order.effect_closures TO iori_db_order_effect_runtime;

COMMIT;
