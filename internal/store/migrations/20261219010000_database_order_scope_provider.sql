-- +goose Up
-- The external order registry is installed by CNPG before API migration.
-- Only its non-login allocation function owner can confirm the local parent
-- chain. No registration table or general runtime membership is needed.
-- +goose StatementBegin
DO $provider$
BEGIN
    -- A separate legacy bootstrap can have the base schema alone. Roles
    -- are cluster-wide, so only local provider objects enable the grant.
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = 'iori_db_order' AND c.relname IN ('scope_provider_installation', 'scope_provider_pairs')
    ) AND NOT EXISTS (
        SELECT FROM pg_catalog.pg_proc AS f JOIN pg_catalog.pg_namespace AS n ON n.oid = f.pronamespace
        WHERE n.nspname = 'iori_db_order' AND f.proname = 'allocate_scope_provider_pair'
    ) THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS r
        WHERE r.rolname = 'iori_db_order_scope_provider' AND r.rolcreaterole
          AND NOT (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolreplication)
          AND 2 = (SELECT count(*) FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                   WHERE n.nspname = 'iori_db_order' AND c.relkind = 'r'
                     AND c.relname IN ('scope_provider_installation', 'scope_provider_pairs'))
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m WHERE m.roleid = r.oid)
          AND EXISTS (
              SELECT FROM pg_catalog.pg_proc AS f JOIN pg_catalog.pg_namespace AS n ON n.oid = f.pronamespace
              WHERE n.nspname = 'iori_db_order' AND f.proname = 'allocate_scope_provider_pair'
                AND f.proargtypes = '25 25 25 25 25'::pg_catalog.oidvector
                AND f.proowner = r.oid AND f.prosecdef
          )
    ) THEN
        RAISE EXCEPTION 'invalid database order scope provider';
    END IF;

    SET LOCAL ROLE iori_owner;
    GRANT USAGE ON SCHEMA iori TO iori_db_order_scope_provider;
    SET LOCAL ROLE iori_resolver;
    GRANT EXECUTE ON FUNCTION iori.locate_environment_registration(text) TO iori_db_order_scope_provider;
    RESET ROLE;
END
$provider$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $provider$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
               WHERE n.nspname = 'iori_db_order' AND c.relname = 'scope_provider_installation')
        AND pg_catalog.to_regrole('iori_db_order_scope_provider') IS NOT NULL THEN
        SET LOCAL ROLE iori_resolver;
        REVOKE EXECUTE ON FUNCTION iori.locate_environment_registration(text) FROM iori_db_order_scope_provider;
        SET LOCAL ROLE iori_owner;
        REVOKE USAGE ON SCHEMA iori FROM iori_db_order_scope_provider;
        RESET ROLE;
    END IF;
END
$provider$;
-- +goose StatementEnd
