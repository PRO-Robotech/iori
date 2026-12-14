-- +goose Up
SET LOCAL ROLE iori_owner;

-- Backfill must see transactions that commit while the migration waits for
-- the writer locks, even though the migration ledger was already read.
-- +goose StatementBegin
DO $guard$
BEGIN
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE feature_not_supported USING MESSAGE = 'operation ID backfill requires READ COMMITTED';
    END IF;
END;
$guard$;
-- +goose StatementEnd

LOCK TABLE iori.operation_receipts, iori.vault_intents IN SHARE ROW EXCLUSIVE MODE;

-- Keep an ID reserved for its lifetime, including if the originating row is removed.
CREATE TABLE iori.operation_ids (
    operation_id text PRIMARY KEY CHECK (operation_id <> '')
);
ALTER TABLE iori.operation_ids ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.operation_ids FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.operation_ids TO iori_owner USING (true);
REVOKE ALL ON TABLE iori.operation_ids FROM PUBLIC, iori_runtime, iori_resolver;

-- UNION ALL lets the primary key reject any preexisting ambiguity.
INSERT INTO iori.operation_ids (operation_id)
SELECT operation_id FROM iori.operation_receipts
UNION ALL
SELECT operation_id FROM iori.vault_intents
UNION ALL
SELECT close_operation_id FROM iori.vault_intents WHERE close_operation_id IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION iori.claim_operation_id() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO iori.operation_ids (operation_id) VALUES (NEW.operation_id);
    ELSIF OLD.operation_id IS DISTINCT FROM NEW.operation_id THEN
        RAISE check_violation USING MESSAGE = 'operation ID is immutable';
    END IF;
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.claim_vault_close_operation_id() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.close_operation_id IS NOT DISTINCT FROM NEW.close_operation_id THEN
            RETURN NULL;
        END IF;
        IF OLD.close_operation_id IS NOT NULL THEN
            RAISE check_violation USING MESSAGE = 'Vault close operation ID is immutable';
        END IF;
    END IF;
    IF NEW.close_operation_id IS NOT NULL THEN
        INSERT INTO iori.operation_ids (operation_id) VALUES (NEW.close_operation_id);
    END IF;
    RETURN NULL;
END;
$function$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION iori.claim_operation_id(), iori.claim_vault_close_operation_id()
    FROM PUBLIC, iori_runtime, iori_resolver;

-- Claim only rows actually inserted or updated, also for INSERT ... ON CONFLICT.
CREATE TRIGGER claim_operation_id AFTER INSERT OR UPDATE ON iori.operation_receipts
    FOR EACH ROW EXECUTE FUNCTION iori.claim_operation_id();
CREATE TRIGGER claim_operation_id AFTER INSERT OR UPDATE ON iori.vault_intents
    FOR EACH ROW EXECUTE FUNCTION iori.claim_operation_id();
CREATE TRIGGER claim_vault_close_operation_id AFTER INSERT OR UPDATE ON iori.vault_intents
    FOR EACH ROW EXECUTE FUNCTION iori.claim_vault_close_operation_id();

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;

-- Dropping the triggers requires exclusive locks. Preserve the downgrade's
-- fail-fast behavior when any of these tables is in use.
LOCK TABLE iori.operation_receipts, iori.vault_intents IN ACCESS EXCLUSIVE MODE NOWAIT;

DROP TRIGGER claim_vault_close_operation_id ON iori.vault_intents;
DROP TRIGGER claim_operation_id ON iori.vault_intents;
DROP TRIGGER claim_operation_id ON iori.operation_receipts;
DROP FUNCTION iori.claim_vault_close_operation_id();
DROP FUNCTION iori.claim_operation_id();
DROP TABLE iori.operation_ids;
RESET ROLE;
