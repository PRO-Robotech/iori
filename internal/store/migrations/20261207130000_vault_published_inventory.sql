-- +goose Up
SET LOCAL ROLE iori_owner;

ALTER TABLE iori.environments ADD COLUMN vault_inventory_epoch bigint NOT NULL DEFAULT 0
    CHECK (vault_inventory_epoch >= 0);

-- +goose StatementBegin
CREATE FUNCTION iori.advance_vault_inventory_epoch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
BEGIN
    UPDATE iori.environments SET vault_inventory_epoch = vault_inventory_epoch + 1
    WHERE (account_id, project_id, application_id, environment_id)
        = (NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id);
    IF NOT FOUND THEN
        RAISE foreign_key_violation USING MESSAGE = 'Vault inventory Environment is missing';
    END IF;
    RETURN NEW;
END;
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.advance_vault_inventory_epoch() FROM PUBLIC;
-- Publication holds the Environment lock and commits its head, intent and
-- audit with this epoch. The trigger covers binaries deployed before this schema.
CREATE TRIGGER advance_vault_inventory_epoch AFTER UPDATE OF state ON iori.vault_intents
    FOR EACH ROW WHEN (OLD.state = 'PENDING' AND NEW.state = 'COMMITTED')
    EXECUTE FUNCTION iori.advance_vault_inventory_epoch();

-- +goose Down
SET LOCAL ROLE iori_owner;

DROP TRIGGER advance_vault_inventory_epoch ON iori.vault_intents;
DROP FUNCTION iori.advance_vault_inventory_epoch();
ALTER TABLE iori.environments DROP COLUMN vault_inventory_epoch;
