-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.cnpg_kind_writer_guards (
    installation_id text PRIMARY KEY CHECK (installation_id = 'iori-mvp'),
    audit_epoch_uid uuid NOT NULL,
    requested_until timestamptz,
    exchange_id uuid,
    exchange_until timestamptz,
    challenge bytea CHECK (octet_length(challenge) BETWEEN 1 AND 1024),
    claimant uuid,
    receipts bytea CHECK (octet_length(receipts) BETWEEN 1 AND 1048576),
    lease_exchange_id uuid,
    lease bytea CHECK (octet_length(lease) BETWEEN 1 AND 5242880),
    lease_until timestamptz,
    witness_until timestamptz,
    CHECK ((exchange_id IS NULL) = (challenge IS NULL) AND (exchange_id IS NULL) = (exchange_until IS NULL)),
    CHECK (claimant IS NULL OR exchange_id IS NOT NULL),
    CHECK (receipts IS NULL OR claimant IS NOT NULL),
    CHECK ((lease IS NULL) = (lease_exchange_id IS NULL) AND
           (lease IS NULL) = (lease_until IS NULL) AND (lease IS NULL) = (witness_until IS NULL)),
    CHECK (witness_until <= lease_until)
);
CREATE TABLE iori.cnpg_kind_writer_guard_nonces (
    installation_id text NOT NULL REFERENCES iori.cnpg_kind_writer_guards (installation_id),
    exchange_id uuid NOT NULL,
    PRIMARY KEY (installation_id, exchange_id)
);
REVOKE ALL ON iori.cnpg_kind_writer_guards, iori.cnpg_kind_writer_guard_nonces FROM PUBLIC, iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.read_cnpg_kind_writer_guard(installation text, epoch uuid)
RETURNS TABLE (requested boolean, exchange_id uuid, exchange_until timestamptz, challenge bytea, claimed boolean, receipts bytea,
               lease_exchange_id uuid, lease bytea, witness_until timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    SELECT COALESCE(g.requested_until > statement_timestamp(), false),
           g.exchange_id, g.exchange_until, g.challenge, g.claimant IS NOT NULL, g.receipts, g.lease_exchange_id,
           CASE WHEN g.lease_until > statement_timestamp() + interval '2 seconds' THEN g.lease END,
           g.witness_until
    FROM iori.cnpg_kind_writer_guards g
    WHERE session_user = 'iori_api' AND installation = 'iori-mvp'
          AND g.installation_id = installation AND g.audit_epoch_uid = epoch;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.advance_cnpg_kind_writer_guard(
    installation text, epoch uuid, action text, nonce uuid, claim uuid, deadline timestamptz, body bytea
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
DECLARE
    guard iori.cnpg_kind_writer_guards%ROWTYPE;
    observed_at timestamptz;
BEGIN
    IF session_user <> 'iori_api' OR installation IS DISTINCT FROM 'iori-mvp' OR epoch IS NULL THEN
        RETURN false;
    END IF;
    IF action = 'request' THEN
        INSERT INTO iori.cnpg_kind_writer_guards (installation_id, audit_epoch_uid)
        VALUES (installation, epoch) ON CONFLICT (installation_id) DO NOTHING;
    END IF;
    SELECT g.* INTO guard FROM iori.cnpg_kind_writer_guards g WHERE g.installation_id = installation FOR UPDATE;
    IF NOT FOUND OR guard.audit_epoch_uid IS DISTINCT FROM epoch THEN
        RETURN false;
    END IF;
    observed_at := clock_timestamp();

    CASE action
    WHEN 'request' THEN
        IF guard.requested_until IS NULL OR guard.requested_until <= observed_at THEN
            UPDATE iori.cnpg_kind_writer_guards AS g SET requested_until = observed_at + interval '40 seconds'
            WHERE g.installation_id = installation;
        END IF;
    WHEN 'open' THEN
        IF nonce IS NULL OR deadline IS NULL OR deadline <= observed_at OR deadline > observed_at + interval '30 seconds'
           OR body IS NULL OR octet_length(body) NOT BETWEEN 1 AND 1024 THEN
            RETURN false;
        END IF;
        IF guard.exchange_id = nonce THEN
            RETURN guard.challenge = body AND guard.exchange_until = deadline;
        END IF;
        IF guard.requested_until IS NULL OR guard.requested_until <= observed_at
           OR (guard.exchange_id IS DISTINCT FROM guard.lease_exchange_id AND guard.exchange_until > observed_at)
           OR guard.lease_until > observed_at + interval '68 seconds' THEN
            RETURN false;
        END IF;
        INSERT INTO iori.cnpg_kind_writer_guard_nonces (installation_id, exchange_id)
        VALUES (installation, nonce) ON CONFLICT DO NOTHING;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
        UPDATE iori.cnpg_kind_writer_guards AS g
        SET exchange_id = nonce, exchange_until = deadline, challenge = body, claimant = NULL, receipts = NULL
        WHERE g.installation_id = installation;
    WHEN 'claim' THEN
        IF nonce IS NULL OR guard.exchange_id IS DISTINCT FROM nonce OR guard.exchange_until <= observed_at OR claim IS NULL THEN
            RETURN false;
        END IF;
        IF guard.claimant IS NOT NULL THEN
            RETURN guard.claimant = claim;
        END IF;
        UPDATE iori.cnpg_kind_writer_guards AS g SET claimant = claim WHERE g.installation_id = installation;
    WHEN 'receipts' THEN
        IF nonce IS NULL OR guard.exchange_id IS DISTINCT FROM nonce OR guard.exchange_until <= observed_at
           OR claim IS NULL OR guard.claimant IS DISTINCT FROM claim
           OR body IS NULL OR octet_length(body) NOT BETWEEN 1 AND 1048576 THEN
            RETURN false;
        END IF;
        IF guard.receipts IS NOT NULL THEN
            RETURN guard.receipts = body;
        END IF;
        UPDATE iori.cnpg_kind_writer_guards AS g SET receipts = body WHERE g.installation_id = installation;
    WHEN 'lease' THEN
        IF nonce IS NULL
           OR deadline IS NULL OR deadline <= observed_at + interval '2 seconds' OR deadline > observed_at + interval '2 minutes'
           OR body IS NULL OR octet_length(body) NOT BETWEEN 1 AND 5242880 THEN
            RETURN false;
        END IF;
        IF guard.lease_exchange_id = nonce THEN
            RETURN guard.lease = body AND guard.lease_until = deadline;
        END IF;
        IF guard.exchange_id IS DISTINCT FROM nonce OR guard.exchange_until <= observed_at
           OR guard.receipts IS NULL OR deadline <= guard.lease_until THEN
            RETURN false;
        END IF;
        UPDATE iori.cnpg_kind_writer_guards AS g
        SET lease_exchange_id = nonce, lease = body, lease_until = deadline,
            witness_until = LEAST(deadline, observed_at + interval '8 seconds'), requested_until = NULL
        WHERE g.installation_id = installation;
    WHEN 'witness' THEN
        IF nonce IS NULL OR guard.lease_exchange_id IS DISTINCT FROM nonce OR guard.lease_until IS NULL
           OR guard.lease_until <= observed_at + interval '2 seconds' THEN
            RETURN false;
        END IF;
        UPDATE iori.cnpg_kind_writer_guards AS g
        SET witness_until = GREATEST(guard.witness_until, LEAST(guard.lease_until, observed_at + interval '8 seconds'))
        WHERE g.installation_id = installation;
    ELSE
        RETURN false;
    END CASE;
    RETURN true;
END;
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.read_cnpg_kind_writer_guard(text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori.advance_cnpg_kind_writer_guard(text, uuid, text, uuid, uuid, timestamptz, bytea) FROM PUBLIC;
-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_api') THEN
        GRANT EXECUTE ON FUNCTION iori.read_cnpg_kind_writer_guard(text, uuid) TO iori_api;
        GRANT EXECUTE ON FUNCTION iori.advance_cnpg_kind_writer_guard(text, uuid, text, uuid, uuid, timestamptz, bytea) TO iori_api;
    END IF;
END;
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.cnpg_kind_writer_guards, iori.cnpg_kind_writer_guard_nonces IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM iori.cnpg_kind_writer_guards WHERE lease_until > pg_catalog.clock_timestamp()) THEN
        RAISE EXCEPTION 'CNPG Kind writer guard has an active lease';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP FUNCTION iori.advance_cnpg_kind_writer_guard(text, uuid, text, uuid, uuid, timestamptz, bytea);
DROP FUNCTION iori.read_cnpg_kind_writer_guard(text, uuid);
DROP TABLE iori.cnpg_kind_writer_guard_nonces;
DROP TABLE iori.cnpg_kind_writer_guards;
