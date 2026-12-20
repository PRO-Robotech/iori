-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.cnpg_kind_create_audit (
    audit_epoch_uid uuid NOT NULL,
    challenge uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    requested_at timestamptz NOT NULL,
    selector bytea NOT NULL CHECK (octet_length(selector) BETWEEN 1 AND 8192),
    observation bytea CHECK (octet_length(observation) BETWEEN 1 AND 4194304),
    PRIMARY KEY (audit_epoch_uid, challenge),
    CHECK (expires_at > requested_at AND expires_at <= requested_at + interval '10 seconds')
);
REVOKE ALL ON iori.cnpg_kind_create_audit FROM PUBLIC, iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.read_cnpg_kind_create_audit(epoch uuid, nonce uuid)
RETURNS TABLE (challenge uuid, expires_at timestamptz, selector bytea, observation bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    SELECT a.challenge, a.expires_at, a.selector, a.observation
    FROM iori.cnpg_kind_create_audit a
    WHERE session_user = 'iori_api' AND a.audit_epoch_uid = epoch
      AND a.expires_at > statement_timestamp()
      AND (a.challenge = nonce OR nonce IS NULL AND a.observation IS NULL)
    ORDER BY a.requested_at, a.challenge
    LIMIT 4;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.advance_cnpg_kind_create_audit(
    epoch uuid, nonce uuid, deadline timestamptz, query bytea, proof bytea
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
DECLARE
    current iori.cnpg_kind_create_audit%ROWTYPE;
    observed_at timestamptz;
BEGIN
    IF session_user <> 'iori_api' OR epoch IS NULL OR nonce IS NULL
       OR deadline IS NULL OR query IS NULL OR octet_length(query) NOT BETWEEN 1 AND 8192 THEN
        RETURN false;
    END IF;
    IF proof IS NULL THEN
        PERFORM pg_advisory_xact_lock(20261220222000::bigint);
    END IF;
    observed_at := clock_timestamp();
    IF deadline <= observed_at OR deadline > observed_at + interval '10 seconds' THEN
        RETURN false;
    END IF;
    SELECT a.* INTO current FROM iori.cnpg_kind_create_audit a
    WHERE a.audit_epoch_uid = epoch AND a.challenge = nonce FOR UPDATE;
    IF FOUND THEN
        IF current.expires_at <> deadline OR current.selector <> query OR deadline <= clock_timestamp() THEN
            RETURN false;
        END IF;
        IF proof IS NULL THEN
            RETURN true;
        END IF;
        IF current.observation IS NOT NULL THEN
            RETURN current.observation = proof;
        END IF;
        IF octet_length(proof) NOT BETWEEN 1 AND 4194304 THEN
            RETURN false;
        END IF;
        UPDATE iori.cnpg_kind_create_audit a SET observation = proof WHERE a.audit_epoch_uid = epoch AND a.challenge = nonce;
        RETURN true;
    END IF;
    IF proof IS NOT NULL THEN
        RETURN false;
    END IF;
    DELETE FROM iori.cnpg_kind_create_audit a WHERE a.expires_at <= observed_at;
    IF (SELECT count(*) FROM iori.cnpg_kind_create_audit) >= 16 OR deadline <= clock_timestamp() THEN
        RETURN false;
    END IF;
    INSERT INTO iori.cnpg_kind_create_audit
        (audit_epoch_uid, challenge, expires_at, requested_at, selector)
        VALUES (epoch, nonce, deadline, observed_at, query);
    RETURN true;
END;
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.read_cnpg_kind_create_audit(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori.advance_cnpg_kind_create_audit(uuid, uuid, timestamptz, bytea, bytea) FROM PUBLIC;
-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_api') THEN
        GRANT EXECUTE ON FUNCTION iori.read_cnpg_kind_create_audit(uuid, uuid) TO iori_api;
        GRANT EXECUTE ON FUNCTION iori.advance_cnpg_kind_create_audit(uuid, uuid, timestamptz, bytea, bytea) TO iori_api;
    END IF;
END;
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.cnpg_kind_create_audit IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM iori.cnpg_kind_create_audit WHERE expires_at > pg_catalog.clock_timestamp()) THEN
        RAISE EXCEPTION 'cannot remove a live CNPG CREATE audit request' USING ERRCODE = '0A000';
    END IF;
END;
$guard$;
-- +goose StatementEnd
DROP FUNCTION iori.advance_cnpg_kind_create_audit(uuid, uuid, timestamptz, bytea, bytea);
DROP FUNCTION iori.read_cnpg_kind_create_audit(uuid, uuid);
DROP TABLE iori.cnpg_kind_create_audit;
