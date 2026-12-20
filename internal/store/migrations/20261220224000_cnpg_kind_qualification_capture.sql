-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.cnpg_kind_qualification_captures (
    audit_epoch_uid uuid NOT NULL,
    nonce uuid NOT NULL,
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    request bytea NOT NULL CHECK (octet_length(request) BETWEEN 1 AND 8192),
    claim uuid,
    capture bytea CHECK (octet_length(capture) BETWEEN 1 AND 3145728),
    PRIMARY KEY (audit_epoch_uid, nonce),
    CHECK (expires_at > requested_at AND expires_at <= requested_at + interval '10 seconds'),
    CHECK (capture IS NULL OR claim IS NOT NULL)
);
REVOKE ALL ON iori.cnpg_kind_qualification_captures FROM PUBLIC, iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.read_cnpg_kind_qualification_capture(epoch uuid, selected uuid)
RETURNS TABLE (nonce uuid, expires_at timestamptz, request bytea, capture bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
    SELECT q.nonce, q.expires_at, q.request, q.capture
    FROM iori.cnpg_kind_qualification_captures q
    WHERE session_user = 'iori_api' AND q.audit_epoch_uid = epoch AND q.expires_at > statement_timestamp()
      AND (q.nonce = $2 OR $2 IS NULL AND q.claim IS NULL)
    ORDER BY q.requested_at, q.nonce
    LIMIT 4;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.advance_cnpg_kind_qualification_capture(
    epoch uuid, nonce uuid, deadline timestamptz, selector bytea, claimant uuid, proof bytea
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
DECLARE
    current iori.cnpg_kind_qualification_captures%ROWTYPE;
    observed_at timestamptz;
BEGIN
    IF session_user <> 'iori_api' OR epoch IS NULL OR nonce IS NULL OR deadline IS NULL OR selector IS NULL
       OR octet_length(selector) NOT BETWEEN 1 AND 8192 OR proof IS NOT NULL AND claimant IS NULL THEN
        RETURN false;
    END IF;
    IF claimant IS NULL THEN
        PERFORM pg_advisory_xact_lock(20261220224000::bigint);
    END IF;
    SELECT q.* INTO current FROM iori.cnpg_kind_qualification_captures q
    WHERE q.audit_epoch_uid = epoch AND q.nonce = $2 FOR UPDATE;
    observed_at := clock_timestamp();
    IF deadline <= observed_at OR deadline > observed_at + interval '10 seconds' THEN
        RETURN false;
    END IF;
    IF FOUND THEN
        IF current.expires_at <> deadline OR current.request <> selector THEN
            RETURN false;
        END IF;
        IF claimant IS NULL THEN
            RETURN true;
        END IF;
        IF proof IS NULL THEN
            IF current.claim IS NOT NULL THEN
                RETURN current.claim = claimant;
            END IF;
            UPDATE iori.cnpg_kind_qualification_captures AS q SET claim = claimant WHERE q.audit_epoch_uid = epoch AND q.nonce = $2;
            RETURN true;
        END IF;
        IF current.claim IS DISTINCT FROM claimant OR octet_length(proof) NOT BETWEEN 1 AND 3145728 THEN
            RETURN false;
        END IF;
        IF current.capture IS NOT NULL THEN
            RETURN current.capture = proof;
        END IF;
        UPDATE iori.cnpg_kind_qualification_captures AS q SET capture = proof WHERE q.audit_epoch_uid = epoch AND q.nonce = $2;
        RETURN true;
    END IF;

    IF claimant IS NOT NULL THEN
        RETURN false;
    END IF;
    DELETE FROM iori.cnpg_kind_qualification_captures AS q WHERE q.expires_at <= observed_at;
    IF (SELECT count(*) FROM iori.cnpg_kind_qualification_captures) >= 16 OR deadline <= clock_timestamp() THEN
        RETURN false;
    END IF;
    INSERT INTO iori.cnpg_kind_qualification_captures
        (audit_epoch_uid, nonce, requested_at, expires_at, request)
        VALUES (epoch, nonce, observed_at, deadline, selector);
    RETURN true;
END;
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.read_cnpg_kind_qualification_capture(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori.advance_cnpg_kind_qualification_capture(uuid, uuid, timestamptz, bytea, uuid, bytea) FROM PUBLIC;
-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_api') THEN
        GRANT EXECUTE ON FUNCTION iori.read_cnpg_kind_qualification_capture(uuid, uuid) TO iori_api;
        GRANT EXECUTE ON FUNCTION iori.advance_cnpg_kind_qualification_capture(uuid, uuid, timestamptz, bytea, uuid, bytea) TO iori_api;
    END IF;
END;
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.cnpg_kind_qualification_captures IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM iori.cnpg_kind_qualification_captures WHERE expires_at > pg_catalog.clock_timestamp()) THEN
        RAISE EXCEPTION 'CNPG Kind qualification capture has a live request';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP FUNCTION iori.advance_cnpg_kind_qualification_capture(uuid, uuid, timestamptz, bytea, uuid, bytea);
DROP FUNCTION iori.read_cnpg_kind_qualification_capture(uuid, uuid);
DROP TABLE iori.cnpg_kind_qualification_captures;
