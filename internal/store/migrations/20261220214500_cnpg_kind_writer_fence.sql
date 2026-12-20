-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.cnpg_kind_writer_fences (
    installation_id text PRIMARY KEY CHECK (installation_id = 'iori-mvp'),
    snapshot_sha256 bytea NOT NULL CHECK (pg_catalog.octet_length(snapshot_sha256) = 32),
    interval_id uuid NOT NULL,
    active_since timestamptz NOT NULL,
    valid_until timestamptz NOT NULL CHECK (valid_until = active_since + '2 minutes'::interval)
);
REVOKE ALL ON iori.cnpg_kind_writer_fences FROM PUBLIC, iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.confirm_cnpg_kind_writer_fence(installation text, snapshot bytea)
RETURNS TABLE (fence_id uuid, active_since timestamptz, valid_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
DECLARE
    enrolled iori.cnpg_kind_writer_fences%ROWTYPE;
    observed_at timestamptz;
BEGIN
    IF session_user <> 'iori_api' OR installation IS DISTINCT FROM 'iori-mvp'
       OR octet_length(snapshot) IS DISTINCT FROM 32
       OR snapshot = decode(repeat('00', 32), 'hex') THEN
        RETURN;
    END IF;

    SELECT f.* INTO enrolled FROM iori.cnpg_kind_writer_fences f
    WHERE f.installation_id = installation FOR UPDATE;
    IF NOT FOUND THEN
        observed_at := clock_timestamp();
        INSERT INTO iori.cnpg_kind_writer_fences
            (installation_id, snapshot_sha256, interval_id, active_since, valid_until)
        VALUES (installation, snapshot, gen_random_uuid(), observed_at, observed_at + '2 minutes'::interval)
        ON CONFLICT (installation_id) DO NOTHING;
        SELECT f.* INTO STRICT enrolled FROM iori.cnpg_kind_writer_fences f
        WHERE f.installation_id = installation FOR UPDATE;
    END IF;

    IF enrolled.snapshot_sha256 IS DISTINCT FROM snapshot THEN
        RETURN;
    END IF;
    observed_at := clock_timestamp();
    IF observed_at >= enrolled.valid_until THEN
        UPDATE iori.cnpg_kind_writer_fences f
        SET interval_id = gen_random_uuid(), active_since = observed_at, valid_until = observed_at + '2 minutes'::interval
        WHERE f.installation_id = installation RETURNING f.* INTO STRICT enrolled;
    END IF;
    RETURN QUERY SELECT enrolled.interval_id, enrolled.active_since, enrolled.valid_until;
END;
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION iori.confirm_cnpg_kind_writer_fence(text, bytea) FROM PUBLIC;
-- +goose StatementBegin
DO $permissions$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'iori_api') THEN
        GRANT EXECUTE ON FUNCTION iori.confirm_cnpg_kind_writer_fence(text, bytea) TO iori_api;
    END IF;
END;
$permissions$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.cnpg_kind_writer_fences IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM iori.cnpg_kind_writer_fences WHERE valid_until > pg_catalog.clock_timestamp()) THEN
        RAISE EXCEPTION 'CNPG Kind writer fence has an active interval';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP FUNCTION iori.confirm_cnpg_kind_writer_fence(text, bytea);
DROP TABLE iori.cnpg_kind_writer_fences;
