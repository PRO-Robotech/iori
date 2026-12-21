-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.cnpg_kind_writer_fences (
    installation_id text PRIMARY KEY CHECK (installation_id = 'iori-mvp'),
    snapshot_sha256 bytea NOT NULL CHECK (pg_catalog.octet_length(snapshot_sha256) = 32)
);
CREATE TABLE iori.cnpg_kind_writer_fence_intervals (
    installation_id text NOT NULL REFERENCES iori.cnpg_kind_writer_fences (installation_id),
    interval_id uuid PRIMARY KEY,
    active_since timestamptz NOT NULL,
    valid_until timestamptz NOT NULL CHECK (valid_until = active_since + '2 minutes'::interval),
    UNIQUE (installation_id, active_since)
);
REVOKE ALL ON iori.cnpg_kind_writer_fences, iori.cnpg_kind_writer_fence_intervals FROM PUBLIC, iori_runtime;

-- +goose StatementBegin
CREATE FUNCTION iori.confirm_cnpg_kind_writer_fence(installation text, snapshot bytea)
RETURNS TABLE (fence_id uuid, active_since timestamptz, valid_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $function$
DECLARE
    enrolled iori.cnpg_kind_writer_fences%ROWTYPE;
    confirmed iori.cnpg_kind_writer_fence_intervals%ROWTYPE;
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
        INSERT INTO iori.cnpg_kind_writer_fences (installation_id, snapshot_sha256)
        VALUES (installation, snapshot) ON CONFLICT (installation_id) DO NOTHING;
        SELECT f.* INTO STRICT enrolled FROM iori.cnpg_kind_writer_fences f
        WHERE f.installation_id = installation FOR UPDATE;
    END IF;

    IF enrolled.snapshot_sha256 IS DISTINCT FROM snapshot THEN
        RETURN;
    END IF;

    SELECT f.* INTO confirmed FROM iori.cnpg_kind_writer_fence_intervals f
    WHERE f.installation_id = installation ORDER BY f.active_since DESC LIMIT 1;
    observed_at := clock_timestamp();
    IF confirmed.interval_id IS NULL OR confirmed.valid_until <= observed_at + '72 seconds'::interval THEN
        -- Existing signed observations retain their original interval and horizon.
        INSERT INTO iori.cnpg_kind_writer_fence_intervals AS f (installation_id, interval_id, active_since, valid_until)
        VALUES (installation, gen_random_uuid(), observed_at, observed_at + '2 minutes'::interval)
        RETURNING f.* INTO STRICT confirmed;
    END IF;
    RETURN QUERY SELECT confirmed.interval_id, confirmed.active_since, confirmed.valid_until;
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
LOCK TABLE iori.cnpg_kind_writer_fences, iori.cnpg_kind_writer_fence_intervals IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM iori.cnpg_kind_writer_fence_intervals WHERE valid_until > pg_catalog.clock_timestamp()) THEN
        RAISE EXCEPTION 'CNPG Kind writer fence has an active interval';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP FUNCTION iori.confirm_cnpg_kind_writer_fence(text, bytea);
DROP TABLE iori.cnpg_kind_writer_fence_intervals;
DROP TABLE iori.cnpg_kind_writer_fences;
