-- +goose Up
SET LOCAL ROLE iori_owner;

-- Keep balances across process restarts and WAL-owner changes. Age-based
-- deletion would discard the saved generation and let a key start full again.
CREATE TABLE iori.request_quotas (
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    subject_id text COLLATE "C" NOT NULL CHECK (subject_id ~ '^(user|service_account):[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    mutation boolean NOT NULL,
    wal_generation numeric(20,0) NOT NULL CHECK (wal_generation BETWEEN 1 AND 18446744073709551615),
    refill_per_minute integer NOT NULL CHECK (refill_per_minute > 0),
    burst integer NOT NULL CHECK (burst > 0),
    credit bigint NOT NULL CHECK (credit BETWEEN 0 AND burst::bigint * 60000000),
    refilled_at timestamptz NOT NULL CHECK (isfinite(refilled_at)),
    PRIMARY KEY (account_id, project_id, subject_id, mutation)
);

ALTER TABLE iori.request_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE iori.request_quotas FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_owner ON iori.request_quotas TO iori_owner USING (true);

-- +goose StatementBegin
CREATE FUNCTION iori.spend_request_quota(target_account text, target_project text, actor text,
    is_mutation boolean, is_controller boolean, approved_generation numeric)
RETURNS bigint
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    -- A token is one minute in microseconds. Each elapsed microsecond adds the
    -- configured tokens-per-minute count in these units, preserving fractions.
    token_credit CONSTANT bigint := 60000000;
    rate integer;
    burst_size integer;
    capacity bigint;
    bucket iori.request_quotas%ROWTYPE;
    created boolean;
    observed_at timestamptz;
    elapsed_microseconds bigint;
    retry_microseconds bigint := 0;
BEGIN
    IF approved_generation NOT BETWEEN 1 AND 18446744073709551615
        OR trunc(approved_generation) <> approved_generation THEN
        RAISE invalid_parameter_value USING MESSAGE = 'invalid request quota WAL generation';
    END IF;
    rate := CASE
        WHEN is_controller AND is_mutation THEN 120
        WHEN is_controller THEN 180
        WHEN is_mutation THEN 20
        ELSE 60
    END;
    burst_size := CASE
        WHEN is_controller AND is_mutation THEN 20
        WHEN is_controller THEN 30
        WHEN is_mutation THEN 10
        ELSE 20
    END;
    capacity := burst_size * token_credit;

    INSERT INTO iori.request_quotas (account_id, project_id, subject_id, mutation,
        wal_generation, refill_per_minute, burst, credit, refilled_at)
    VALUES (target_account, target_project, actor, is_mutation,
        approved_generation, rate, burst_size, capacity, TIMESTAMPTZ 'epoch')
    ON CONFLICT (account_id, project_id, subject_id, mutation) DO NOTHING;
    created := FOUND;

    SELECT q.* INTO STRICT bucket FROM iori.request_quotas AS q
    WHERE (q.account_id, q.project_id, q.subject_id, q.mutation) = (target_account, target_project, actor, is_mutation)
    FOR UPDATE;
    observed_at := clock_timestamp();

    IF approved_generation < bucket.wal_generation THEN
        RAISE object_not_in_prerequisite_state USING MESSAGE = 'request quota WAL generation has advanced';
    END IF;
    IF created THEN
        bucket.refilled_at := observed_at;
    ELSIF observed_at > bucket.refilled_at THEN
        -- Time before a handoff or policy change cannot be credited at the new
        -- settings. Advancing the anchor also prevents a later refill over it.
        IF (approved_generation, rate, burst_size) = (bucket.wal_generation, bucket.refill_per_minute, bucket.burst) THEN
            elapsed_microseconds := LEAST(EXTRACT(EPOCH FROM (observed_at - bucket.refilled_at)) * 1000000,
                (capacity + rate - 1) / rate)::bigint;
            bucket.credit := bucket.credit + elapsed_microseconds * rate;
        END IF;
        bucket.refilled_at := observed_at;
    END IF;
    bucket.credit := LEAST(bucket.credit, capacity);
    IF bucket.credit >= token_credit THEN
        bucket.credit := bucket.credit - token_credit;
    ELSE
        -- A backward clock holds the refill anchor ahead of the current time.
        -- Include that lag in the hint, bounded by the transport's 300 s cap.
        retry_microseconds := LEAST(300000000,
            (token_credit - bucket.credit + rate - 1) / rate
                + GREATEST(0, EXTRACT(EPOCH FROM (bucket.refilled_at - observed_at)) * 1000000))::bigint;
    END IF;

    UPDATE iori.request_quotas AS q
    SET wal_generation = approved_generation, refill_per_minute = rate, burst = burst_size,
        credit = bucket.credit, refilled_at = bucket.refilled_at
    WHERE (q.account_id, q.project_id, q.subject_id, q.mutation) = (target_account, target_project, actor, is_mutation);
    RETURN retry_microseconds;
END;
$function$;
-- +goose StatementEnd

REVOKE EXECUTE ON FUNCTION iori.spend_request_quota(text, text, text, boolean, boolean, numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori.spend_request_quota(text, text, text, boolean, boolean, numeric) TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
DROP FUNCTION iori.spend_request_quota(text, text, text, boolean, boolean, numeric);
DROP TABLE iori.request_quotas;
RESET ROLE;
