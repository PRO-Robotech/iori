-- +goose Up
SET LOCAL ROLE iori_owner;

CREATE TABLE iori.managed_https_issuers (
    installation_id text NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    account_id text NOT NULL CHECK (account_id ~ '^acc[0-9a-hjkmnp-tv-z]{17}$'),
    project_id text NOT NULL CHECK (project_id ~ '^prj[0-9a-hjkmnp-tv-z]{17}$'),
    application_id text NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    component_id text NOT NULL CHECK (component_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    generation bigint NOT NULL CHECK (generation BETWEEN 1 AND 9007199254740991),
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    targets_digest text NOT NULL CHECK (targets_digest ~ '^sha256:[0-9a-f]{64}$'),
    spec_digest text NOT NULL CHECK (spec_digest ~ '^sha256:[0-9a-f]{64}$'),
    deployment_uid text NOT NULL CHECK (deployment_uid ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
                                      AND deployment_uid <> '00000000-0000-0000-0000-000000000000'),
    id text COLLATE "C" NOT NULL CHECK (id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    action text NOT NULL CHECK (action IN ('ensure', 'retire')),
    issuer_uid text NOT NULL CHECK (issuer_uid = '' OR (
        issuer_uid ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        AND issuer_uid NOT IN ('00000000-0000-0000-0000-000000000000', deployment_uid)
    )),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 16384),
    completed boolean NOT NULL,
    current_version boolean NOT NULL,
    PRIMARY KEY (installation_id, id),
    CHECK ((action = 'ensure' AND NOT completed) OR issuer_uid <> '')
);

-- An environment can disappear before its Issuer is retired. Keep the slot
-- outside the environment lifecycle and keep old IDs allocated after supersession.
CREATE UNIQUE INDEX managed_https_issuer_slot ON iori.managed_https_issuers
    (installation_id, account_id, project_id, application_id, environment_id, component_id)
    WHERE current_version;
CREATE INDEX managed_https_issuer_pending_retirement_and_ensure ON iori.managed_https_issuers
    (installation_id, id) WHERE current_version AND (action = 'ensure' OR NOT completed);

CREATE VIEW iori.managed_https_issuer_current AS
SELECT installation_id, account_id, project_id, application_id, environment_id, component_id,
    generation, revision, targets_digest, spec_digest, deployment_uid, id, digest, action, issuer_uid, payload, completed
FROM iori.managed_https_issuers WHERE current_version;

-- +goose StatementBegin
CREATE FUNCTION iori.lock_managed_https_issuer(slot iori.managed_https_issuers)
RETURNS void LANGUAGE sql STRICT SET search_path = pg_catalog AS $function$
    SELECT pg_advisory_xact_lock(hashtextextended(concat_ws(':', 'iori:managed-https-issuer',
        slot.installation_id, slot.account_id, slot.project_id, slot.application_id, slot.environment_id, slot.component_id), 0))
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.compare_managed_https_issuer(
    expected iori.managed_https_issuers, replacement iori.managed_https_issuers
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $function$
DECLARE
    stored iori.managed_https_issuers;
    replay iori.managed_https_issuers;
    packet jsonb;
    old_packet jsonb;
BEGIN
    IF replacement.id IS NULL OR replacement.current_version IS DISTINCT FROM true
        OR octet_length(replacement.payload) NOT BETWEEN 1 AND 16384 THEN
        RETURN false;
    END IF;
    IF expected IS NOT DISTINCT FROM NULL THEN
        IF replacement.action <> 'ensure' OR replacement.issuer_uid <> '' OR replacement.completed THEN
            RETURN false;
        END IF;
    ELSIF (expected.installation_id, expected.account_id, expected.project_id, expected.application_id,
           expected.environment_id, expected.component_id) IS DISTINCT FROM
          (replacement.installation_id, replacement.account_id, replacement.project_id, replacement.application_id,
           replacement.environment_id, replacement.component_id) THEN
        RETURN false;
    END IF;

    packet := convert_from(replacement.payload, 'UTF8')::jsonb;
    IF (packet->'installationId', packet->'action', packet->'specDigest',
        packet#>'{ref,id}', packet#>'{ref,digest}', packet#>'{target,ComponentID}',
        packet#>'{target,Address,accountId}', packet#>'{target,Address,projectId}',
        packet#>'{target,Address,applicationId}', packet#>'{target,Address,environmentId}',
        packet#>'{target,Deployment,UID}', packet#>'{revision,Generation}',
        packet#>'{revision,Revision}', packet#>'{revision,TargetsDigest}') IS DISTINCT FROM
       (to_jsonb(replacement.installation_id), to_jsonb(replacement.action), to_jsonb(replacement.spec_digest),
        to_jsonb(replacement.id), to_jsonb(replacement.digest), to_jsonb(replacement.component_id),
        to_jsonb(replacement.account_id), to_jsonb(replacement.project_id),
        to_jsonb(replacement.application_id), to_jsonb(replacement.environment_id),
        to_jsonb(replacement.deployment_uid), to_jsonb(replacement.generation),
        to_jsonb(replacement.revision), to_jsonb(replacement.targets_digest))
       OR (replacement.action = 'retire' AND packet#>'{retirement,oldIssuerUid}' IS DISTINCT FROM to_jsonb(replacement.issuer_uid))
       OR (replacement.action = 'ensure' AND packet ? 'retirement') THEN
        RETURN false;
    END IF;

    PERFORM iori.lock_managed_https_issuer(replacement);
    SELECT row.* INTO stored FROM iori.managed_https_issuers AS row
    WHERE row.current_version
      AND (row.installation_id, row.account_id, row.project_id, row.application_id, row.environment_id, row.component_id) =
          (replacement.installation_id, replacement.account_id, replacement.project_id, replacement.application_id,
           replacement.environment_id, replacement.component_id);

    IF stored.id IS NOT NULL THEN
        replay := stored;
        -- A lost Compare response can be retried even after the exact
        -- assignment has completed. Leave the reported result intact.
        IF stored.completed AND NOT replacement.completed AND replacement.issuer_uid IN ('', stored.issuer_uid) THEN
            replay.issuer_uid := replacement.issuer_uid;
            replay.completed := false;
        END IF;
        IF replay IS NOT DISTINCT FROM replacement THEN
            RETURN true;
        END IF;
    END IF;
    IF replacement.completed THEN
        RETURN false;
    END IF;

    IF stored.id IS NULL THEN
        IF expected IS DISTINCT FROM NULL THEN
            RETURN false;
        END IF;
    ELSE
        IF stored IS DISTINCT FROM expected OR replacement.id = stored.id THEN
            RETURN false;
        END IF;
        IF replacement.action = 'retire' THEN
            old_packet := convert_from(stored.payload, 'UTF8')::jsonb;
            IF stored.action <> 'ensure' OR stored.issuer_uid = ''
               OR (replacement.generation, replacement.revision, replacement.targets_digest, replacement.spec_digest,
                   replacement.deployment_uid, replacement.issuer_uid) IS DISTINCT FROM
                  (stored.generation, stored.revision, stored.targets_digest, stored.spec_digest,
                   stored.deployment_uid, stored.issuer_uid)
               OR (packet->'clusterId', packet->'target') IS DISTINCT FROM
                  (old_packet->'clusterId', old_packet->'target') THEN
                RETURN false;
            END IF;
        ELSE
            IF replacement.generation < stored.generation OR replacement.revision < stored.revision
               OR (replacement.generation = stored.generation AND
                   (replacement.revision = stored.revision OR replacement.targets_digest <> stored.targets_digest))
               OR (replacement.revision = stored.revision AND replacement.spec_digest <> stored.spec_digest) THEN
                RETURN false;
            END IF;
            IF stored.action = 'ensure' THEN
                IF replacement.deployment_uid <> stored.deployment_uid OR replacement.issuer_uid <> stored.issuer_uid THEN
                    RETURN false;
                END IF;
            ELSIF NOT stored.completed OR replacement.issuer_uid <> '' THEN
                RETURN false;
            END IF;
        END IF;
    END IF;

    BEGIN
        IF stored.id IS NOT NULL THEN
            UPDATE iori.managed_https_issuers SET current_version = false
            WHERE installation_id = stored.installation_id AND id = stored.id;
        END IF;
        INSERT INTO iori.managed_https_issuers SELECT (replacement).*;
    EXCEPTION WHEN unique_violation THEN
        -- Also roll back any demotion if an earlier assignment used this ID.
        RETURN false;
    END;
    RETURN true;
END;
$function$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION iori.report_managed_https_issuer(expected iori.managed_https_issuers, observed_uid text)
RETURNS boolean LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog AS $function$
DECLARE
    stored iori.managed_https_issuers;
BEGIN
    IF observed_uid = '' OR expected.current_version IS DISTINCT FROM true
        OR expected.issuer_uid NOT IN ('', observed_uid) THEN
        RETURN false;
    END IF;
    PERFORM iori.lock_managed_https_issuer(expected);
    SELECT row.* INTO stored FROM iori.managed_https_issuers AS row
    WHERE row.current_version AND row.installation_id = expected.installation_id AND row.id = expected.id;
    IF NOT FOUND OR stored.issuer_uid NOT IN ('', observed_uid) THEN
        RETURN false;
    END IF;
    IF stored.completed THEN
        expected.completed := true;
        expected.issuer_uid := observed_uid;
        RETURN stored IS NOT DISTINCT FROM expected;
    END IF;
    IF stored IS DISTINCT FROM expected THEN
        RETURN false;
    END IF;
    UPDATE iori.managed_https_issuers SET issuer_uid = observed_uid, completed = true
    WHERE installation_id = stored.installation_id AND id = stored.id;
    RETURN true;
END;
$function$;
-- +goose StatementEnd

REVOKE ALL ON iori.managed_https_issuers, iori.managed_https_issuer_current FROM PUBLIC, iori_runtime, iori_resolver;
REVOKE ALL ON FUNCTION iori.lock_managed_https_issuer(iori.managed_https_issuers),
    iori.compare_managed_https_issuer(iori.managed_https_issuers, iori.managed_https_issuers),
    iori.report_managed_https_issuer(iori.managed_https_issuers, text) FROM PUBLIC, iori_runtime, iori_resolver;
GRANT SELECT ON iori.managed_https_issuer_current TO iori_runtime;
GRANT EXECUTE ON FUNCTION iori.compare_managed_https_issuer(iori.managed_https_issuers, iori.managed_https_issuers),
    iori.report_managed_https_issuer(iori.managed_https_issuers, text) TO iori_runtime;

-- +goose Down
SET LOCAL ROLE iori_owner;
LOCK TABLE iori.managed_https_issuers IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM iori.managed_https_issuers) THEN
        RAISE EXCEPTION 'cannot remove persisted managed HTTPS issuer assignments' USING ERRCODE = '0A000';
    END IF;
END
$$;
-- +goose StatementEnd
DROP FUNCTION iori.report_managed_https_issuer(iori.managed_https_issuers, text);
DROP FUNCTION iori.compare_managed_https_issuer(iori.managed_https_issuers, iori.managed_https_issuers);
DROP FUNCTION iori.lock_managed_https_issuer(iori.managed_https_issuers);
DROP VIEW iori.managed_https_issuer_current;
DROP TABLE iori.managed_https_issuers;
