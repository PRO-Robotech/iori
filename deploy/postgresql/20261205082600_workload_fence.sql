-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

-- Apply as the journal's schema owner in its dedicated UTF-8 database.
-- Provision the restricted runtime group and login before applying.
-- Reapply this contract before starting an upgraded journal client.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles AS role
        WHERE role.rolname = 'iori_workload_fence_runtime'
          AND NOT (role.rolcanlogin OR role.rolsuper OR role.rolbypassrls
                   OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
    ) THEN
        RAISE EXCEPTION 'a restricted iori_workload_fence_runtime group is required';
    END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS iori_workload_fence;

CREATE TABLE IF NOT EXISTS iori_workload_fence.heads (
    installation_id text COLLATE "C" NOT NULL CHECK (installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    account_id text COLLATE "C" NOT NULL CHECK (account_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    project_id text COLLATE "C" NOT NULL CHECK (project_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    application_id text COLLATE "C" NOT NULL CHECK (application_id ~ '^iap-[0-9a-hjkmnp-tv-z]{17}$'),
    environment_id text COLLATE "C" NOT NULL CHECK (environment_id ~ '^ien-[0-9a-hjkmnp-tv-z]{17}$'),
    target_id text COLLATE "C" NOT NULL CHECK (target_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    owner_id text COLLATE "C" NOT NULL CHECK (octet_length(owner_id) BETWEEN 1 AND 1024),
    cluster_id text COLLATE "C" NOT NULL CHECK (octet_length(cluster_id) BETWEEN 1 AND 128),
    object_namespace text COLLATE "C" NOT NULL CHECK (object_namespace = account_id),
    namespace_uid text COLLATE "C" NOT NULL CHECK (octet_length(namespace_uid) BETWEEN 1 AND 128),
    object_name text COLLATE "C" NOT NULL CHECK (octet_length(object_name) BETWEEN 1 AND 253),
    object_uid text COLLATE "C" NOT NULL CHECK (octet_length(object_uid) BETWEEN 1 AND 128),
    sequence bigint NOT NULL CHECK (sequence > 0),
    pending boolean NOT NULL,
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, target_id),
    UNIQUE (cluster_id, namespace_uid, object_name)
);

CREATE UNIQUE INDEX IF NOT EXISTS heads_pending_owner_idx ON iori_workload_fence.heads
    (installation_id, account_id, project_id, application_id, environment_id, owner_id) WHERE pending;

CREATE TABLE IF NOT EXISTS iori_workload_fence.events (
    installation_id text COLLATE "C" NOT NULL,
    account_id text COLLATE "C" NOT NULL,
    project_id text COLLATE "C" NOT NULL,
    application_id text COLLATE "C" NOT NULL,
    environment_id text COLLATE "C" NOT NULL,
    target_id text COLLATE "C" NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    pending boolean NOT NULL,
    fence bytea NOT NULL CHECK (convert_from(fence, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS),
    command_id text COLLATE "C" CHECK (command_id ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'),
    command_state text COLLATE "C" CHECK (command_state IN ('reserved', 'committed', 'stopped')),
    command bytea CHECK (convert_from(command, 'UTF8') IS JSON OBJECT WITH UNIQUE KEYS),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
        CHECK (recorded_at > timestamptz '0001-01-01 00:00:00+00' AND recorded_at < timestamptz '10000-01-01 00:00:00+00'),
    PRIMARY KEY (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence),
    UNIQUE (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending),
    FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, target_id)
        REFERENCES iori_workload_fence.heads (installation_id, account_id, project_id, application_id, environment_id, target_id),
    CHECK ((convert_from(fence, 'UTF8')::jsonb -> 'Sequence') IS NOT DISTINCT FROM to_jsonb(sequence)),
    CHECK (((convert_from(fence, 'UTF8')::jsonb -> 'Pending') <> 'null'::jsonb) IS NOT DISTINCT FROM pending),
    CHECK ((convert_from(fence, 'UTF8')::jsonb ->> 'State' IN ('closing', 'installed', 'opening', 'open')) IS TRUE),
    CHECK (NOT pending OR convert_from(fence, 'UTF8')::jsonb ->> 'State' IN ('closing', 'open')),
    CHECK ((command_id IS NULL AND command_state IS NULL AND command IS NULL)
           OR (command_id IS NOT NULL AND command_state IS NOT NULL AND command IS NOT NULL
               AND pending = (command_state = 'reserved')
               AND (convert_from(command, 'UTF8')::jsonb ->> 'ID' = command_id) IS TRUE
               AND (convert_from(command, 'UTF8')::jsonb ->> 'State' = command_state) IS TRUE))
);

CREATE UNIQUE INDEX IF NOT EXISTS events_command_lifecycle_idx ON iori_workload_fence.events
    (installation_id, account_id, project_id, application_id, environment_id, target_id, command_id, (command_state = 'reserved'))
    WHERE command_id IS NOT NULL;

DO $constraints$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_constraint
        WHERE conrelid = 'iori_workload_fence.heads'::regclass AND conname = 'heads_selected_event_fk'
    ) THEN
        ALTER TABLE iori_workload_fence.heads ADD CONSTRAINT heads_selected_event_fk
            FOREIGN KEY (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending)
            REFERENCES iori_workload_fence.events
                (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END
$constraints$;

CREATE OR REPLACE FUNCTION iori_workload_fence.require_durable_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $durable$
BEGIN
    IF pg_catalog.pg_is_in_recovery() OR pg_catalog.current_setting('fsync') <> 'on'
       OR pg_catalog.current_setting('full_page_writes') <> 'on'
       OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply') THEN
        RAISE EXCEPTION 'workload fence requires a durable PostgreSQL primary';
    END IF;
    RETURN NEW;
END
$durable$;

CREATE OR REPLACE FUNCTION iori_workload_fence.require_next_head()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $head$
DECLARE
    saved jsonb;
    prior jsonb;
    base_admission jsonb;
    trusted_admission jsonb;
    trusted_image jsonb;
    retiring boolean;
    deactivating boolean;
    command_data jsonb;
    route_scope jsonb;
    workload_address jsonb;
    edit jsonb;
BEGIN
    IF (TG_OP = 'INSERT' AND (NEW.sequence <> 1 OR NEW.pending))
       OR (TG_OP = 'UPDATE' AND NEW.sequence <> OLD.sequence + 1) THEN
        RAISE EXCEPTION 'workload fence head must advance by one' USING ERRCODE = 'check_violation';
    END IF;

    SELECT convert_from(e.fence, 'UTF8')::jsonb, convert_from(e.command, 'UTF8')::jsonb INTO STRICT saved, command_data
    FROM iori_workload_fence.events AS e
    WHERE (e.installation_id, e.account_id, e.project_id, e.application_id, e.environment_id, e.target_id, e.sequence) =
          (NEW.installation_id, NEW.account_id, NEW.project_id, NEW.application_id, NEW.environment_id, NEW.target_id, NEW.sequence);
    base_admission := saved -> 'BaseAdmission';
    trusted_admission := saved -> 'TrustedAdmission';
    IF trusted_admission IS NOT NULL AND (base_admission IS NOT NULL OR saved ->> 'State' NOT IN ('opening', 'open')) THEN
        RAISE EXCEPTION 'workload fence requires one admission profile for an opening or open gate'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_trusted_admission';
    END IF;
    IF TG_OP = 'INSERT' AND saved ->> 'State' IS DISTINCT FROM 'closing' THEN
        RAISE EXCEPTION 'workload fence initially requires a closed admission'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_base_admission';
    END IF;
    IF saved -> 'Object' IS DISTINCT FROM jsonb_build_object('ClusterID', NEW.cluster_id, 'Namespace', NEW.object_namespace,
        'NamespaceUID', NEW.namespace_uid, 'Name', NEW.object_name, 'UID', NEW.object_uid) THEN
        RAISE EXCEPTION 'workload fence deployment binding differs from the journal head' USING ERRCODE = 'check_violation';
    END IF;

    workload_address := jsonb_build_object('AccountID', NEW.account_id, 'ProjectID', NEW.project_id,
        'ApplicationID', NEW.application_id, 'EnvironmentID', NEW.environment_id);
    route_scope := saved -> 'RouteScope';
    IF route_scope IS NOT NULL THEN
        IF route_scope IS DISTINCT FROM jsonb_build_object('InstallationID', NEW.installation_id, 'Address', workload_address,
                'TargetID', route_scope ->> 'TargetID', 'RouteID', route_scope ->> 'RouteID', 'RouteVersion', route_scope ->> 'RouteVersion')
           OR saved -> 'Key' IS DISTINCT FROM jsonb_build_object('InstallationID', NEW.installation_id, 'OwnerID', NEW.owner_id,
                'TargetID', NEW.target_id, 'Address', workload_address)
           OR ((NEW.installation_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
               AND (route_scope ->> 'TargetID') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
               AND (route_scope ->> 'RouteID') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
               AND (route_scope ->> 'RouteVersion') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
               AND jsonb_typeof(saved #> '{Pair,Generation}') = 'number'
               AND (saved #>> '{Pair,Generation}')::bigint > 0
               AND jsonb_typeof(saved #> '{Pair,Revision}') = 'number'
               AND (saved #>> '{Pair,Revision}')::bigint >= 0
               AND (saved #>> '{Pair,TargetsDigest}') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
               AND (saved ->> 'ControllerIdentity') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
               AND jsonb_typeof(saved -> 'Epoch') = 'number'
               AND (saved ->> 'Epoch')::bigint > 0) IS NOT TRUE THEN
            RAISE EXCEPTION 'workload fence requires the exact routed slot binding' USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        SELECT convert_from(e.fence, 'UTF8')::jsonb INTO STRICT prior
        FROM iori_workload_fence.events AS e
        WHERE (e.installation_id, e.account_id, e.project_id, e.application_id, e.environment_id, e.target_id, e.sequence) =
              (OLD.installation_id, OLD.account_id, OLD.project_id, OLD.application_id, OLD.environment_id, OLD.target_id, OLD.sequence);
        IF route_scope IS DISTINCT FROM prior -> 'RouteScope' THEN
            RAISE EXCEPTION 'workload fence cannot change its route binding' USING ERRCODE = 'check_violation';
        END IF;
        IF route_scope IS NOT NULL AND (
            (saved #>> '{Pair,Generation}')::bigint < (prior #>> '{Pair,Generation}')::bigint
            OR (saved #>> '{Pair,Revision}')::bigint < (prior #>> '{Pair,Revision}')::bigint
            OR (saved ->> 'Epoch')::bigint < (prior ->> 'Epoch')::bigint
            OR (saved #> '{Pair,Generation}' = prior #> '{Pair,Generation}' AND
                (saved #> '{Pair,TargetsDigest}' IS DISTINCT FROM prior #> '{Pair,TargetsDigest}'
                 OR saved -> 'ControllerIdentity' IS DISTINCT FROM prior -> 'ControllerIdentity'))) THEN
            RAISE EXCEPTION 'workload fence cannot roll back the routed admission floor' USING ERRCODE = 'check_violation';
        END IF;
        IF saved ->> 'State' IN ('opening', 'open') THEN
            IF (saved ->> 'State' = 'opening' AND prior ->> 'State' NOT IN ('installed', 'opening'))
               OR (saved ->> 'State' = 'open' AND prior ->> 'State' NOT IN ('opening', 'open'))
               OR (saved ->> 'BarrierDigest' ~ '^sha256:[0-9a-f]{64}$') IS NOT TRUE
               OR saved ->> 'InstalledAt' IS NULL OR saved ->> 'InstalledAt' IS DISTINCT FROM prior ->> 'InstalledAt'
               OR saved ->> 'BarrierExpiresAt' IS NULL
               OR (prior ->> 'State' IN ('opening', 'open') AND
                   (saved ->> 'BarrierDigest' IS DISTINCT FROM prior ->> 'BarrierDigest'
                    OR saved ->> 'BarrierExpiresAt' IS DISTINCT FROM prior ->> 'BarrierExpiresAt')) THEN
                RAISE EXCEPTION 'workload fence requires its installed barrier before opening' USING ERRCODE = 'check_violation';
            END IF;
            IF prior ->> 'State' <> 'open' AND clock_timestamp() >= (saved ->> 'BarrierExpiresAt')::timestamptz THEN
                RAISE EXCEPTION 'workload fence barrier expired before opening' USING ERRCODE = 'check_violation';
            END IF;
        END IF;

        -- Older open rows remain readable and settleable. Only a typed
        -- admission may authorize an opening transition or a reservation.
        IF saved ->> 'State' = 'opening'
           OR (saved ->> 'State' = 'open' AND prior ->> 'State' = 'opening')
           OR command_data ->> 'State' = 'reserved' THEN
            IF saved -> 'Key' IS DISTINCT FROM jsonb_build_object('InstallationID', NEW.installation_id,
                    'OwnerID', NEW.owner_id, 'TargetID', NEW.target_id, 'Address', workload_address)
               OR saved -> 'Pair' IS DISTINCT FROM prior -> 'Pair'
               OR saved -> 'Epoch' IS DISTINCT FROM prior -> 'Epoch'
               OR saved -> 'ControllerIdentity' IS DISTINCT FROM prior -> 'ControllerIdentity'
               OR ((saved #>> '{Pair,Generation}') COLLATE "C" ~ '^[1-9][0-9]{0,18}$'
                   AND (saved #>> '{Pair,Revision}') COLLATE "C" ~ '^(0|[1-9][0-9]{0,18})$'
                   AND (saved #>> '{Pair,TargetsDigest}') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
                   AND (saved ->> 'ControllerIdentity') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$') IS NOT TRUE
               OR (prior ->> 'State' <> 'installed' AND
                   (base_admission IS DISTINCT FROM prior -> 'BaseAdmission'
                    OR trusted_admission IS DISTINCT FROM prior -> 'TrustedAdmission'))
               OR (command_data ->> 'State' = 'reserved' AND
                   (saved ->> 'State' <> 'open' OR prior ->> 'State' <> 'open'
                    OR command_data -> 'Pair' IS DISTINCT FROM saved -> 'Pair'
                    OR command_data -> 'ControllerIdentity' IS DISTINCT FROM saved -> 'ControllerIdentity')) THEN
                RAISE EXCEPTION 'workload fence requires admission for its exact current gate'
                    USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_base_admission';
            END IF;

            IF trusted_admission IS NULL THEN
                IF jsonb_typeof(base_admission -> 'PolicyGeneration') IS DISTINCT FROM 'number'
                   OR ((base_admission ->> 'PolicyGeneration') COLLATE "C" ~ '^(0|[1-9][0-9]{0,18})$'
                       AND (base_admission ->> 'PolicyGeneration')::numeric <= 9223372036854775807) IS NOT TRUE
                   OR base_admission - 'ActivationDigest' IS DISTINCT FROM jsonb_build_object('Key', saved -> 'Key',
                        'Pair', saved -> 'Pair', 'ControllerIdentity', saved -> 'ControllerIdentity',
                        'PolicyGeneration', base_admission -> 'PolicyGeneration')
                   OR ((base_admission ? 'ActivationDigest') AND
                       base_admission -> 'ActivationDigest' IS DISTINCT FROM saved -> 'BarrierDigest')
                   OR (command_data ->> 'State' = 'reserved' AND command_data ? 'TrustedImage') THEN
                    RAISE EXCEPTION 'workload fence requires exact active base admission'
                        USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_base_admission';
                END IF;
            ELSE
                IF jsonb_typeof(trusted_admission -> 'PolicyGeneration') IS DISTINCT FROM 'number'
                   OR ((trusted_admission ->> 'PolicyGeneration') COLLATE "C" ~ '^[1-9][0-9]{0,18}$'
                       AND (trusted_admission ->> 'PolicyGeneration')::numeric <= 9223372036854775807
                       AND (trusted_admission ->> 'PolicyID') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
                       AND (trusted_admission ->> 'PolicyRevision') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
                       AND (trusted_admission ->> 'PolicyDigest') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
                       AND (trusted_admission ->> 'PlatformsDigest') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$') IS NOT TRUE
                   OR trusted_admission - 'ActivationDigest' IS DISTINCT FROM jsonb_build_object('Key', saved -> 'Key',
                        'Pair', saved -> 'Pair', 'ControllerIdentity', saved -> 'ControllerIdentity',
                        'PolicyGeneration', trusted_admission -> 'PolicyGeneration', 'PolicyID', trusted_admission -> 'PolicyID',
                        'PolicyRevision', trusted_admission -> 'PolicyRevision', 'PolicyDigest', trusted_admission -> 'PolicyDigest',
                        'PlatformsDigest', trusted_admission -> 'PlatformsDigest')
                   OR ((trusted_admission ? 'ActivationDigest') AND
                       trusted_admission -> 'ActivationDigest' IS DISTINCT FROM saved -> 'BarrierDigest') THEN
                    RAISE EXCEPTION 'workload fence requires exact active trusted-build admission'
                        USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_trusted_admission';
                END IF;
                IF command_data ->> 'State' = 'reserved' THEN
                    trusted_image := command_data -> 'TrustedImage';
                    retiring := command_data #> '{Patch,Workload,Retire}' IS NOT DISTINCT FROM 'true'::jsonb;
                    deactivating := command_data #> '{Patch,Workload,Deactivate}' IS NOT DISTINCT FROM 'true'::jsonb;
                    IF retiring OR deactivating THEN
                        IF (retiring AND deactivating) OR trusted_image IS NOT NULL
                           OR command_data #> '{Patch,Workload,Replicas}' IS DISTINCT FROM '0'::jsonb
                           OR command_data #> '{Patch,Workload,Template}' IS DISTINCT FROM 'null'::jsonb
                           OR ((command_data #>> '{Patch,BeforeTemplateDigest}') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$') IS NOT TRUE THEN
                            RAISE EXCEPTION 'trusted workload cleanup must preserve its template and scale to zero'
                                USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_trusted_image';
                        END IF;
                    ELSE
                        IF trusted_image -> 'Admission' IS DISTINCT FROM trusted_admission
                           OR command_data #> '{Patch,Before,Object}' IS DISTINCT FROM saved -> 'Object'
                           OR jsonb_typeof(command_data #> '{Patch,Workload,Template,spec,containers}') IS DISTINCT FROM 'array'
                           OR trusted_image -> 'ComponentID' IS DISTINCT FROM command_data -> 'ComponentID'
                           OR trusted_image -> 'ChangeDigest' IS DISTINCT FROM command_data -> 'ChangeDigest'
                           OR trusted_image -> 'NativeImage' IS DISTINCT FROM command_data #> '{Patch,Workload,Template,spec,containers,0,image}'
                           OR command_data #>> '{Patch,Workload,Template,spec,containers,0,name}' IS DISTINCT FROM 'app'
                           OR command_data #> '{Patch,Workload,Template,spec,containers,1}' IS NOT NULL
                           OR ((trusted_image ->> 'ComponentID') COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$'
                               AND (trusted_image ->> 'ChangeDigest') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
                               AND octet_length(trusted_image ->> 'DeclaredImage') <= 512
                               AND octet_length(trusted_image ->> 'NativeImage') <= 512
                               AND (trusted_image ->> 'DeclaredImage') COLLATE "C" ~ '^[^@]+@sha256:[0-9a-f]{64}$'
                               AND (trusted_image ->> 'NativeImage') COLLATE "C" ~ '^[^@]+@sha256:[0-9a-f]{64}$'
                               AND split_part(trusted_image ->> 'DeclaredImage', '@', 1) = split_part(trusted_image ->> 'NativeImage', '@', 1)
                               AND (trusted_image ->> 'ExpiresAt') COLLATE "C" ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$') IS NOT TRUE THEN
                            RAISE EXCEPTION 'trusted workload reservation requires its exact OCI image decision'
                                USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_trusted_image';
                        END IF;
                        IF clock_timestamp() >= (trusted_image ->> 'ExpiresAt')::timestamptz THEN
                            RAISE EXCEPTION 'trusted workload image decision expired before reservation'
                                USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_trusted_image';
                        END IF;
                    END IF;
                END IF;
            END IF;
        ELSIF saved ->> 'State' = 'open' AND
            (base_admission IS DISTINCT FROM prior -> 'BaseAdmission' OR trusted_admission IS DISTINCT FROM prior -> 'TrustedAdmission') THEN
            RAISE EXCEPTION 'workload fence cannot change its active admission'
                USING ERRCODE = 'check_violation', CONSTRAINT = 'workload_fence_base_admission';
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.pending AND NEW.pending THEN
        IF command_data IS NOT NULL OR saved -> 'Pending' IS DISTINCT FROM prior -> 'Pending' THEN
            RAISE EXCEPTION 'workload fence cannot change the pending command' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF TG_OP = 'UPDATE' AND OLD.pending THEN
        IF command_data IS NULL OR command_data - 'State' - 'Outcome' IS DISTINCT FROM (prior -> 'Pending') - 'State' - 'Outcome'
           OR command_data -> 'Outcome' -> 'Object' IS DISTINCT FROM saved -> 'Object'
           OR command_data -> 'Outcome' ->> 'Gate' IS DISTINCT FROM saved ->> 'Gate'
           OR command_data -> 'Outcome' ->> 'Command' IS DISTINCT FROM (CASE command_data ->> 'State'
                WHEN 'committed' THEN command_data -> 'Patch' ->> 'Command'
                ELSE command_data -> 'Patch' -> 'Before' ->> 'Command' END)
           OR coalesce(command_data -> 'Outcome' ->> 'ResourceVersion', '') IN ('', command_data -> 'Patch' -> 'Before' ->> 'ResourceVersion') THEN
            RAISE EXCEPTION 'workload fence requires terminal evidence for its pending command' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.pending THEN
        IF command_data IS DISTINCT FROM saved -> 'Pending' THEN
            RAISE EXCEPTION 'workload fence requires a recorded reservation' USING ERRCODE = 'check_violation';
        END IF;
        IF route_scope IS NOT NULL THEN
            edit := command_data #> '{Rollout,Edit}';
            IF command_data #> '{Rollout,Scope}' IS DISTINCT FROM route_scope
               OR edit -> 'Slot' IS DISTINCT FROM jsonb_build_object('TargetID', NEW.target_id,
                    'ClusterID', NEW.cluster_id, 'NamespaceUID', NEW.namespace_uid, 'DeploymentUID', NEW.object_uid)
               OR saved ->> 'State' IS DISTINCT FROM 'open' OR prior ->> 'State' IS DISTINCT FROM 'open'
               OR saved -> 'Pair' IS DISTINCT FROM prior -> 'Pair'
               OR command_data -> 'Pair' IS DISTINCT FROM saved -> 'Pair'
               OR command_data -> 'ControllerIdentity' IS DISTINCT FROM saved -> 'ControllerIdentity'
               OR command_data #> '{Patch,Before,Object}' IS DISTINCT FROM saved -> 'Object'
               OR edit -> 'Fence' IS DISTINCT FROM jsonb_build_object(
                    'Generation', command_data #> '{Pair,Generation}', 'Revision', command_data #> '{Pair,Revision}',
                    'TargetsDigest', command_data #> '{Pair,TargetsDigest}', 'ControllerID', command_data -> 'ControllerIdentity')
               OR edit #> '{Change,TargetID}' IS DISTINCT FROM to_jsonb(NEW.target_id)
               OR edit #> '{Change,CommandID}' IS DISTINCT FROM command_data -> 'ID'
               OR edit #> '{Change,ChangeDigest}' IS DISTINCT FROM command_data -> 'ChangeDigest'
               OR ((command_data #>> '{Pair,Revision}')::bigint > 0
                   AND jsonb_typeof(command_data -> 'ID') = 'string'
                   AND (command_data ->> 'ChangeDigest') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'
                   AND jsonb_typeof(edit -> 'Epoch') = 'number'
                   AND jsonb_typeof(edit #> '{Change,PreviousEpoch}') = 'number'
                   AND (edit #>> '{Change,PreviousEpoch}')::bigint >= 0
                   AND (edit ->> 'Epoch')::bigint - 1 = (edit #>> '{Change,PreviousEpoch}')::bigint) IS NOT TRUE THEN
                RAISE EXCEPTION 'workload fence requires the exact routed workload reservation' USING ERRCODE = 'check_violation';
            END IF;
        ELSIF command_data ? 'Rollout' THEN
            RAISE EXCEPTION 'workload fence has no installed route binding' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF command_data IS NOT NULL THEN
        RAISE EXCEPTION 'workload fence command requires a pending reservation' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$head$;

CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT OR UPDATE ON iori_workload_fence.heads
    FOR EACH ROW EXECUTE FUNCTION iori_workload_fence.require_durable_write();
DROP TRIGGER IF EXISTS require_next_head ON iori_workload_fence.heads;
CREATE CONSTRAINT TRIGGER require_next_head AFTER INSERT OR UPDATE ON iori_workload_fence.heads
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION iori_workload_fence.require_next_head();
CREATE OR REPLACE TRIGGER require_durable_write BEFORE INSERT ON iori_workload_fence.events
    FOR EACH ROW EXECUTE FUNCTION iori_workload_fence.require_durable_write();
ALTER TABLE iori_workload_fence.heads ENABLE ALWAYS TRIGGER require_durable_write;
ALTER TABLE iori_workload_fence.heads ENABLE ALWAYS TRIGGER require_next_head;
ALTER TABLE iori_workload_fence.events ENABLE ALWAYS TRIGGER require_durable_write;

REVOKE ALL ON SCHEMA iori_workload_fence FROM PUBLIC, iori_workload_fence_runtime;
REVOKE ALL ON iori_workload_fence.heads, iori_workload_fence.events FROM PUBLIC, iori_workload_fence_runtime;
REVOKE ALL ON FUNCTION iori_workload_fence.require_durable_write(), iori_workload_fence.require_next_head()
    FROM PUBLIC, iori_workload_fence_runtime;
GRANT USAGE ON SCHEMA iori_workload_fence TO iori_workload_fence_runtime;
GRANT SELECT, INSERT ON iori_workload_fence.heads TO iori_workload_fence_runtime;
GRANT UPDATE (sequence, pending) ON iori_workload_fence.heads TO iori_workload_fence_runtime;
GRANT SELECT ON iori_workload_fence.events TO iori_workload_fence_runtime;
GRANT INSERT (installation_id, account_id, project_id, application_id, environment_id, target_id, sequence, pending,
    fence, command_id, command_state, command) ON iori_workload_fence.events TO iori_workload_fence_runtime;

COMMIT;
