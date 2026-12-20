-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $bootstrap$
BEGIN
  IF current_database() <> 'application' OR session_user <> 'postgres' OR current_user <> 'postgres'
     OR current_setting('server_version_num')::integer < 180000
     OR current_setting('max_prepared_transactions')::integer <> 0
     OR EXISTS (SELECT FROM pg_database AS db
                CROSS JOIN LATERAL aclexplode(coalesce(db.datacl, acldefault('d', db.datdba))) AS grant_entry
                WHERE db.datname <> 'application' AND db.datallowconn
                  AND grant_entry.grantee = 0 AND grant_entry.privilege_type = 'CONNECT')
     OR NOT EXISTS (SELECT FROM pg_database WHERE datname = current_database()
                    AND pg_get_userbyid(datdba) = 'bootstrap_owner') THEN
    RAISE EXCEPTION 'unexpected CNPG migration bootstrap context' USING ERRCODE = '42501';
  END IF;
END;
$bootstrap$;

ALTER DATABASE application OWNER TO postgres;
ALTER ROLE bootstrap_owner NOLOGIN PASSWORD NULL;
REVOKE CONNECT, TEMPORARY, CREATE ON DATABASE application FROM PUBLIC;

CREATE ROLE app_migration NOLOGIN NOINHERIT PASSWORD NULL;
CREATE ROLE iori_schema_migrator NOLOGIN NOINHERIT PASSWORD NULL;
CREATE ROLE iori_migration_broker LOGIN NOINHERIT PASSWORD NULL;
CREATE SCHEMA iori_example AUTHORIZATION app_migration;
GRANT USAGE, CREATE ON SCHEMA iori_example TO iori_schema_migrator;
GRANT CONNECT ON DATABASE application TO iori_migration_broker;

CREATE SCHEMA iori_migration AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA iori_migration FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_migration TO iori_migration_broker;

CREATE TABLE iori_migration.leases (
  decision_id uuid PRIMARY KEY,
  login_name name NOT NULL UNIQUE,
  login_oid oid NOT NULL,
  plan_digest text NOT NULL,
  job_uid uuid NOT NULL,
  pod_uid uuid NOT NULL,
  credential_digest bytea NOT NULL,
  expires_at timestamptz NOT NULL,
  disabled_at timestamptz,
  retired_at timestamptz,
  CHECK (retired_at IS NULL OR disabled_at IS NOT NULL AND retired_at >= disabled_at),
  CHECK (login_oid <> 0 OR (retired_at IS NOT NULL AND credential_digest = ''::bytea))
);
REVOKE ALL ON TABLE iori_migration.leases FROM PUBLIC;
CREATE UNIQUE INDEX iori_migration_active_lease ON iori_migration.leases ((true)) WHERE retired_at IS NULL;

-- The migration role owns its application objects. Prevent it from turning
-- that temporary authority into a persistent privilege for the runtime role.
CREATE FUNCTION iori_migration.enforce_role_ceiling() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $ceiling$
BEGIN
  IF EXISTS (SELECT FROM pg_proc AS routine JOIN pg_roles AS actor ON actor.oid = routine.proowner
             WHERE routine.prosecdef AND (actor.rolname = 'iori_schema_migrator'
                                          OR actor.rolname::text ~ '^iori_migrate_[0-9a-f]{32}$')) THEN
    RAISE EXCEPTION 'migration roles cannot install SECURITY DEFINER routines' USING ERRCODE = '42501';
  END IF;
END;
$ceiling$;
REVOKE ALL ON FUNCTION iori_migration.enforce_role_ceiling() FROM PUBLIC;
CREATE EVENT TRIGGER iori_migration_role_ceiling ON ddl_command_end EXECUTE FUNCTION iori_migration.enforce_role_ceiling();
ALTER EVENT TRIGGER iori_migration_role_ceiling ENABLE ALWAYS;

CREATE FUNCTION iori_migration.issue(
  requested_decision uuid, requested_login text, requested_plan text, requested_job uuid, requested_pod uuid,
  requested_expiry timestamptz, password_value text
) RETURNS oid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $issue$
DECLARE
  prior iori_migration.leases%ROWTYPE;
  credential bytea;
  role_id oid;
BEGIN
  IF session_user <> 'iori_migration_broker' OR current_database() <> 'application'
     OR requested_decision IS NULL OR requested_job IS NULL OR requested_pod IS NULL
     OR requested_job = requested_pod
     OR requested_login IS NULL OR requested_login !~ '^iori_migrate_[0-9a-f]{32}$'
     OR requested_plan IS NULL OR requested_plan !~ '^sha256:[0-9a-f]{64}$'
     OR password_value IS NULL OR password_value !~ '^[A-Za-z0-9_-]{43}$'
     OR requested_expiry IS NULL OR requested_expiry <> date_trunc('second', requested_expiry)
     OR requested_expiry <= clock_timestamp() OR requested_expiry > clock_timestamp() + interval '5 minutes' THEN
    RAISE EXCEPTION 'invalid CNPG migration lease' USING ERRCODE = '42501';
  END IF;

  -- Serialize installation and retirement for this database. The retained
  -- decision and login names fence replays after either expiry or retirement.
  LOCK TABLE iori_migration.leases IN SHARE ROW EXCLUSIVE MODE;
  IF requested_expiry <= clock_timestamp() THEN
    RAISE EXCEPTION 'CNPG migration lease expired' USING ERRCODE = '42501';
  END IF;
  credential := sha256(convert_to(password_value, 'UTF8'));
  SELECT * INTO prior FROM iori_migration.leases WHERE decision_id = requested_decision;
  IF FOUND THEN
    IF prior.login_name::text <> requested_login OR prior.plan_digest <> requested_plan
       OR prior.job_uid <> requested_job OR prior.pod_uid <> requested_pod OR prior.expires_at <> requested_expiry
       OR prior.credential_digest <> credential OR prior.disabled_at IS NOT NULL OR prior.retired_at IS NOT NULL
       OR NOT EXISTS (SELECT FROM pg_roles WHERE oid = prior.login_oid AND rolname = prior.login_name AND rolcanlogin) THEN
      RAISE EXCEPTION 'CNPG migration lease conflicts with the recorded attempt' USING ERRCODE = '42501';
    END IF;
    RETURN prior.login_oid;
  END IF;
  IF EXISTS (SELECT FROM iori_migration.leases WHERE retired_at IS NULL OR login_name::text = requested_login)
     OR EXISTS (SELECT FROM pg_roles WHERE rolname::text = requested_login) THEN
    RAISE EXCEPTION 'CNPG migration login or database already has a lease' USING ERRCODE = '42501';
  END IF;

  -- The caller binds the password using the extended protocol. The database
  -- generates its SCRAM verifier and the lease retains only a fingerprint of
  -- the randomly generated credential for exact retries.
  PERFORM set_config('password_encryption', 'scram-sha-256', true);
  BEGIN
    EXECUTE format('CREATE ROLE %I LOGIN NOINHERIT PASSWORD %L VALID UNTIL %L',
                   requested_login, password_value, requested_expiry);
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION 'could not create CNPG migration login' USING ERRCODE = '42501';
  END;
  EXECUTE format('GRANT iori_schema_migrator TO %I WITH ADMIN FALSE, INHERIT FALSE, SET TRUE', requested_login);
  EXECUTE format('GRANT CONNECT ON DATABASE application TO %I', requested_login);
  SELECT oid INTO STRICT role_id FROM pg_roles WHERE rolname::text = requested_login;
  INSERT INTO iori_migration.leases(decision_id, login_name, login_oid, plan_digest, job_uid, pod_uid, credential_digest, expires_at)
    VALUES (requested_decision, requested_login, role_id, requested_plan, requested_job, requested_pod, credential, requested_expiry);
  RETURN role_id;
END;
$issue$;

CREATE FUNCTION iori_migration.disable(
  requested_decision uuid, requested_login text, requested_plan text, requested_job uuid, requested_pod uuid
) RETURNS oid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $disable$
DECLARE
  lease iori_migration.leases%ROWTYPE;
  cancelled_at timestamptz;
BEGIN
  IF session_user <> 'iori_migration_broker' OR current_database() <> 'application'
     OR requested_decision IS NULL OR requested_job IS NULL OR requested_pod IS NULL
     OR requested_job = requested_pod OR requested_login IS NULL OR requested_login !~ '^iori_migrate_[0-9a-f]{32}$'
     OR requested_plan IS NULL OR requested_plan !~ '^sha256:[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid CNPG migration caller or lease' USING ERRCODE = '42501';
  END IF;
  LOCK TABLE iori_migration.leases IN SHARE ROW EXCLUSIVE MODE;
  SELECT * INTO lease FROM iori_migration.leases WHERE decision_id = requested_decision;
  IF NOT FOUND THEN
    IF EXISTS (SELECT FROM iori_migration.leases WHERE login_name::text = requested_login)
       OR EXISTS (SELECT FROM pg_roles WHERE rolname::text = requested_login) THEN
      RAISE EXCEPTION 'CNPG migration login belongs to another attempt' USING ERRCODE = '42501';
    END IF;
    -- Retirement may race the first dispatch or follow a lost response.
    -- Consume the decision even when no login has been issued yet.
    cancelled_at := clock_timestamp();
    INSERT INTO iori_migration.leases(decision_id, login_name, login_oid, plan_digest, job_uid, pod_uid,
                                      credential_digest, expires_at, disabled_at, retired_at)
      VALUES (requested_decision, requested_login, 0, requested_plan, requested_job, requested_pod,
              ''::bytea, cancelled_at, cancelled_at, cancelled_at);
    RETURN 0;
  END IF;
  IF lease.login_name::text <> requested_login OR lease.plan_digest <> requested_plan
     OR lease.job_uid <> requested_job OR lease.pod_uid <> requested_pod THEN
    RAISE EXCEPTION 'unknown CNPG migration lease' USING ERRCODE = '42501';
  END IF;
  IF lease.retired_at IS NOT NULL THEN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = lease.login_name) THEN
      RAISE EXCEPTION 'retired CNPG migration login was replaced' USING ERRCODE = '42501';
    END IF;
    RETURN lease.login_oid;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE oid = lease.login_oid AND rolname = lease.login_name) THEN
    RAISE EXCEPTION 'CNPG migration login identity changed' USING ERRCODE = '42501';
  END IF;
  EXECUTE format('ALTER ROLE %I NOLOGIN PASSWORD NULL', lease.login_name);
  EXECUTE format('REVOKE iori_schema_migrator FROM %I', lease.login_name);
  EXECUTE format('REVOKE CONNECT ON DATABASE application FROM %I', lease.login_name);
  UPDATE iori_migration.leases SET disabled_at = coalesce(disabled_at, clock_timestamp())
    WHERE decision_id = requested_decision;
  RETURN lease.login_oid;
END;
$disable$;

CREATE FUNCTION iori_migration.drain(
  requested_decision uuid, requested_login text, requested_plan text, requested_job uuid, requested_pod uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $drain$
DECLARE
  lease iori_migration.leases%ROWTYPE;
  active_pid integer;
BEGIN
  IF session_user <> 'iori_migration_broker' OR current_database() <> 'application' THEN
    RAISE EXCEPTION 'invalid CNPG migration caller' USING ERRCODE = '42501';
  END IF;
  LOCK TABLE iori_migration.leases IN SHARE ROW EXCLUSIVE MODE;
  SELECT * INTO lease FROM iori_migration.leases
    WHERE decision_id = requested_decision AND login_name::text = requested_login AND plan_digest = requested_plan
      AND job_uid = requested_job AND pod_uid = requested_pod;
  IF NOT FOUND OR lease.disabled_at IS NULL THEN
    RAISE EXCEPTION 'CNPG migration lease must be disabled before drain' USING ERRCODE = '42501';
  END IF;
  IF lease.retired_at IS NOT NULL THEN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = lease.login_name) THEN
      RAISE EXCEPTION 'retired CNPG migration login was replaced' USING ERRCODE = '42501';
    END IF;
    RETURN true;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE oid = lease.login_oid AND rolname = lease.login_name AND NOT rolcanlogin)
     OR EXISTS (SELECT FROM pg_auth_members WHERE member = lease.login_oid) THEN
    RAISE EXCEPTION 'CNPG migration login is no longer disabled' USING ERRCODE = '42501';
  END IF;
  -- An authorized session may already have SET ROLE. usesysid identifies the
  -- authenticated login, independently of the current execution role.
  FOR active_pid IN SELECT pid FROM pg_stat_activity WHERE usesysid = lease.login_oid LOOP
    PERFORM pg_terminate_backend(active_pid, 1000);
  END LOOP;
  PERFORM pg_stat_clear_snapshot();
  IF EXISTS (SELECT FROM pg_stat_activity WHERE usesysid = lease.login_oid) THEN
    RETURN false;
  END IF;
  EXECUTE format('DROP ROLE %I', lease.login_name);
  UPDATE iori_migration.leases SET retired_at = clock_timestamp() WHERE decision_id = requested_decision;
  RETURN true;
END;
$drain$;

REVOKE ALL ON FUNCTION iori_migration.issue(uuid, text, text, uuid, uuid, timestamptz, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_migration.disable(uuid, text, text, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION iori_migration.drain(uuid, text, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iori_migration.issue(uuid, text, text, uuid, uuid, timestamptz, text) TO iori_migration_broker;
GRANT EXECUTE ON FUNCTION iori_migration.disable(uuid, text, text, uuid, uuid) TO iori_migration_broker;
GRANT EXECUTE ON FUNCTION iori_migration.drain(uuid, text, text, uuid, uuid) TO iori_migration_broker;

COMMIT;
