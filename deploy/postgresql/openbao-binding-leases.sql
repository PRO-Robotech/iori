-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
DO $groups$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_roles
        WHERE rolname IN ('iori_openbao_lease_signer', 'iori_openbao_lease_manager')
        AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)) <> 2 THEN
        RAISE EXCEPTION 'restricted OpenBao lease roles must exist before installation';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_namespace
        WHERE nspname = 'iori_openbao_lease' AND nspowner = current_user::regrole) THEN
        RAISE EXCEPTION 'the OpenBao lease installer must own the dedicated schema';
    END IF;
END
$groups$;

REVOKE ALL ON SCHEMA iori_openbao_lease FROM PUBLIC;

CREATE TABLE iori_openbao_lease.generations (
    id uuid PRIMARY KEY,
    signer_oid oid NOT NULL,
    signer_name name NOT NULL,
    -- A dynamic generation is sealed to one Environment and mount incarnation.
    provider_scope bytea CHECK (octet_length(provider_scope) = 32),
    phase text NOT NULL CHECK (phase IN ('active', 'draining', 'retired')),
    reserved_until timestamptz
);

CREATE TABLE iori_openbao_lease.bindings (
    generation uuid NOT NULL REFERENCES iori_openbao_lease.generations (id),
    enrollment bytea NOT NULL CHECK (octet_length(enrollment) = 32),
    role_identity bytea NOT NULL UNIQUE CHECK (octet_length(role_identity) = 32),
    policy_identity bytea NOT NULL UNIQUE CHECK (octet_length(policy_identity) = 32),
    data_lookup bytea UNIQUE CHECK (octet_length(data_lookup) = 32),
    data_publication bytea CHECK (octet_length(data_publication) = 32),
    metadata_enrollment bytea UNIQUE CHECK (metadata_enrollment IS NULL
        OR (octet_length(metadata_enrollment) = 32 AND data_lookup IS NOT NULL)),
    data_pin bytea CHECK (octet_length(data_pin) BETWEEN 1 AND 65536),
    data_policy_expiry timestamptz,
    CHECK ((data_lookup IS NULL AND data_publication IS NULL AND data_pin IS NULL AND data_policy_expiry IS NULL)
        OR (data_lookup IS NOT NULL AND data_publication IS NOT NULL AND data_pin IS NOT NULL)),
    PRIMARY KEY (generation, enrollment)
);
REVOKE ALL ON ALL TABLES IN SCHEMA iori_openbao_lease FROM PUBLIC;

-- Each role and ACL name is retired permanently. This prevents an installer
-- from using a new generation to change an active or formerly leased name.
CREATE FUNCTION iori_openbao_lease.activate(
    requested_generation uuid, signer name, enrollments bytea[], roles bytea[], policies bytea[]
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    login_oid oid;
    installed iori_openbao_lease.generations%ROWTYPE;
    binding record;
BEGIN
    IF requested_generation IS NULL OR NOT (cardinality(enrollments) BETWEEN 1 AND 128)
        OR enrollments IS NULL OR roles IS NULL OR policies IS NULL
        OR cardinality(enrollments) <> cardinality(roles) OR cardinality(enrollments) <> cardinality(policies)
        OR array_ndims(enrollments) <> 1 OR array_ndims(roles) <> 1 OR array_ndims(policies) <> 1 THEN
        RETURN false;
    END IF;
    SELECT oid INTO login_oid FROM pg_catalog.pg_roles
        WHERE rolname = signer AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
        AND pg_has_role(oid, 'iori_openbao_lease_signer', 'USAGE')
        AND NOT pg_has_role(oid, 'iori_openbao_lease_manager', 'MEMBER');
    IF NOT FOUND OR EXISTS (SELECT FROM unnest(enrollments, roles, policies) AS b(enrollment, role_identity, policy_identity)
        WHERE b.enrollment IS NULL OR octet_length(b.enrollment) <> 32
           OR b.role_identity IS NULL OR octet_length(b.role_identity) <> 32
           OR b.policy_identity IS NULL OR octet_length(b.policy_identity) <> 32)
        OR (SELECT count(DISTINCT hash) FROM unnest(enrollments) AS a(hash)) <> cardinality(enrollments) THEN
        RETURN false;
    END IF;
    INSERT INTO iori_openbao_lease.generations (id, signer_oid, signer_name, phase)
        VALUES (requested_generation, login_oid, signer, 'active') ON CONFLICT (id) DO NOTHING;
    IF NOT FOUND THEN
        SELECT * INTO installed FROM iori_openbao_lease.generations g WHERE g.id = requested_generation FOR UPDATE;
        RETURN installed.phase = 'active' AND installed.provider_scope IS NULL
            AND installed.signer_oid = login_oid AND installed.signer_name = signer
            AND (SELECT count(*) FROM iori_openbao_lease.bindings b
                WHERE b.generation = requested_generation AND b.data_lookup IS NULL) = cardinality(enrollments)
            AND NOT EXISTS (
                SELECT input.enrollment, input.role_identity, input.policy_identity
                    FROM unnest(enrollments, roles, policies) AS input(enrollment, role_identity, policy_identity)
                EXCEPT
                SELECT b.enrollment, b.role_identity, b.policy_identity FROM iori_openbao_lease.bindings b
                    WHERE b.generation = requested_generation AND b.data_lookup IS NULL
            );
    END IF;
    FOR binding IN SELECT * FROM unnest(enrollments, roles, policies) AS b(enrollment, role_identity, policy_identity)
    LOOP
        INSERT INTO iori_openbao_lease.bindings (generation, enrollment, role_identity, policy_identity) VALUES
            (requested_generation, binding.enrollment, binding.role_identity, binding.policy_identity);
    END LOOP;
    RETURN true;
END
$$;

-- A data profile is installed only into its existing active lease generation.
-- This takes the same row lock used by reservation and drain. Native role
-- and policy names remain unique across metadata and data enrollments.
CREATE FUNCTION iori_openbao_lease.activate_data(
    requested_generation uuid, signer name, requested_lookup bytea, requested_publication bytea,
    requested_enrollment bytea, requested_role bytea, requested_policy bytea, pinned_data bytea, policy_expiry timestamptz
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF octet_length(requested_lookup) IS DISTINCT FROM 32 OR octet_length(requested_publication) IS DISTINCT FROM 32
        OR octet_length(requested_enrollment) IS DISTINCT FROM 32 OR octet_length(requested_role) IS DISTINCT FROM 32
        OR octet_length(requested_policy) IS DISTINCT FROM 32 OR pinned_data IS NULL
        OR octet_length(pinned_data) NOT BETWEEN 1 AND 65536 THEN
        RETURN false;
    END IF;
    PERFORM 1 FROM iori_openbao_lease.generations g
        WHERE g.id = requested_generation AND g.phase = 'active' AND g.signer_name = signer AND g.provider_scope IS NULL
        AND g.signer_oid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = signer AND rolcanlogin
            AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
            AND pg_has_role(oid, 'iori_openbao_lease_signer', 'USAGE')
            AND NOT pg_has_role(oid, 'iori_openbao_lease_manager', 'MEMBER'))
        FOR UPDATE;
    IF NOT FOUND OR (policy_expiry IS NOT NULL AND (NOT isfinite(policy_expiry) OR policy_expiry <= clock_timestamp())) THEN
        RETURN false;
    END IF;
    INSERT INTO iori_openbao_lease.bindings (generation, enrollment, role_identity, policy_identity,
        data_lookup, data_publication, data_pin, data_policy_expiry)
        VALUES (requested_generation, requested_enrollment, requested_role, requested_policy,
            requested_lookup, requested_publication, pinned_data, policy_expiry)
        ON CONFLICT DO NOTHING;
    IF FOUND THEN
        RETURN true;
    END IF;
    RETURN EXISTS (SELECT FROM iori_openbao_lease.bindings b WHERE b.generation = requested_generation
        AND b.enrollment = requested_enrollment AND b.role_identity = requested_role AND b.policy_identity = requested_policy
        AND b.data_lookup = requested_lookup AND b.data_publication = requested_publication AND b.data_pin = pinned_data
        AND b.data_policy_expiry IS NOT DISTINCT FROM policy_expiry);
END
$$;

-- Each new published order adds two immutable, disjoint names. A retry must
-- reproduce both rows exactly. No signature can see just half of the pair.
-- The lock shared with drain and reserve serializes assignment and retirement.
CREATE FUNCTION iori_openbao_lease.activate_publication(
    requested_generation uuid, signer name, requested_scope bytea,
    metadata_digest bytea, metadata_role bytea, metadata_policy bytea,
    requested_lookup bytea, requested_publication bytea, requested_enrollment bytea,
    requested_role bytea, requested_policy bytea, pinned_data bytea, policy_expiry timestamptz
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    login_oid oid;
BEGIN
    IF requested_generation IS NULL OR pinned_data IS NULL OR octet_length(pinned_data) NOT BETWEEN 1 AND 65536
        OR EXISTS (SELECT FROM unnest(ARRAY[requested_scope, metadata_digest, metadata_role, metadata_policy,
            requested_lookup, requested_publication, requested_enrollment, requested_role, requested_policy]) AS a(digest)
            WHERE octet_length(a.digest) IS DISTINCT FROM 32)
        OR metadata_digest = requested_enrollment OR metadata_role = requested_role OR metadata_policy = requested_policy
        OR (policy_expiry IS NOT NULL AND (NOT isfinite(policy_expiry) OR policy_expiry <= clock_timestamp())) THEN
        RETURN false;
    END IF;
    SELECT oid INTO login_oid FROM pg_catalog.pg_roles
        WHERE rolname = signer AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
        AND pg_has_role(oid, 'iori_openbao_lease_signer', 'USAGE')
        AND NOT pg_has_role(oid, 'iori_openbao_lease_manager', 'MEMBER');
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    INSERT INTO iori_openbao_lease.generations (id, signer_oid, signer_name, provider_scope, phase)
        VALUES (requested_generation, login_oid, signer, requested_scope, 'active') ON CONFLICT (id) DO NOTHING;
    PERFORM 1 FROM iori_openbao_lease.generations g
        WHERE g.id = requested_generation AND g.phase = 'active' AND g.signer_name = signer
          AND g.signer_oid = login_oid AND g.provider_scope = requested_scope FOR UPDATE;
    IF NOT FOUND OR (policy_expiry IS NOT NULL AND policy_expiry <= clock_timestamp()) THEN
        -- Undo the tentative generation as well as the pair when expiry
        -- crossed the lock wait. The caller must never see a partial claim.
        RAISE EXCEPTION USING ERRCODE = 'P0901', MESSAGE = 'publication no longer current';
    END IF;
    IF EXISTS (SELECT FROM iori_openbao_lease.bindings d
        JOIN iori_openbao_lease.bindings m ON m.generation = d.generation AND m.enrollment = d.metadata_enrollment
        WHERE d.generation = requested_generation AND d.data_lookup = requested_lookup AND d.data_publication = requested_publication
          AND d.enrollment = requested_enrollment AND d.role_identity = requested_role AND d.policy_identity = requested_policy
          AND d.data_pin = pinned_data AND d.data_policy_expiry IS NOT DISTINCT FROM policy_expiry
          AND m.data_lookup IS NULL AND m.enrollment = metadata_digest AND m.role_identity = metadata_role
          AND m.policy_identity = metadata_policy) THEN
        RETURN true;
    END IF;
    INSERT INTO iori_openbao_lease.bindings (generation, enrollment, role_identity, policy_identity,
        data_lookup, data_publication, metadata_enrollment, data_pin, data_policy_expiry)
    VALUES
        (requested_generation, metadata_digest, metadata_role, metadata_policy, NULL, NULL, NULL, NULL, NULL),
        (requested_generation, requested_enrollment, requested_role, requested_policy,
            requested_lookup, requested_publication, metadata_digest, pinned_data, policy_expiry);
    RETURN true;
EXCEPTION WHEN unique_violation OR SQLSTATE 'P0901' THEN
    -- Roll back new rows before returning an authenticated denial.
    RETURN false;
END
$$;

CREATE FUNCTION iori_openbao_lease.read_data(requested_generation uuid, requested_lookup bytea)
RETURNS TABLE (encoded_pin bytea, pin_digest bytea)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT b.data_pin, b.enrollment FROM iori_openbao_lease.bindings b
        JOIN iori_openbao_lease.generations g ON g.id = b.generation
        WHERE g.id = requested_generation AND g.phase = 'active' AND g.signer_name = session_user
        AND g.signer_oid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user AND rolcanlogin)
        AND b.data_lookup = requested_lookup AND (b.data_policy_expiry IS NULL OR b.data_policy_expiry > clock_timestamp())
$$;

-- The row lock serializes this reservation with the transition to draining.
-- The signer must confirm WAL for the commit before returning a signature.
CREATE FUNCTION iori_openbao_lease.reserve(requested_generation uuid, requested_enrollment bytea, seconds integer, policy_expiry timestamptz)
RETURNS TABLE (issued_at timestamptz, valid_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF seconds IS NULL OR seconds NOT BETWEEN 1 AND 30 OR octet_length(requested_enrollment) IS DISTINCT FROM 32 THEN
        RETURN;
    END IF;
    PERFORM 1 FROM iori_openbao_lease.generations g
        WHERE g.id = requested_generation AND g.phase = 'active' AND g.signer_name = session_user
        AND g.signer_oid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user)
        AND EXISTS (SELECT FROM iori_openbao_lease.bindings b WHERE b.generation = g.id
            AND b.enrollment = requested_enrollment AND b.data_lookup IS NULL)
        FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    issued_at := clock_timestamp();
    valid_until := least(issued_at + make_interval(secs => seconds), policy_expiry);
    IF valid_until <= issued_at THEN
        RETURN;
    END IF;
    UPDATE iori_openbao_lease.generations g
        SET reserved_until = greatest(g.reserved_until, valid_until)
        WHERE g.id = requested_generation;
    RETURN NEXT;
END
$$;

-- Use the expiry sealed at activation and the common generation watermark.
CREATE FUNCTION iori_openbao_lease.reserve_data(
    requested_generation uuid, requested_lookup bytea, requested_enrollment bytea, seconds integer
) RETURNS TABLE (issued_at timestamptz, valid_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    policy_expiry timestamptz;
BEGIN
    IF seconds IS NULL OR seconds NOT BETWEEN 1 AND 30 OR octet_length(requested_lookup) IS DISTINCT FROM 32
        OR octet_length(requested_enrollment) IS DISTINCT FROM 32 THEN
        RETURN;
    END IF;
    SELECT b.data_policy_expiry INTO policy_expiry FROM iori_openbao_lease.generations g
        JOIN iori_openbao_lease.bindings b ON b.generation = g.id
        WHERE g.id = requested_generation AND g.phase = 'active' AND g.signer_name = session_user
        AND g.signer_oid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user AND rolcanlogin)
        AND b.data_lookup = requested_lookup AND b.enrollment = requested_enrollment
        FOR UPDATE OF g;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    issued_at := clock_timestamp();
    valid_until := least(issued_at + make_interval(secs => seconds), policy_expiry);
    IF valid_until <= issued_at THEN
        RETURN;
    END IF;
    UPDATE iori_openbao_lease.generations g
        SET reserved_until = greatest(g.reserved_until, valid_until)
        WHERE g.id = requested_generation;
    RETURN NEXT;
END
$$;

CREATE FUNCTION iori_openbao_lease.drain(requested_generation uuid) RETURNS timestamptz
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE iori_openbao_lease.generations g SET phase = CASE WHEN g.phase = 'active' THEN 'draining' ELSE g.phase END,
        reserved_until = coalesce(g.reserved_until, clock_timestamp())
        WHERE g.id = requested_generation
        RETURNING g.reserved_until
$$;

CREATE FUNCTION iori_openbao_lease.retire(requested_generation uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH finished AS (
        UPDATE iori_openbao_lease.generations g SET phase = 'retired'
            WHERE g.id = requested_generation AND (g.phase = 'retired'
                OR (g.phase = 'draining' AND g.reserved_until <= clock_timestamp()))
            RETURNING g.id
    ) SELECT EXISTS (SELECT FROM finished)
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA iori_openbao_lease FROM PUBLIC;
GRANT USAGE ON SCHEMA iori_openbao_lease TO iori_openbao_lease_signer, iori_openbao_lease_manager;
GRANT EXECUTE ON FUNCTION iori_openbao_lease.reserve(uuid, bytea, integer, timestamptz),
    iori_openbao_lease.read_data(uuid, bytea), iori_openbao_lease.reserve_data(uuid, bytea, bytea, integer) TO iori_openbao_lease_signer;
GRANT EXECUTE ON FUNCTION iori_openbao_lease.activate(uuid, name, bytea[], bytea[], bytea[]),
    iori_openbao_lease.activate_data(uuid, name, bytea, bytea, bytea, bytea, bytea, bytea, timestamptz),
    iori_openbao_lease.activate_publication(uuid, name, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, timestamptz),
    iori_openbao_lease.drain(uuid), iori_openbao_lease.retire(uuid) TO iori_openbao_lease_manager;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_openbao_lease_signer, iori_openbao_lease_manager;
COMMIT;
