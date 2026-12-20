-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0

CREATE ROLE kaname_publication_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT CONNECT ON DATABASE kaname TO kaname_publication_reader;
REVOKE TEMPORARY ON DATABASE kaname FROM PUBLIC;

CREATE FUNCTION public.kaname_installation_database_identity()
RETURNS TABLE(system_identifier text, database_oid text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT control.system_identifier::text, db.oid::text
    FROM pg_catalog.pg_control_system() control
    CROSS JOIN pg_catalog.pg_database db
    WHERE db.datname=current_database() AND db.datname='kaname'
      AND pg_get_userbyid(db.datdba)='kaname_migrator'
      AND session_user='kaname_publication_reader' AND NOT pg_is_in_recovery()
      AND EXISTS (SELECT FROM pg_catalog.pg_stat_ssl
                  WHERE pid=pg_backend_pid() AND ssl AND client_dn IS NOT NULL)
$$;

REVOKE ALL ON FUNCTION public.kaname_installation_database_identity() FROM PUBLIC;
-- The migrator owns the narrowly scoped receipt function that calls this
-- function on the reader's already authenticated session.
GRANT EXECUTE ON FUNCTION public.kaname_installation_database_identity()
    TO kaname_publication_reader, kaname_migrator;
