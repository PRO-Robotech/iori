-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0
-- Run with psql -v wal_observer=<login> -f wal-observation.sql.

\set ON_ERROR_STOP on
SELECT pg_catalog.set_config('iori_wal_observation.reader', :'wal_observer', false);
\ir wal-observation-functions.sql
RESET iori_wal_observation.reader;
