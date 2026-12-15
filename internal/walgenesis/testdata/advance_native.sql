-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: Apache-2.0
-- Call the installed SQL as the actual certificate-authenticated consumer.
BEGIN;
SET LOCAL synchronous_commit = :'commit_mode';
SELECT iori_wal_genesis.advance_intake(
    i.admission_uid, i.installation_id, :'nonce', i.system_identifier, i.database_oid, i.timeline,
    :'node', :'server_addr', :'sync_names', :'slot', :'standby_app', :'client_addr',
    :'replication_role', :'client_dn', :'issuer_dn', :'client_serial', :'sender_pid'::integer,
    :'sender_start'::timestamptz, :'receipt', :'begin_publication'::boolean
)
FROM iori_wal_genesis.read_intake() AS i;
COMMIT;
