#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
# Two disposable physical PostgreSQL 18 nodes on loopback. Run in the heavy slot.
# Installs the production SQL and uses native WAL sender and receiver observations.
# The single-server consume_receipt.sql remains a separate deterministic fixture.
set -euo pipefail
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }

[[ $# == 0 ]] || fail "Usage: PG_BINDIR=<server bin> PG_CLIENT_BINDIR=<client bin> $0"
[[ $EUID != 0 ]] || fail 'Run the fixture as an unprivileged OS user.'
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
pg_bindir=${PG_BINDIR:-/usr/lib/postgresql/18/bin}
client_bindir=${PG_CLIENT_BINDIR:-/usr/lib/postgresql/18/bin}
[[ $("$pg_bindir/postgres" --version) == 'postgres (PostgreSQL) 18.'* ]] || fail 'PostgreSQL 18 server is required.'
[[ $("$client_bindir/pg_basebackup" --version) == 'pg_basebackup (PostgreSQL) 18.'* ]] || fail 'PostgreSQL 18 pg_basebackup is required.'
[[ $("$client_bindir/psql" --version) == 'psql (PostgreSQL) 18.'* ]] || fail 'PostgreSQL 18 psql is required.'

scratch=$(mktemp -d /tmp/iori-wal-pg18.XXXXXXXX)
pg_ctl=$pg_bindir/pg_ctl
writer_pid=
cleanup() {
    local result=$? node file
    if [[ -n $writer_pid ]]; then
        kill "$writer_pid" 2>/dev/null || true
        wait "$writer_pid" 2>/dev/null || true
    fi
    for node in standby primary; do
        if [[ -f $scratch/$node/postmaster.pid ]]; then
            "$pg_ctl" -s -D "$scratch/$node" -m immediate -w -t 10 stop || result=1
        fi
    done
    if (( result != 0 )); then
        for file in "$scratch"/*.log; do
            if [[ -f $file ]]; then
                printf '\n--- %s ---\n' "${file##*/}" >&2
                tail -n 30 -- "$file" >&2
            fi
        done
    fi
    if [[ -f $scratch/primary/postmaster.pid || -f $scratch/standby/postmaster.pid ]]; then
        printf 'Fixture data retained at %s while the server is running\n' "$scratch" >&2
    else
        rm -rf -- "$scratch"
    fi
    exit "$result"
}
trap cleanup EXIT

primary_ip=127.0.0.1
standby_ip=127.0.0.2
ports=$(python3 - "$primary_ip" "$standby_ip" <<'PY'
import socket
import sys

with socket.socket() as primary, socket.socket() as standby:
    primary.bind((sys.argv[1], 0))
    standby.bind((sys.argv[2], 0))
    print(primary.getsockname()[1], standby.getsockname()[1])
PY
)
read -r primary_port standby_port <<<"$ports"
mkdir -- "$scratch/socket-primary" "$scratch/socket-standby"

observer=iori_wal_observer
consumer=iori_wal_genesis_consumer
replica=iori_native_replica
standby_app=iori_native_standby
slot=iori_native_slot
nonce=$(printf '1%.0s' {1..64})
wrong_nonce=$(printf '2%.0s' {1..64})
receipt=$(printf 'a%.0s' {1..64})
wrong_receipt=$(printf 'b%.0s' {1..64})

openssl req -x509 -newkey ed25519 -noenc -days 1 -subj /CN=iori-wal-native-ca \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout "$scratch/ca.key" -out "$scratch/ca.crt" >"$scratch/pki.log" 2>&1
issue_leaf() {
    local name=$1 usage=$2
    shift 2
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
        "extendedKeyUsage=$usage" "$@" >"$scratch/$name.ext"
    openssl req -new -newkey ed25519 -noenc -subj "/CN=$name" \
        -keyout "$scratch/$name.key" -out "$scratch/$name.csr" >>"$scratch/pki.log" 2>&1
    openssl x509 -req -in "$scratch/$name.csr" -CA "$scratch/ca.crt" -CAkey "$scratch/ca.key" \
        -CAcreateserial -days 1 -extfile "$scratch/$name.ext" -out "$scratch/$name.crt" >>"$scratch/pki.log" 2>&1
}
issue_leaf server serverAuth "subjectAltName=IP:$primary_ip,IP:$standby_ip"
issue_leaf "$replica" clientAuth
issue_leaf "$observer" clientAuth
issue_leaf "$consumer" clientAuth

"$pg_bindir/initdb" -D "$scratch/primary" -U postgres --locale=C --encoding=UTF8 \
    --auth-local=trust --auth-host=reject --no-instructions >"$scratch/initdb.log" 2>&1
cat >"$scratch/primary/pg_hba.conf" <<CONF
local    all          postgres              trust
hostssl  replication  $replica       127.0.0.0/8 cert
hostssl  iori         $observer,$consumer  127.0.0.0/8 cert
CONF
cat >>"$scratch/primary/postgresql.conf" <<CONF
ssl = on
ssl_cert_file = '$scratch/server.crt'
ssl_key_file = '$scratch/server.key'
ssl_ca_file = '$scratch/ca.crt'
wal_level = replica
max_wal_senders = 4
max_replication_slots = 1
hot_standby = on
fsync = on
full_page_writes = on
wal_receiver_status_interval = '1s'
CONF

start_node() {
    local node=$1 ip=$2 port=$3
    "$pg_ctl" -s -D "$scratch/$node" -l "$scratch/$node.log" -w -t 20 -o \
        "-p $port -c listen_addresses=$ip -c unix_socket_directories=$scratch/socket-$node -c unix_socket_permissions=0700 -c cluster_name=iori-native-$node" start
}

# Do not inherit libpq service routing or credentials from the invoking environment.
psql=(env -i LC_ALL=C PGCONNECT_TIMEOUT=3 'PGOPTIONS=-c statement_timeout=25000 -c timezone=UTC'
    "$client_bindir/psql" -X -w -qAt -v ON_ERROR_STOP=1)
admin() {
    local node=$1 port=$2 database=$3
    shift 3
    "${psql[@]}" --dbname="host=$scratch/socket-$node port=$port user=postgres dbname=$database sslmode=disable" "$@"
}
tls_conn() {
    local ip=$1 port=$2 login=$3
    printf 'host=%s port=%s user=%s sslmode=verify-full sslrootcert=%s/ca.crt sslcert=%s/%s.crt sslkey=%s/%s.key' \
        "$ip" "$port" "$login" "$scratch" "$scratch" "$login" "$scratch" "$login"
}
read_primary() { "${psql[@]}" --dbname="$primary_reader dbname=iori" "$@"; }
read_standby() { "${psql[@]}" --dbname="$standby_reader dbname=iori" "$@"; }

primary_reader=$(tls_conn "$primary_ip" "$primary_port" "$observer")
standby_reader=$(tls_conn "$standby_ip" "$standby_port" "$observer")
primary_consumer="$(tls_conn "$primary_ip" "$primary_port" "$consumer") dbname=iori"
replication="$(tls_conn "$primary_ip" "$primary_port" "$replica") application_name=$standby_app connect_timeout=3"

start_node primary "$primary_ip" "$primary_port"
admin primary "$primary_port" postgres -c "CREATE ROLE $replica LOGIN REPLICATION"
admin primary "$primary_port" postgres -c "CREATE ROLE $observer LOGIN NOINHERIT"
admin primary "$primary_port" postgres -c 'CREATE ROLE iori_migrate NOINHERIT'
admin primary "$primary_port" postgres -c 'CREATE DATABASE iori OWNER iori_migrate'
admin primary "$primary_port" iori -f "$repo/deploy/postgresql/wal-observation-functions.sql" >/dev/null
admin primary "$primary_port" iori -1 \
    -c "SET LOCAL iori_wal_genesis.installation_id='native-receipt';
        SET LOCAL iori_wal_genesis.admission_uid='495cdf39-eab0-4b32-857f-7373e82d10ae';
        SET LOCAL iori_wal_genesis.nonce='$nonce'" \
    -f "$repo/deploy/postgresql/wal-genesis.sql"

env -i LC_ALL=C "$client_bindir/pg_basebackup" --dbname="$replication" --no-password \
    --pgdata="$scratch/standby" --wal-method=stream --create-slot --slot="$slot" --write-recovery-conf
start_node standby "$standby_ip" "$standby_port"
admin primary "$primary_port" postgres -c "ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 ($standby_app)'"
admin primary "$primary_port" postgres -c 'SELECT pg_reload_conf()' >/dev/null

wait_for_value() {
    local expected=$1 label=$2 deadline=$((SECONDS + 15)) got
    shift 2
    while (( SECONDS < deadline )); do
        got=$("$@")
        if [[ $got == "$expected" ]]; then
            return 0
        fi
        sleep 0.15
    done
    fail "$label did not report '$expected'; last result: '${got:-}'"
}
wait_receiver() {
    wait_for_value t 'physical WAL receiver' read_standby -c \
        "SELECT recovery.source_host = '$primary_ip' AND recovery.source_port = $primary_port
             AND recovery.server_address = '$standby_ip' AND recovery.timeline = '00000001'
         FROM iori_wal_observation.cnpg_standby_stream('$slot') AS recovery"
}
wait_receiver
wait_for_value t 'synchronous TLS WAL sender' read_primary -c \
    "SELECT p.application_name = '$standby_app' AND p.replication_role = '$replica' AND NOT p.recovery
         AND p.server_address = '$primary_ip' AND p.fsync AND p.full_page_writes AND p.timeline = '00000001'
     FROM iori_wal_observation.cnpg_primary_stream('$slot') AS p"

stream=$(read_primary -c "SELECT node_name, server_address, synchronous_standby_names, application_name, client_address,
         replication_role, client_dn, issuer_dn, client_serial, pid, backend_start
     FROM iori_wal_observation.cnpg_primary_stream('$slot')")
IFS='|' read -r node server_addr sync_names application client_addr replication_role client_dn issuer_dn client_serial sender_pid sender_start <<<"$stream"
[[ $sender_pid =~ ^[0-9]+$ && -n $sender_start &&
    ( $client_dn == "CN=$replica" || $client_dn == "/CN=$replica" ) ]] || fail 'Invalid native sender identity.'
cas_args=(-v "node=$node" -v "server_addr=$server_addr" -v "sync_names=$sync_names" -v "slot=$slot" -v "standby_app=$application"
    -v "client_addr=$client_addr" -v "replication_role=$replication_role" -v "client_dn=$client_dn" -v "issuer_dn=$issuer_dn"
    -v "client_serial=$client_serial" -v "sender_pid=$sender_pid" -v "sender_start=$sender_start"
    -f "$repo/internal/walgenesis/testdata/advance_native.sql")
cas() {
    "${psql[@]}" --dbname="$primary_consumer" "${cas_args[@]}" "$@"
}

read_state() {
    "$1" -c 'SELECT intake_state, consume_receipt, publication_started, recovery, server_address FROM iori_wal_genesis.read_intake()'
}
expect() {
    local expected=$1 label=$2 got
    shift 2
    got=$("$@")
    [[ $got == "$expected" ]] || fail "$label expected '$expected'; got '$got'"
}
expect "unspent||f|f|$primary_ip" 'initial intake on primary' read_state read_primary
expect "unspent||f|t|$standby_ip" 'initial intake on standby' read_state read_standby
expect f 'observer cannot write intake' read_primary -c \
    "SELECT has_table_privilege(current_user, 'iori_wal_genesis.intake','INSERT,UPDATE,DELETE')
         OR has_function_privilege(current_user, 'iori_wal_genesis.advance_intake(text,text,text,text,bigint,text,text,text,text,text,text,text,text,text,text,text,integer,timestamptz,text,boolean)', 'EXECUTE')"
expect f 'weak commit rejected' cas -v commit_mode=on -v "nonce=$nonce" -v "receipt=$receipt" -v begin_publication=false
expect f 'wrong marker rejected' cas -v commit_mode=remote_apply -v "nonce=$wrong_nonce" -v "receipt=$receipt" -v begin_publication=false

pause_replay() {
    admin standby "$standby_port" postgres -c 'SELECT pg_wal_replay_pause()' >/dev/null
    wait_for_value paused 'physical WAL replay pause' admin standby "$standby_port" postgres -c 'SELECT pg_get_wal_replay_pause_state()'
}
resume_replay() {
    admin standby "$standby_port" postgres -c 'SELECT pg_wal_replay_resume()' >/dev/null
}
start_cas() {
    local name=$1 publish=$2
    (exec "${psql[@]}" --dbname="$primary_consumer application_name=$name" "${cas_args[@]}" \
        -v commit_mode=remote_apply -v "nonce=$nonce" -v "receipt=$receipt" -v "begin_publication=$publish") \
        >"$scratch/$name.out" 2>"$scratch/$name.log" &
    writer_pid=$!
}
wait_sync_commit() {
    wait_for_value t 'consumer COMMIT waiting for standby replay' admin primary "$primary_port" postgres -c \
        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE application_name = '$1'
            AND usename = '$consumer' AND state = 'active' AND wait_event = 'SyncRep'
            AND rtrim(query, ';' || chr(10) || chr(13) || ' ') = 'COMMIT')"
}

pause_replay
start_cas native_spend false
wait_sync_commit native_spend
expect "unspent||f|t|$standby_ip" 'standby intake before replay' read_state read_standby
expect t 'drop the committing connection before acknowledgment' admin primary "$primary_port" postgres -c \
    "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity
     WHERE application_name = 'native_spend' AND usename = '$consumer' AND wait_event = 'SyncRep'"
if wait "$writer_pid"; then
    fail 'The terminated consumer unexpectedly acknowledged COMMIT.'
fi
writer_pid=
expect "spent|$receipt|f|f|$primary_ip" 'primary retained the unacknowledged commitment' read_state read_primary
expect "unspent||f|t|$standby_ip" 'standby still has the previous intake during replay pause' read_state read_standby
commit_boundary=$(admin primary "$primary_port" postgres -c 'SELECT pg_current_wal_flush_lsn()')
expect t 'paused physical replay remains below the durable primary WAL boundary' admin standby "$standby_port" postgres -c \
    "SELECT pg_last_wal_replay_lsn() < '$commit_boundary'::pg_lsn"
resume_replay
wait_for_value t 'physical replay passed the durable primary WAL boundary' admin standby "$standby_port" postgres -c \
    "SELECT pg_last_wal_replay_lsn() >= '$commit_boundary'::pg_lsn"
wait_for_value "spent|$receipt|f|t|$standby_ip" 'fresh standby observer recovered the exact receipt' read_state read_standby
printf '%s\n' 'PASS native remote_apply reached SyncRep, lost its client response, and left a receipt on both physical nodes after replay'

expect f 'one-shot consume rejected' cas -v commit_mode=remote_apply -v "nonce=$nonce" -v "receipt=$receipt" -v begin_publication=false
expect f 'arm with a different receipt rejected' cas -v commit_mode=remote_apply -v "nonce=$nonce" -v "receipt=$wrong_receipt" -v begin_publication=true
expect f 'arm with a different sender rejected' cas -v commit_mode=remote_apply -v "nonce=$nonce" -v "receipt=$receipt" -v begin_publication=true -v sender_pid=0

pause_replay
start_cas native_arm true
wait_sync_commit native_arm
expect "spent|$receipt|f|t|$standby_ip" 'arm has not replayed yet' read_state read_standby
resume_replay
wait "$writer_pid"
writer_pid=
expect t 'arm committed' cat "$scratch/native_arm.out"
expect "spent|$receipt|t|t|$standby_ip" 'successful remote_apply is immediately readable on standby' read_state read_standby
expect f 'one-shot publication arm rejected' cas -v commit_mode=remote_apply -v "nonce=$nonce" -v "receipt=$receipt" -v begin_publication=true

"$pg_ctl" -s -D "$scratch/standby" -m fast -w -t 20 stop
start_node standby "$standby_ip" "$standby_port"
wait_receiver
expect "spent|$receipt|t|t|$standby_ip" 'receipt and one-shot arm persisted across standby restart' read_state read_standby
expect "spent|$receipt|t|f|$primary_ip" 'same receipt and arm persisted on primary' read_state read_primary
printf '%s\n' 'PASS native protected arm rejected replay, and independent observer recovered receipt and arm after standby restart'
