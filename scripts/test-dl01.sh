#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [test pattern | --controller-startup | --database-orders]" >&2
    exit 2
fi
if [[ -n ${IORI_API_TEST_BINARY:-} && $# -ne 0 ]]; then
    echo 'Run the installed API check without a DL01 test pattern.' >&2
    exit 2
fi
pattern=${1:-^TestDL01$}

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
pg_bindir=${PG_BINDIR:-/usr/lib/postgresql/18/bin}
for program in initdb pg_ctl postgres; do
    if [[ ! -x $pg_bindir/$program ]]; then
        echo "PostgreSQL 18 server binaries are required. Set PG_BINDIR to their directory." >&2
        exit 1
    fi
done
if [[ $pattern == --database-orders ]]; then
    pg_bindir=$(cd -- "$pg_bindir" && pwd)
    pg_client_bindir=${PG_CLIENT_BINDIR:-$pg_bindir}
    if [[ ! -x $pg_client_bindir/pg_basebackup ]]; then
        echo 'PostgreSQL 18 pg_basebackup is required. Set PG_CLIENT_BINDIR to its directory.' >&2
        exit 1
    fi
    pg_client_bindir=$(cd -- "$pg_client_bindir" && pwd)
fi

scratch=$(mktemp -d -- "${TMPDIR:-/tmp}/iori-dl01.XXXXXXXX")
cleanup() {
    if [[ -f $scratch/data/postmaster.pid ]]; then
        "$pg_bindir/pg_ctl" -D "$scratch/data" -m immediate -w stop >/dev/null
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

"$pg_bindir/initdb" -D "$scratch/data" -U iori_dl01_admin --locale=C --encoding=UTF8 \
    --auth-local=trust --auth-host=reject --no-instructions >/dev/null
port=5432
listen_addresses=
if [[ -n ${IORI_API_TEST_BINARY:-} || $pattern == --controller-startup || $pattern == --database-orders ]]; then
    if [[ -n ${IORI_API_TEST_BINARY:-} && ( $IORI_API_TEST_BINARY != /* || ! -x $IORI_API_TEST_BINARY ) ]]; then
        echo 'IORI_API_TEST_BINARY requires an absolute path to an executable iori-api.' >&2
        exit 1
    fi
    port=$(python3 -c 'import socket; sock = socket.socket(); sock.bind(("127.0.0.1", 0)); print(sock.getsockname()[1])')
    listen_addresses=127.0.0.1
fi
if [[ $pattern == --database-orders ]]; then
    # A disposable CA inside the private fixture exercises PostgreSQL cert auth.
    # The SQL installer and replication tests still use the private Unix socket.
    (
        umask 077
        cd "$scratch"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
            -subj /CN=iori-dl01-test-ca -addext 'basicConstraints=critical,CA:TRUE' \
            -addext 'keyUsage=critical,keyCertSign' -keyout ca.key -out ca.crt 2>/dev/null
        for name in server iori_db_order_scope_registrar iori_scope_writer_first iori_scope_reader_first qualification writer; do
            cn=$name
            if [[ $name == server ]]; then
                printf '%s\n' 'extendedKeyUsage=serverAuth' 'subjectAltName=IP:127.0.0.1' > ext
            else
                [[ $name != qualification ]] || cn=iori_database_qualification
                [[ $name != writer ]] || cn=iori_controller
                printf '%s\n' 'extendedKeyUsage=clientAuth' > ext
            fi
            openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
                -subj "/CN=$cn" -keyout "$name.key" -out "$name.csr" 2>/dev/null
            openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
                -days 1 -extfile ext -out "$name.crt" 2>/dev/null
        done
    )
    cat > "$scratch/data/pg_hba.conf" <<'HBA'
local all all trust
local replication iori_dl01_admin trust
hostssl iori_scope_enrollment_test iori_db_order_scope_registrar,iori_scope_writer_first,iori_scope_reader_first 127.0.0.1/32 cert
hostssl iori_scope_enrollment_test +iori_db_order_qualification 127.0.0.1/32 cert map=iori_database_qualification
HBA
    echo 'iori_database_qualification iori_database_qualification /^iori_dbo_q_[0-9a-f]{48}$' > "$scratch/data/pg_ident.conf"
    cat >> "$scratch/data/postgresql.conf" <<CONF
ssl = on
ssl_ca_file = '$scratch/ca.crt'
ssl_cert_file = '$scratch/server.crt'
ssl_key_file = '$scratch/server.key'
CONF
elif [[ -n ${IORI_API_TEST_BINARY:-} || $pattern == --controller-startup ]]; then
    (umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=iori-api-test \
        -addext 'subjectAltName=IP:127.0.0.1' -keyout "$scratch/server.key" -out "$scratch/server.crt" 2>/dev/null)
    login='hostssl postgres iori_api_binary_login 127.0.0.1/32 trust'
    if [[ $pattern == --controller-startup ]]; then
        login='hostssl iori iori_workload_plan 127.0.0.1/32 trust'
    fi
    printf '%s\n' 'local all all trust' "$login" > "$scratch/data/pg_hba.conf"
    cat >> "$scratch/data/postgresql.conf" <<CONF
ssl = on
ssl_cert_file = '$scratch/server.crt'
ssl_key_file = '$scratch/server.key'
CONF
fi
if ! "$pg_bindir/pg_ctl" -D "$scratch/data" -l "$scratch/postgres.log" -w -t 20 \
    -o "-p $port -c listen_addresses=$listen_addresses -c unix_socket_directories=$scratch -c unix_socket_permissions=0700 -c cluster_name=iori-dl01" \
    start >/dev/null; then
    cat "$scratch/postgres.log" >&2
    exit 1
fi

cd "$repo"
export GOWORK=off
if [[ $pattern == --database-orders ]]; then
    # These packages share fixed PostgreSQL roles. The tests install their own schemas.
    database_order_tests='^Test(.*Postgres|DatabaseOrderMetadataReadinessRequiresWALConfirmation'
    database_order_tests+='|RegisteredDatabaseOfferRequiresConfirmedPostgresReadiness'
    database_order_tests+='|OpenBao(BindingLeaseRequiresPublishedFenceAndWAL|DatabaseDataLeaseRequiresExactPublicationAndWAL'
    database_order_tests+='|PublicationPairsFollowRegisteredOrders|PublicationExpiredUnderLockRollsBackGeneration))$'
    IORI_DL01_SOCKET="$scratch" PGPORT="$port" IORI_SCOPE_ENROLLMENT_TLS_DIR="$scratch" IORI_SCOPE_QUALIFICATION_TLS_DIR="$scratch" \
        IORI_SCOPE_PROVIDER_RESTART_BINDIR="$pg_bindir" PG_CLIENT_BINDIR="$pg_client_bindir" \
        go test -mod=readonly -count=1 -p=1 -parallel=1 -v ./internal/dborderbridge ./internal/dborderowner \
        -run "$database_order_tests"
    exit
fi
if [[ $pattern == --controller-startup ]]; then
    IORI_DL01_SOCKET="$scratch" IORI_EFFECT_OWNER_PG_CA="$scratch/server.crt" IORI_EFFECT_OWNER_PG_PORT="$port" \
        go test -mod=readonly -count=1 -v ./internal/apiconfig -run '^TestAssignmentControllerStartsWithLocalPlanPostgres$'
    exit
fi
(
    umask 077
    printf 'host=%s port=%s user=iori_dl01_admin dbname=postgres\n' "$scratch" "$port" > "$scratch/migration.dsn"
)
if [[ -n ${IORI_API_TEST_BINARY:-} ]]; then
    "$IORI_API_TEST_BINARY" migrate --dsn-file "$scratch/migration.dsn"
    IORI_DL01_SOCKET="$scratch" IORI_EFFECT_OWNER_PG_CA="$scratch/server.crt" IORI_EFFECT_OWNER_PG_PORT="$port" \
        go test -mod=readonly -count=1 -v ./internal/apiconfig -run '^TestInstalledAPIBinary$'
    exit
fi
go run -mod=readonly ./cmd/iori-api migrate --dsn-file "$scratch/migration.dsn"
# store and dbordereffect exercise the same fixed iori_api principal.
IORI_DL01_SOCKET="$scratch" go test -mod=readonly -count=1 -p=1 -v ./internal/apihttp ./internal/apiruntime ./internal/store ./internal/workloadreadback ./internal/workloadplans ./internal/workloadfence ./internal/jobledger ./internal/jobissuance ./internal/dbordereffect ./internal/placementseal ./internal/routeledger ./internal/vaultgrant ./internal/vaultprojection -run "$pattern"
