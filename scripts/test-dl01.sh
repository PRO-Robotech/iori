#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [test pattern]" >&2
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

scratch=$(mktemp -d /tmp/iori-dl01.XXXXXXXX)
cleanup() {
    if [[ -f $scratch/data/postmaster.pid ]]; then
        "$pg_bindir/pg_ctl" -D "$scratch/data" -m immediate -w stop >/dev/null
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

"$pg_bindir/initdb" -D "$scratch/data" -U iori_dl01_admin --locale=C --encoding=UTF8 \
    --auth-local=trust --auth-host=reject --no-instructions >/dev/null
if ! "$pg_bindir/pg_ctl" -D "$scratch/data" -l "$scratch/postgres.log" -w -t 20 \
    -o "-p 5432 -c listen_addresses= -c unix_socket_directories=$scratch -c unix_socket_permissions=0700 -c cluster_name=iori-dl01" \
    start >/dev/null; then
    cat "$scratch/postgres.log" >&2
    exit 1
fi

cd "$repo"
export GOWORK=off
(
    umask 077
    printf 'host=%s user=iori_dl01_admin dbname=postgres\n' "$scratch" > "$scratch/migration.dsn"
)
go run -mod=readonly ./cmd/iori-migrate --dsn-file "$scratch/migration.dsn"
IORI_DL01_SOCKET="$scratch" go test -mod=readonly -count=1 -v ./internal/apihttp ./internal/apiruntime ./internal/store ./internal/workloadreadback ./internal/workloadplans ./internal/workloadfence ./internal/jobledger -run "$pattern"
