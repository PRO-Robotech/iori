#!/bin/sh
set -eu

case "$1" in
prepare)
    # Only the Deployment init container runs migrations. This Job waits for its
    # last migration and for the two LOGIN roles provisioned by CNPG.
    version=$(cat /owner/migration-version)
    attempt=0
    while :; do
        result=$(psql -XAtq -v ON_ERROR_STOP=1 2>/dev/null <<'SQL'
SET search_path = kaname, public;
SELECT (SELECT coalesce(max(version_id), 0) FROM goose_db_version WHERE is_applied) || ',' ||
       (SELECT count(*) FROM pg_catalog.pg_roles WHERE rolcanlogin
          AND rolname IN ('kaname_runtime', 'kaname_role_writer')) || ',' ||
       EXISTS (SELECT FROM kaname.publication_model_revision);
SQL
        ) || result=
        case "$result" in
          "$version,2,true") printf '%s\n' published > /work/catalog-state; break ;;
          "$version,2,false") printf '%s\n' new > /work/catalog-state; break ;;
        esac
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 90 ]; then
            printf '%s\n' 'Kaname schema or PostgreSQL LOGIN roles are not ready' >&2
            exit 1
        fi
        sleep 2
    done
    psql -Xq -v ON_ERROR_STOP=1 -v runtime_role=kaname_runtime -v migration_role=kaname_migrator \
        -f /owner/authority-runtime-role.sql
    ;;
seats)
    psql -Xq -v ON_ERROR_STOP=1 -f /owner/writer-seats.sql
    ;;
*) exit 2 ;;
esac
