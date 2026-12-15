#!/bin/sh
set -eu

require_publication() {
    case "$(cat /work/mode)" in
    unpublished|published) ;;
    sealed) exit 0 ;;
    *) exit 2 ;;
    esac
}

case "$1" in
inspect|confirm)
    # CNPG provisions the two LOGIN roles separately from the migration sidecar.
    version=$(cat /owner/migration-version)
    attempt=0
    while :; do
        result=$(psql -XAtq -v ON_ERROR_STOP=1 -v version="$version" -v phase="$1" 2>/dev/null <<'SQL'
BEGIN READ ONLY;
SET search_path = kaname, public;
SELECT json_build_object(
    'systemIdentifier', control.system_identifier::text,
    'databaseOID', db.oid::text,
    'phase', identity.phase,
    'head', COALESCE((SELECT max(revision) FROM kaname.publication_model_revision), 0),
    'origin', (
        SELECT json_build_object('revision', revision::text, 'digest', digest, 'catalogId', catalog_id)
        FROM kaname.publication_model_revision WHERE revision = 1
    )
)
FROM pg_catalog.pg_control_system() AS control
CROSS JOIN pg_catalog.pg_database AS db
CROSS JOIN kaname.authority_semantic_identity AS identity
WHERE db.datname = current_database() AND identity.singleton AND NOT pg_is_in_recovery()
  AND (:'phase' <> 'confirm' OR identity.phase = 'active')
  AND (SELECT count(*) FROM pg_catalog.pg_roles
       WHERE rolcanlogin AND rolname IN ('kaname_runtime', 'kaname_role_writer')) = 2
  AND (SELECT max(version_id) FROM goose_db_version WHERE is_applied) = :'version'::bigint;
COMMIT;
SQL
        ) || result=
        if [ -n "$result" ]; then
            printf '%s\n' "$result" > "/work/$1.json"
            break
        fi
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 90 ]; then
            printf '%s\n' 'Kaname schema or PostgreSQL LOGIN roles are not ready' >&2
            exit 1
        fi
        sleep 2
    done
    ;;
prepare)
    require_publication
    psql -Xq -v ON_ERROR_STOP=1 -v runtime_role=kaname_runtime -v migration_role=kaname_migrator \
        -f /owner/authority-runtime-role.sql
    ;;
seats)
    require_publication
    psql -Xq -v ON_ERROR_STOP=1 -f /owner/writer-seats.sql
    ;;
*) exit 2 ;;
esac
