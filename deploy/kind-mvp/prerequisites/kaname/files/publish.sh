#!/bin/sh
set -eu

migrator=/usr/local/bin/kaname-migrator
phase=$1

case "$phase" in
publish)
    if [ "$(cat /work/catalog-state)" = new ]; then
        "$migrator" authority-bundle bootstrap --runtime-role kaname_runtime --manifest-dir "$DELIVERY"
        "$migrator" authority-bundle activate --manifest-dir "$DELIVERY"
    fi
    "$migrator" authority-bundle bootstrap-publication --manifest-dir "$DELIVERY" > /work/publication.json
    ;;
complete) ;;
*) exit 2 ;;
esac

# The pinned owner command emits this bounded, canonical JSON receipt with no credentials.
receipt=$(cat /work/publication.json)
pattern='^\{"action":"bootstrap-publication","revision":(1),"digest":"(sha256:[0-9a-f]{64})","catalog_id":"([0-9a-f]{64})"\}$'
pins=$(printf '%s\n' "$receipt" | sed -nE "s/$pattern/\\1 \\2 \\3/p")
if [ -z "$pins" ]; then
    printf '%s\n' 'Kaname publication did not produce the first catalog receipt' >&2
    exit 1
fi
read -r revision digest catalog <<EOF
$pins
EOF
set -- --full --publication --expected-revision "$revision" --expected-digest "$digest"

enroll() {
    action=$1
    shift
    "$migrator" authority-bundle "$action" --runtime-role kaname_runtime \
        --executor-role kaname_role_writer --executor-dsn-from-env KANAME_EXECUTOR_DSN \
        --expected-catalog "$catalog" "$@"
}

# Each phase runs as a separate container in one Job, in this exact order.
case "$phase" in
publish)
    enroll enroll-credential-writers "$@"
    enroll enroll-user-unblock "$@"
    ;;
complete)
    enroll enroll-service-account-writers "$@" --bootstrap-pem-sha256 "$BOOTSTRAP_PUBLIC_KEY_SHA256"
    enroll enroll-module-seed "$@"
    "$migrator" authority-bundle stage-module-seed "$@" --manifest-dir "$DELIVERY"
    "$migrator" authority-bundle verify-full --publication > /work/verified-publication.json
    cat /work/verified-publication.json
    ;;
*) exit 2 ;;
esac
