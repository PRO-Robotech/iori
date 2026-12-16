#!/usr/bin/env bash
set -euo pipefail
umask 077

readonly dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

die() { printf '%s\n' "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF'
Usage:
  install.sh fetch  ABSOLUTE_CACHE
  install.sh verify ABSOLUTE_CACHE

This command only prepares and verifies chart files. Install the stand with Helm
using the commands in README.md.
EOF
  exit 2
}

pin_ok() {
  local file="$1" digest="$2"
  [[ -f "$file" ]] && printf '%s  %s\n' "$digest" "$file" | sha256sum --check --status
}

verify_artifacts() {
  local file version url digest
  while IFS=$'\t' read -r file version url digest; do
    [[ "$file" = \#* ]] && continue
    pin_ok "$cache/$file" "$digest" || die "Pinned artifact is missing or has the wrong SHA-256: $file"
  done < "$dir/artifacts.tsv"
}

fetch_artifacts() (
  local file version url digest
  temporary="$(mktemp -d "$cache/.fetch.XXXXXXXX")"
  trap 'rm -rf -- "$temporary"' EXIT
  while IFS=$'\t' read -r file version url digest; do
    [[ "$file" = \#* ]] && continue
    if pin_ok "$cache/$file" "$digest"; then
      continue
    fi
    [[ ! -e "$cache/$file" && ! -L "$cache/$file" ]] || die "Refusing to overwrite invalid cached artifact: $file"
    if [[ "$url" = oci://* ]]; then
      helm pull "$url" --version "$version" --destination "$temporary"
    else
      curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --output "$temporary/$file" "$url"
    fi
    pin_ok "$temporary/$file" "$digest" || die "Upstream SHA-256 mismatch: $file"
    mv -- "$temporary/$file" "$cache/$file"
  done < "$dir/artifacts.tsv"
)

[[ "$#" -eq 2 && "$2" = /* ]] || usage
cache="$2"
case "$1" in
  fetch)
    mkdir -p -- "$cache"
    fetch_artifacts
    verify_artifacts
    ;;
  verify) verify_artifacts ;;
  *) usage ;;
esac
