#!/usr/bin/env bash
set -euo pipefail
umask 077

readonly dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

die() { printf '%s\n' "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF'
Usage:
  install.sh fetch  ABSOLUTE_CACHE [--private-sigstore]
  install.sh verify ABSOLUTE_CACHE [--private-sigstore]
  install.sh prepare-rekor ABSOLUTE_CACHE --private-sigstore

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
  local file version url digest profile
  while IFS=$'\t' read -r file version url digest profile; do
    [[ "$file" = \#* ]] && continue
    [[ -z "$profile" || "--$profile" == "$selected_profile" ]] || continue
    pin_ok "$cache/$file" "$digest" || die "Pinned artifact is missing or has the wrong SHA-256: $file"
  done < "$dir/artifacts.tsv"
}

fetch_artifacts() (
  local file version url digest profile
  temporary="$(mktemp -d "$cache/.fetch.XXXXXXXX")"
  trap 'rm -rf -- "$temporary"' EXIT
  while IFS=$'\t' read -r file version url digest profile; do
    [[ "$file" = \#* ]] && continue
    [[ -z "$profile" || "--$profile" == "$selected_profile" ]] || continue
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

readonly selected_profile="${3:-}"
[[ "$#" -ge 2 && "$#" -le 3 && "$2" = /* ]] || usage
[[ "$#" -eq 2 || "$selected_profile" = --private-sigstore ]] || usage
cache="$2"
case "$1" in
  fetch)
    mkdir -p -- "$cache"
    fetch_artifacts
    verify_artifacts
    ;;
  verify) verify_artifacts ;;
  prepare-rekor)
    [[ "$selected_profile" == --private-sigstore ]] || usage
    verify_artifacts
    chart="$(mktemp -d "$cache/private-rekor.XXXXXXXX")"
    mkdir -- "$chart/charts"
    cp -- "$dir/helm/private-rekor/Chart.yaml" "$chart/"
    cp -R -- "$dir/helm/provider-materials" "$chart/charts/provider-materials"
    cp -- "$cache/rekor-tiles-1.3.3.tgz" "$chart/charts/"
    printf '%s\n' "$chart"
    ;;
  *) usage ;;
esac
