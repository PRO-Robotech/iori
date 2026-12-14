#!/usr/bin/env bash
set -euo pipefail
umask 077

readonly dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly context=kind-iori-mvp
readonly vm_deployment=iori-victoria-operator-victoria-metrics-operator
readonly -a releases=(
  "cnpg cnpg-system cloudnative-pg-0.30.0.tgz cloudnative-pg.yaml"
  "openbao iory-system openbao-0.30.8.tgz openbao.yaml"
  "zot iory-system zot-0.1.124.tgz zot.yaml"
  "eg envoy-gateway-system gateway-helm-v1.10.1.tgz envoy-gateway.yaml"
  "iori-victoria-operator iori-observability victoria-metrics-operator-0.69.0.tgz victoria-operator.yaml"
  "iori-kyverno kyverno kyverno-3.10.0.tgz kyverno.yaml"
)

die() { printf '%s\n' "$*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF'
Usage:
  install.sh fetch   ABSOLUTE_CACHE
  install.sh render  ABSOLUTE_CACHE ABSOLUTE_VERIFIED_IORI_BUNDLE
  install.sh check   ABSOLUTE_KUBECONFIG
  install.sh install ABSOLUTE_CACHE ABSOLUTE_VERIFIED_IORI_BUNDLE ABSOLUTE_KUBECONFIG
EOF
  exit 2
}

release_options() {
  options=()
  case "$1" in
    openbao) options=(--wait=hookOnly) ;;
    eg) options=(--skip-crds --wait) ;;
    iori-kyverno)
      options=(
        --set webhooksCleanup.enabled=false
        --post-renderer iori-kyverno-harden-rbac
        --post-renderer-args=--release=iori-kyverno
        --post-renderer-args=--namespace=kyverno --wait
      )
      ;;
    *) options=(--wait) ;;
  esac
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

prepare_helm() {
  [[ "$1" = /* ]] || usage
  local plugin="$1/deploy/kyverno-admission/post-renderer"
  [[ -f "$plugin/plugin.yaml" && -x "$plugin/harden-rbac.py" ]] ||
    die "Expected the Kyverno post-renderer from a verified, installed Iori bundle: $plugin"
  [[ "$(helm version --template '{{.Version}}')" = v4.2.4 ]] ||
    die 'Use Helm v4.2.4 for the pinned Kyverno post-renderer.'
  helm_session="$(mktemp -d "$cache/.helm.XXXXXXXX")"
  trap 'rm -rf -- "$helm_session"' EXIT
  export HELM_DATA_HOME="$helm_session/data" HELM_CACHE_HOME="$helm_session/cache" HELM_CONFIG_HOME="$helm_session/config"
  export HELM_PLUGINS="$HELM_DATA_HOME/plugins"
  helm plugin install "$plugin" >&2
}

set_target() {
  [[ "$1" = /* && -f "$1" ]] || usage
  kube=(kubectl --kubeconfig "$1" --context "$context")
  target_helm=(helm --kubeconfig "$1" --kube-context "$context")
  # Refuse a stale context with the same name but a different selected cluster.
  local cluster
  cluster="$("${kube[@]}" config view --minify -o jsonpath='{.contexts[0].context.cluster}')"
  [[ "$cluster" = "$context" ]] || die "Expected an explicit $context kubeconfig."
}

check_owner() {
  local namespace="$1" kind="$2" name="$3" release="$4" metadatans="$5"
  local record
  record="$("${kube[@]}" --namespace "$namespace" get "$kind" "$name" --ignore-not-found \
    -o jsonpath='{.metadata.name}{"|"}{.metadata.labels.app\.kubernetes\.io/managed-by}{"|"}{.metadata.annotations.meta\.helm\.sh/release-name}{"|"}{.metadata.annotations.meta\.helm\.sh/release-namespace}')" ||
    die "Could not read ownership of $kind $namespace/$name"
  case "$record" in
    "") printf 'ABSENT %s %s/%s\n' "$kind" "$namespace" "$name" ;;
    "$name|Helm|$release|$metadatans") printf 'OWNED %s %s/%s %s\n' "$kind" "$namespace" "$name" "$release" ;;
    *) printf 'CONFLICT %s %s/%s %s\n' "$kind" "$namespace" "$name" "$record" >&2; conflicts=1 ;;
  esac
}

require_absent() {
  local namespace="$1" kind="$2" name="$3" found
  found="$("${kube[@]}" --namespace "$namespace" get "$kind" "$name" --ignore-not-found -o name)" ||
    die "Could not read $kind $namespace/$name"
  if [[ -n "$found" ]]; then
    printf 'CONFLICT legacy %s %s/%s\n' "$kind" "$namespace" "$name" >&2
    conflicts=1
  fi
}

check_target() {
  local conflicts=0 entry release namespace archive values actual
  require_absent iory-system deployment openbao
  require_absent iory-system deployment zot
  require_absent iory-system pvc openbao-data
  require_absent iory-system pvc zot-data
  check_owner iory-system statefulset openbao openbao iory-system
  check_owner iory-system service openbao openbao iory-system
  check_owner iory-system statefulset zot zot iory-system
  check_owner iory-system service zot zot iory-system
  check_owner cnpg-system deployment cnpg-controller-manager cnpg cnpg-system
  check_owner cnpg-system service cnpg-webhook-service cnpg cnpg-system
  check_owner cnpg-system crd clusters.postgresql.cnpg.io cnpg cnpg-system
  require_absent cnpg-system validatingwebhookconfiguration cnpg-validating-webhook-configuration
  require_absent cnpg-system mutatingwebhookconfiguration cnpg-mutating-webhook-configuration
  check_owner envoy-gateway-system deployment envoy-gateway eg envoy-gateway-system
  check_owner iori-observability deployment "$vm_deployment" iori-victoria-operator iori-observability
  check_owner kyverno deployment kyverno-admission-controller iori-kyverno kyverno
  for entry in "${releases[@]}"; do
    read -r release namespace archive values <<< "$entry"
    actual="$("${target_helm[@]}" list --namespace "$namespace" --filter "^$release$" --output json |
      jq -r --arg release "$release" '.[] | select(.name==$release) | .chart + "|" + .status')" ||
      die "Could not read Helm release $namespace/$release"
    if [[ -z "$actual" ]]; then
      printf 'ABSENT release %s/%s\n' "$namespace" "$release"
    elif [[ "$actual" = "${archive%.tgz}|deployed" ]]; then
      printf 'DEPLOYED release %s/%s %s\n' "$namespace" "$release" "${archive%.tgz}"
    else
      printf 'CONFLICT release %s/%s %s\n' "$namespace" "$release" "$actual" >&2
      conflicts=1
    fi
  done
  (( conflicts == 0 ))
}

require_secret() {
  local name="$1" secret_type="$2" expected record
  shift 2
  record="$("${kube[@]}" --namespace iory-system get secret "$name" \
    -o 'go-template={{.type}}{{"\n"}}{{range $key,$value := .data}}{{if $value}}{{$key}}{{"\n"}}{{end}}{{end}}')"
  [[ "${record%%$'\n'*}" = "$secret_type" ]] || die "Unexpected Secret type for iory-system/$name"
  for expected in "$@"; do
    grep -Fxq -- "$expected" <<< "$record" || die "Missing Secret key in iory-system/$name: $expected"
  done
}

check_envoy_crds() {
  local artifact crd current mode name
  envoy_crds_to_install=()
  for artifact in gateway-api-standard-v1.6.1.yaml envoy-gateway-crds-v1.10.1.yaml; do
    crd="$("${kube[@]}" create --dry-run=client --validate=false -f "$cache/$artifact" -o name)"
    mode=''
    while IFS= read -r name; do
      [[ "$name" = customresourcedefinition.apiextensions.k8s.io/* ]] || continue
      current="$("${kube[@]}" get "$name" --ignore-not-found -o name)"
      if [[ -z "$current" ]]; then
        [[ "$mode" != present ]] || die "Partial existing CRD bundle: $artifact"
        mode=absent
      else
        [[ "$mode" != absent ]] || die "Partial existing CRD bundle: $artifact"
        mode=present
      fi
    done <<< "$crd"
    if [[ "$mode" = absent ]]; then
      envoy_crds_to_install+=("$artifact")
    elif [[ "$artifact" = gateway-api-standard-v1.6.1.yaml ]]; then
      current="$("${kube[@]}" get crd gateways.gateway.networking.k8s.io -o jsonpath='{.metadata.annotations.gateway\.networking\.k8s\.io/bundle-version}{"|"}{.metadata.annotations.gateway\.networking\.k8s\.io/channel}')"
      [[ "$current" = 'v1.6.1|standard' ]] || die "Existing Gateway API CRDs are not v1.6.1 Standard: $current"
    fi
  done
}

render() {
  local entry release namespace archive values
  local -a options
  for entry in "${releases[@]}"; do
    read -r release namespace archive values <<< "$entry"
    release_options "$release"
    helm template "$release" "$cache/$archive" --namespace "$namespace" --kube-version 1.36.1 \
      --include-crds --values "$dir/$values" "${options[@]}"
  done
}

install() {
  local entry release namespace archive values namespace_name artifact
  local -a options envoy_crds_to_install
  check_target || die 'Existing resource ownership conflicts. Use the retained releases and the migration guidance.'
  require_secret openbao-tls kubernetes.io/tls tls.crt tls.key
  require_secret zot-tls kubernetes.io/tls tls.crt tls.key
  require_secret zot-htpasswd Opaque htpasswd
  "${kube[@]}" get storageclass standard -o name
  check_envoy_crds
  for namespace_name in cnpg-system envoy-gateway-system iori-observability kyverno; do
    if [[ -z "$("${kube[@]}" get namespace "$namespace_name" --ignore-not-found -o name)" ]]; then
      "${kube[@]}" create namespace "$namespace_name"
    fi
  done
  for entry in "${releases[@]}"; do
    read -r release namespace archive values <<< "$entry"
    release_options "$release"
    if [[ "$release" = eg ]]; then
      for artifact in "${envoy_crds_to_install[@]}"; do
        "${kube[@]}" apply --server-side --field-manager=iory-mvp-envoy-crds -f "$cache/$artifact"
      done
      "${kube[@]}" wait --for=condition=Established --timeout=90s \
        crd/gatewayclasses.gateway.networking.k8s.io crd/gateways.gateway.networking.k8s.io \
        crd/httproutes.gateway.networking.k8s.io crd/backends.gateway.envoyproxy.io crd/envoyproxies.gateway.envoyproxy.io
    fi
    "${target_helm[@]}" upgrade --install "$release" "$cache/$archive" --namespace "$namespace" \
      --values "$dir/$values" --timeout 5m "${options[@]}"
    if [[ "$release" = eg ]]; then
      "${kube[@]}" apply --server-side --field-manager=iory-mvp-gateway-class -f "$dir/envoy-gateway-class.yaml"
      "${kube[@]}" wait --for=condition=Accepted --timeout=90s gatewayclass/eg
    fi
  done
}

[[ $# -gt 0 ]] || usage
case "$1" in
  check)
    [[ $# = 2 ]] || usage
    set_target "$2"
    check_target
    ;;
  fetch|render|install)
    [[ $# -ge 2 && "$2" = /* ]] || usage
    cache="$2"
    case "$1" in
      fetch)
        [[ $# = 2 ]] || usage
        mkdir -p -- "$cache"
        fetch_artifacts
        verify_artifacts
        ;;
      render)
        [[ $# = 3 ]] || usage
        verify_artifacts
        prepare_helm "$3"
        render
        ;;
      install)
        [[ $# = 4 ]] || usage
        set_target "$4"
        verify_artifacts
        prepare_helm "$3"
        install
        ;;
    esac
    ;;
  *) usage ;;
esac
