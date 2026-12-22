{{/* One Bundle per trust anchor. Webhooks issued directly by OpenBao use
     root.crt. Keep the remaining isolated authorities in separate pools. */}}
{{- define "iori.trust.name" -}}
{{- if eq . "root.crt" -}}trust-openbao-root
{{- else if eq . "kaname-postgres.ca.crt" -}}bao-certificates-trust
{{- else if hasSuffix ".anchor.crt" . -}}trust-{{ trimSuffix ".anchor.crt" . }}-anchor
{{- else if hasSuffix ".ca.crt" . -}}trust-{{ trimSuffix ".ca.crt" . }}
{{- else -}}{{ fail (printf "unrecognised OpenBao public CA %s" .) }}
{{- end -}}
{{- end -}}

{{/* The pinned Kaname dependency mounts this ConfigMap name and data key. */}}
{{- define "iori.trust.key" -}}
{{- if eq . "kaname-postgres.ca.crt" -}}{{ . }}{{- else -}}ca.crt{{- end -}}
{{- end -}}

{{- define "iori.certificates.platformPortalRoles" -}}
{{- list "iori-oauth-mint" "kaname-internal" | toJson -}}
{{- end -}}

{{- define "iori.certificates.ioriBaseRoles" -}}
{{- $roles := .root.Files.Get "files/platform/iori-base.yaml" | fromYamlArray -}}
{{- if or (empty $roles) (ne (len $roles) (len (uniq $roles))) -}}
  {{- fail "bao-certificates iori-base requires a list of unique certificate roles" -}}
{{- end -}}
{{- range $role := $roles -}}
  {{- if not (and (kindIs "string" $role) (hasKey $.certificates $role)) -}}
    {{- fail (printf "bao-certificates iori-base contains unknown certificate role %v" $role) -}}
  {{- end -}}
{{- end -}}
{{- $platformRoles := include "iori.certificates.platformPortalRoles" .root | mustFromJson -}}
{{- without $roles (first $platformRoles) (last $platformRoles) | sortAlpha | mustToJson -}}
{{- end -}}

{{- define "iori.certificates.ioriDatabaseRoles" -}}
{{- $roles := include "iori.certificates.ioriBaseRoles" . | mustFromJson -}}
{{- range $role := list "d5-lease-server" "d5-reference-kaname" "d5-signer-wal"
      "iori-controller-cnpg-audit-reader-client"
      "iori-cnpg-operator-fence-signing"
      "iori-controller-database-provider-server" "iori-controller-openbao-audit-client" "iori-postgres-db-order-lease"
      "iori-postgres-db-order-lease-manager" "iori-postgres-db-order-reader"
      "iori-postgres-db-order-qualification" "iori-postgres-db-order-qualification-directory"
      "iori-postgres-db-order-proxy-qualification"
      "iori-proxy-to-database-binding-lease-client" "iori-proxy-to-database-data-lease-client"
      "iori-proxy-to-database-metadata-client" "iori-proxy-to-database-target-client"
      "iori-proxy-to-kaname-registration-client" -}}
  {{- if not (hasKey $.certificates $role) -}}
    {{- fail (printf "bao-certificates iori-database contains unknown certificate role %s" $role) -}}
  {{- end -}}
  {{- if has $role $roles -}}
    {{- fail (printf "bao-certificates iori-database contains duplicate certificate role %s" $role) -}}
  {{- end -}}
  {{- $roles = append $roles $role -}}
{{- end -}}
{{- $roles | sortAlpha | mustToJson -}}
{{- end -}}

{{- define "iori.trust.distribution" -}}
{{- $inventory := .Files.Get "files/platform/inventory.yaml" | fromYaml -}}
{{- if or $inventory.Error (not (hasKey $inventory "prt-openbao")) -}}
  {{- fail "missing platform CA inventory" -}}
{{- end -}}
{{- $selection := .Values.certificateProfile -}}
{{- if not (has .Release.Namespace (list "prt-openbao" "prt-iori")) -}}
  {{/* Other domains keep their own leaf profile. The immutable source's
       profile determines which CA keys to verify in the central catalogue. */}}
  {{- $source := lookup "v1" "ConfigMap" "prt-trust-manager" "openbao-trust-source" | default dict -}}
  {{- $annotations := dig "metadata" "annotations" (dict) $source -}}
  {{- $key := "iori.pro-robotech.io/certificate-profile" -}}
  {{- $selection = "iori-base" -}}
  {{- if hasKey $annotations $key -}}
    {{- $selection = get $annotations $key -}}
    {{- if not (and (kindIs "string" $selection) (eq $selection "iori-database")) -}}
      {{- fail "openbao-trust-source has an unsupported certificate profile" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{/* Every CA is read in prt-openbao. Only local verifiers, clients and
     publishers need additional ConfigMaps in their own namespaces. */}}
{{- $localIssuers := list "prt-iori" "prt-kaname" "prt-oci-publish" "prt-zot" -}}
{{- $targets := dict
      "root.crt" (append $localIssuers "prt-openbao" | sortAlpha)
      "openbao-server.ca.crt" (list "prt-envoy" "prt-iori" "prt-kaname" "prt-openbao") -}}
{{- range $ns, $profile := $inventory -}}
  {{- $peers := $profile.peerTrust | default list -}}
  {{- if and (eq $ns "prt-cnpg") (eq $selection "iori-database") -}}
    {{- $peers = concat $peers (list "backend-servers" "proxy-client" "native-admission-server") -}}
  {{- end -}}
  {{- if has $ns (list "prt-iori" "prt-kyverno") -}}
    {{- $peers = append $peers "zot-server" -}}
  {{- end -}}
  {{- $issuers := $peers -}}
  {{- $roles := keys $profile.certificates -}}
  {{- if eq $ns "prt-iori" -}}
    {{- $params := dict "root" $ "certificates" $profile.certificates -}}
    {{- if eq $selection "iori-database" -}}
      {{- $roles = include "iori.certificates.ioriDatabaseRoles" $params | mustFromJson -}}
    {{- else if not (and (eq $.Release.Namespace $ns) (eq $selection "full")) -}}
      {{- $roles = include "iori.certificates.ioriBaseRoles" $params | mustFromJson -}}
    {{- end -}}
  {{- end -}}
  {{- range $role := $roles -}}
    {{- $issuers = append $issuers (get $profile.certificates $role).authority -}}
  {{- end -}}
  {{- range $issuer := uniq $issuers -}}
    {{- $key := ternary "root.crt" (printf "%s.ca.crt" $issuer) (eq $issuer "root") -}}
    {{- $consumers := get $targets $key | default (list "prt-openbao") -}}
    {{- if or (has $ns $localIssuers) (has $issuer $peers) -}}
      {{- $consumers = append $consumers $ns -}}
    {{- end -}}
    {{- $_ := set $targets $key ($consumers | uniq | sortAlpha) -}}
    {{- if hasSuffix "-postgres" $issuer -}}
      {{/* Metrics clients verify the same dedicated server CA as SQL clients. */}}
      {{- $anchorConsumers := list "prt-observability" "prt-openbao" -}}
      {{- if eq $issuer "iori-postgres" -}}
        {{- $anchorConsumers = prepend $anchorConsumers "prt-iori" -}}
        {{- if eq $selection "iori-database" -}}
          {{- $anchorConsumers = prepend $anchorConsumers "prt-cnpg" -}}
        {{- end -}}
      {{- end -}}
      {{- $_ := set $targets (printf "%s.anchor.crt" $issuer) $anchorConsumers -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $targets | mustToJson -}}
{{- end -}}

{{- define "iori.trust.writers" -}}
{{- $targets := include "iori.trust.distribution" . | mustFromJson -}}
{{- $names := list -}}
{{- range $key, $namespaces := $targets -}}
  {{- if has $.Release.Namespace $namespaces -}}
    {{- $names = append $names (include "iori.trust.name" $key) -}}
  {{- end -}}
{{- end -}}
{{- if $names }}
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: trust-manager-targets
  namespace: {{ .Release.Namespace }}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: {{ $names | sortAlpha | toJson }}
    verbs: [create, patch, delete]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: trust-manager-targets
  namespace: {{ .Release.Namespace }}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: trust-manager-targets
subjects:
  - {kind: ServiceAccount, name: trust-manager, namespace: prt-trust-manager}
{{- end -}}
{{- end -}}

{{/* VictoriaMetrics Operator v0.76.0 labels for the sole metrics reader. */}}
{{- define "iori.platform.vmagentLabels" -}}
app.kubernetes.io/name: vmagent
app.kubernetes.io/instance: iori-observability
app.kubernetes.io/component: monitoring
app.kubernetes.io/part-of: iori-observability
managed-by: vm-operator
{{- end -}}
