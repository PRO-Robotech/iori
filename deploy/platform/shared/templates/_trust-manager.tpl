{{/* Each CA has its own Bundle. Combining independent issuers in one PEM
     would allow credentials for one component to authenticate as another. */}}
{{- define "iori.trust.name" -}}
{{- if eq . "root.crt" -}}trust-openbao-root
{{- else if hasSuffix ".anchor.crt" . -}}trust-{{ trimSuffix ".anchor.crt" . }}-anchor
{{- else if hasSuffix ".ca.crt" . -}}trust-{{ trimSuffix ".ca.crt" . }}
{{- else -}}{{ fail (printf "unrecognised OpenBao public CA %s" .) }}
{{- end -}}
{{- end -}}

{{- define "iori.trust.distribution" -}}
{{- $inventory := .Files.Get "files/platform/inventory.yaml" | fromYaml -}}
{{- if or $inventory.Error (not (hasKey $inventory "prt-openbao")) -}}
  {{- fail "missing platform CA inventory" -}}
{{- end -}}
{{- $targets := dict -}}
{{- range $ns, $profile := $inventory -}}
  {{- $issuers := concat (list "openbao-server") ($profile.peerTrust | default list) -}}
  {{- range $cert := $profile.certificates -}}
    {{- $issuers = append $issuers $cert.authority -}}
  {{- end -}}
  {{- if eq $ns "prt-iori" -}}{{- $issuers = append $issuers "operator-client" -}}{{- end -}}
  {{- if has $ns (list "prt-iori" "prt-kyverno") -}}
    {{- $issuers = append $issuers "zot-server" -}}
  {{- end -}}
  {{- $keys := list "root.crt" -}}
  {{- range $issuer := uniq $issuers -}}
    {{- $keys = append $keys (printf "%s.ca.crt" $issuer) -}}
    {{- if hasSuffix "-postgres" $issuer -}}
      {{- $keys = append $keys (printf "%s.anchor.crt" $issuer) -}}
    {{- end -}}
  {{- end -}}
  {{- range $key := $keys -}}
    {{- $consumers := get $targets $key | default list -}}
    {{- $_ := set $targets $key (concat $consumers (list $ns "prt-openbao") | uniq | sortAlpha) -}}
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
{{- if eq .Release.Namespace "prt-kaname" -}}
  {{- $names = append $names "bao-certificates-trust" -}}
{{- end -}}
{{- if not $names -}}{{- fail "no trust-manager targets for release namespace" -}}{{- end -}}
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
