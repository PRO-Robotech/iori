{{- define "iori.kindRuntimeRings" -}}
{{- dict "preconditionKeys" "preconditions" "cursorKeys" "cursors" "vaultDigestKeys" "vault-digests" | toJson -}}
{{- end -}}

{{- define "iori.apiOpenBaoKeys" -}}
{{- $keys := dict -}}
{{- if .root.Values.api.generateRuntimeKeys -}}
  {{- range $key := values (include "iori.kindRuntimeRings" .root | fromJson) -}}
    {{- $_ := set $keys (printf "%s/v1" $key) (printf "%s-v1.key" $key) -}}
  {{- end -}}
{{- end -}}
{{- if .cliLogin.postgres -}}
  {{- $_ := set $keys "cli-session/v1" "cli-session-v1.key" -}}
{{- end -}}
{{- if .root.Values.vaultRoute.enabled -}}
  {{- $_ := set $keys "vault-route-body/v1" "vault-route-body.key" -}}
{{- end -}}
{{- $keys | toJson -}}
{{- end -}}

{{- define "iori.apiServiceAccount" -}}
{{- if (include "iori.apiOpenBaoKeys" . | fromJson) -}}
iori-api
{{- else if .cliLogin -}}
iori-api-oauth-enrollment
{{- else if include "iori.singleReleaseKindDatabase" .root -}}
iori-api-database-clients
{{- end -}}
{{- end -}}
