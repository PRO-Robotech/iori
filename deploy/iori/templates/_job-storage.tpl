{{- define "iori.nativeJobsEnabled" -}}
{{- $profile := .Values.nativeJobs | default dict -}}
{{- if hasKey $profile "enabled" -}}
  {{- if not (kindIs "bool" $profile.enabled) -}}{{- fail "nativeJobs.enabled must be a boolean" -}}{{- end -}}
  {{- if $profile.enabled -}}
    {{- if not (include "iori.kindUnifiedWALInstallation" .) -}}{{- fail "nativeJobs requires the unified Kind installation" -}}{{- end -}}
    true
  {{- end -}}
{{- end -}}
{{- end -}}

{{/* The unified release owns these schema contracts. Do not accept raw Job SQL from values. */}}
{{- define "iori.kindJobStorage" -}}
{{- $stores := dict -}}
{{- if include "iori.nativeJobsEnabled" . -}}
  {{- range $name := list "job-ledger" "job-plan" "job-issuance" "job-migration" "job-pod-reader" -}}
    {{- $path := printf "files/kind/sql/%s.sql" $name -}}
    {{- $_ := set $stores $name (required (printf "missing CNPG Job contract %s" $path) ($.Files.Get $path)) -}}
  {{- end -}}
{{- end -}}
{{- $stores | mustToJson -}}
{{- end -}}
