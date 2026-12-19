{{/* The release fixes the OCI location. Only its manifest digest is a Helm input. */}}
{{- define "iori.zot.carrierDigest" -}}
{{- if or (hasKey .Values "source") (hasKey .Values "carrierImage") -}}
  {{- fail "the launch publisher accepts only the OCI layout in the release package" -}}
{{- end -}}
{{- $digest := .Values.carrierDigest -}}
{{- if not (and (kindIs "string" $digest) (regexMatch "^sha256:[a-f0-9]{64}$" $digest)) -}}
  {{- fail "carrierDigest must be the SHA-256 manifest digest of iori-launch-init" -}}
{{- end -}}
{{- $digest -}}
{{- end -}}
