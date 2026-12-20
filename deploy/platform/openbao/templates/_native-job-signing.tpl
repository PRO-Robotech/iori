{{- define "iori.openBaoNativeJobSigning" -}}
{{- $env := (index .Subcharts "openbao").Values.server.extraEnvironmentVars | default dict -}}
{{- if hasKey $env "IORI_NATIVE_JOBS" -}}
  {{- $selected := get $env "IORI_NATIVE_JOBS" -}}
  {{- if not (and (kindIs "string" $selected) (has $selected (list "false" "true"))) -}}
    {{- fail "openbao.server.extraEnvironmentVars.IORI_NATIVE_JOBS must be the string true or false" -}}
  {{- end -}}
  {{- if eq $selected "true" -}}true{{- end -}}
{{- end -}}
{{- end -}}
