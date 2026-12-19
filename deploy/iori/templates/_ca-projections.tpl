{{/* The standalone chart also renders without the platform Bundle templates. */}}
{{- define "iori.caBundleName" -}}
{{- if eq . "root.crt" -}}trust-openbao-root
{{- else if regexMatch `^[a-z0-9][a-z0-9-]*\.anchor\.crt$` . -}}trust-{{ trimSuffix ".anchor.crt" . }}-anchor
{{- else if regexMatch `^[a-z0-9][a-z0-9-]*\.ca\.crt$` . -}}trust-{{ trimSuffix ".ca.crt" . }}
{{- else -}}{{ fail (printf "unrecognized OpenBao public CA key %s" .) }}
{{- end -}}
{{- end -}}

{{- define "iori.caBundleSources" -}}
{{- $bundles := dict -}}
{{- range $path, $key := . -}}
  {{- $name := include "iori.caBundleName" $key -}}
  {{- $items := get $bundles $name | default list -}}
  {{- $_ := set $bundles $name (append $items (dict "key" "ca.crt" "path" $path)) -}}
{{- end -}}
{{- $sources := list -}}
{{- range $name, $items := $bundles -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" $name "items" $items)) -}}
{{- end -}}
{{- $sources | mustToJson -}}
{{- end -}}

{{- define "iori.caIssuerKeys" -}}
{{- $keys := list -}}
{{- range . -}}
  {{- $keys = append $keys (printf "%s.ca.crt" .) -}}
{{- end -}}
{{- $keys | sortAlpha | uniq | mustToJson -}}
{{- end -}}

{{- define "iori.caIssuerSources" -}}
{{- $files := dict -}}
{{- range $path, $authority := . -}}
  {{- $_ := set $files $path (printf "%s.ca.crt" $authority) -}}
{{- end -}}
{{- include "iori.caBundleSources" $files -}}
{{- end -}}
