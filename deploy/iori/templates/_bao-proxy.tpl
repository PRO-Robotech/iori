{{- define "iori.baoProxyTLS" -}}
{{- $namespace := .root.Release.Namespace -}}
{{- if ne $namespace "prt-iori" -}}
  {{- fail "OpenBao proxy certificate projections require prt-iori" -}}
{{- end -}}
{{- $sources := list -}}
{{- range $path, $role := .leaves -}}
  {{- $items := list (dict "key" "tls.crt" "path" (printf "%s.crt" $path)) (dict "key" "tls.key" "path" (printf "%s.key" $path)) -}}
  {{- $sources = append $sources (dict "secret" (dict "name" (printf "tls-%s" $role) "items" $items)) -}}
{{- end -}}
{{- range $path, $role := .keys -}}
  {{- $sources = append $sources (dict "secret" (dict "name" (printf "tls-%s" $role) "items" (list (dict "key" "tls.key" "path" $path)))) -}}
{{- end -}}
{{- if .authorities -}}
  {{- $name := "bao-certificates-trust" -}}
  {{- $trust := lookup "v1" "ConfigMap" $namespace $name | default dict -}}
  {{- $meta := $trust.metadata | default dict -}}
  {{- if not (and (eq $trust.apiVersion "v1") (eq $trust.kind "ConfigMap") $trust.immutable
                  (eq $meta.name $name) (eq $meta.namespace $namespace) (not $meta.deletionTimestamp)
                  (empty $meta.ownerReferences) (empty $trust.binaryData)
                  (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")
                  (eq (dig "annotations" "meta.helm.sh/release-name" "" $meta) "bao-certificates")
                  (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $meta) $namespace)) -}}
    {{- fail "OpenBao proxy requires immutable prt-iori/bao-certificates-trust owned by bao-certificates" -}}
  {{- end -}}
  {{- $items := list -}}
  {{- range $path, $authority := .authorities -}}
    {{- $key := printf "%s.ca.crt" $authority -}}
    {{- $pem := get ($trust.data | default dict) $key -}}
    {{- if not (and (kindIs "string" $pem) (regexMatch `^(-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*)+$` (trim $pem))) -}}
      {{- fail (printf "OpenBao proxy requires public issuer certificates in bao-certificates-trust/%s" $key) -}}
    {{- end -}}
    {{- $items = append $items (dict "key" $key "path" $path) -}}
  {{- end -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" $name "items" $items)) -}}
{{- end -}}
{{- $sources | toJson -}}
{{- end -}}

{{- define "iori.baoAdapterPublicMaterial" -}}
{{- $profile := . -}}
{{- if .binaryFiles -}}
  {{- fail (printf "OpenBao adapter %s rejects inline binary material" .name) -}}
{{- end -}}
{{- $credential := `(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"(password|secret|client[_-]?secret|private[_-]?key|seed|token|bearer|access[_-]?token|refresh[_-]?token|dsn)"\s*:|://[^/\s"]+:[^/\s"]+@)` -}}
{{- if regexMatch $credential (.config | mustToJson) -}}
  {{- fail (printf "OpenBao adapter %s rejects inline credentials in its public configuration" .name) -}}
{{- end -}}
{{- range $file, $text := .files -}}
  {{- if not (and (kindIs "string" $text) (regexMatch `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$` $file)) -}}
    {{- fail (printf "OpenBao adapter %s requires a named public text file" $profile.name) -}}
  {{- end -}}
  {{- $public := false -}}
  {{- if hasSuffix ".crt" $file -}}
    {{- $public = regexMatch `^(-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*)+$` (trim $text) -}}
  {{- else if and (hasSuffix ".json" $file) (ne $file "config.json") -}}
    {{- $public = not (regexMatch $credential ($text | mustFromJson | mustToJson)) -}}
  {{- else if hasSuffix ".dsn" $file -}}
    {{- $public = regexMatch `^postgresql://[a-z_]+@[a-z0-9.-]+:5432/iori\?sslmode=verify-full&sslcert=/(var/)?run/iori/[a-z0-9./-]+&sslkey=/(var/)?run/iori/[a-z0-9./-]+$` $text -}}
  {{- end -}}
  {{- if not $public -}}
    {{- fail (printf "OpenBao adapter %s requires public material for %s" $profile.name $file) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "iori.baoAdapterProjection" -}}
{{- $profile := .profile -}}
{{- $paths := dict -}}
{{- range .sources -}}
  {{- $source := . -}}
  {{- if ne (len $source) 1 -}}
    {{- fail (printf "OpenBao adapter %s requires single-type projected sources" $profile.name) -}}
  {{- end -}}
  {{- $items := list -}}
  {{- range $kind, $spec := $source -}}
    {{- if eq $kind "serviceAccountToken" -}}
      {{- $items = list $spec -}}
    {{- else if and (has $kind (list "secret" "configMap")) $spec.name $spec.items -}}
      {{- $items = $spec.items -}}
    {{- else -}}
      {{- fail (printf "OpenBao adapter %s requires named projected material with explicit paths" $profile.name) -}}
    {{- end -}}
  {{- end -}}
  {{- range $item := $items -}}
    {{- if or (not $item.path) (hasKey $paths $item.path) -}}
      {{- fail (printf "OpenBao adapter %s has a missing or duplicate projected path" $profile.name) -}}
    {{- end -}}
    {{- $_ := set $paths $item.path true -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "iori.baoProxyListenerLeaf" -}}
{{- $profile := .profile -}}
{{- $leaf := .leaf | default $profile.tlsLeaf | default "" -}}
{{- $mount := printf "%s/" $profile.mount -}}
{{- if not (and (regexMatch `^tls-[a-z0-9-]+$` $leaf)
                 (hasPrefix $mount (.listen.certificateFile | default "")) (hasPrefix $mount (.listen.keyFile | default ""))) -}}
  {{- fail (printf "OpenBao proxy listener %s requires its inventory certificate and key" $profile.name) -}}
{{- end -}}
{{- $certificate := dict "key" "tls.crt" "path" (trimPrefix $mount .listen.certificateFile) -}}
{{- $privateKey := dict "key" "tls.key" "path" (trimPrefix $mount .listen.keyFile) -}}
{{- $found := false -}}
{{- range $source := $profile.projectedSources -}}
  {{- $secret := $source.secret | default dict -}}
  {{- if and (eq $secret.name $leaf) (has $certificate ($secret.items | default list))
               (has $privateKey ($secret.items | default list)) (not $secret.optional) -}}
    {{- $found = true -}}
  {{- end -}}
{{- end -}}
{{- if not $found -}}
  {{- fail (printf "OpenBao proxy listener %s is missing the declared certificate and key projection" $profile.name) -}}
{{- end -}}
{{- $leaf -}}
{{- end -}}
