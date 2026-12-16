{{/* Only public configuration passes through Helm. Certificate private keys
     are mounted by name, without fetching any Secret into the release. */}}
{{- define "iori.apiBaoTrust" -}}
{{- $cm := lookup "v1" "ConfigMap" "prt-iori" "bao-certificates-trust" | default dict -}}
{{- $m := $cm.metadata | default dict -}}
{{- $annotations := $m.annotations | default dict -}}
{{- $labels := $m.labels | default dict -}}
{{- if not (and $cm.immutable (eq $m.name "bao-certificates-trust") (eq $m.namespace "prt-iori")
                (not $m.deletionTimestamp) (empty $m.ownerReferences) (empty $cm.binaryData)
                (eq (get $annotations "meta.helm.sh/release-name") "bao-certificates")
                (eq (get $annotations "meta.helm.sh/release-namespace") "prt-iori")
                (eq (get $labels "app.kubernetes.io/managed-by") "Helm")) -}}
  {{- fail "API requires immutable prt-iori/bao-certificates-trust owned by bao-certificates" -}}
{{- end -}}
{{- $data := $cm.data | default dict -}}
{{- $trust := dict -}}
{{- range $path, $authority := (include "iori.apiBaoAuthorities" . | fromJson) -}}
  {{- $key := printf "%s.ca.crt" $authority -}}
  {{- $value := get $data $key -}}
  {{- if not (and (kindIs "string" $value) (regexMatch `^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*$` $value)) -}}
    {{- fail (printf "API requires one public issuer certificate in bao-certificates-trust/%s" $key) -}}
  {{- end -}}
  {{- $_ := set $trust $path $value -}}
{{- end -}}
{{- $trust | mustToJson -}}
{{- end -}}

{{- define "iori.apiBaoAuthorities" -}}
{{- dict "kaname-ca.crt" "kaname-server" "public-gateway-ca.crt" "public-gateway"
         "backend-servers-ca.crt" "backend-servers" "candidate-client-ca.crt" "candidate-client"
         "controller-client-ca.crt" "controller-client" "maintenance-client-ca.crt" "operator-client"
         "workload-status-ca.crt" "workload-status" | mustToJson -}}
{{- end -}}

{{- define "iori.apiBaoLeaves" -}}
{{- $leaves := dict "workload-readback-client" "api-workload-readback-client" -}}
{{- range $name := list "api" "api-private" "api-projection" "api-maintenance" "api-to-fence" "api-to-proof"
                        "api-to-registry" "api-to-route" "api-to-wal" "iori-api-private-edge" "iori-api-projection-edge"
                        "iori-api-public-edge" "iori-api-vault-edge" "kaname-registration-reader" -}}
  {{- $_ := set $leaves $name $name -}}
{{- end -}}
{{- $leaves | mustToJson -}}
{{- end -}}

{{- define "iori.apiBaoMaterialSources" -}}
- configMap:
    name: iori-api-config
    items:
      - {key: config.json, path: config.json}
      {{- if hasKey .Values.api.materialFiles "controller-profiles.json" }}
      - {key: controller-profiles.json, path: controller-profiles.json}
      {{- end }}
- configMap:
    name: bao-certificates-trust
    items:
      {{- range $path, $authority := (include "iori.apiBaoAuthorities" . | fromJson) }}
      - {key: {{ $authority }}.ca.crt, path: {{ $path }}}
      {{- end }}
{{- range $file, $leaf := (include "iori.apiBaoLeaves" . | fromJson) }}
- secret:
    name: tls-{{ $leaf }}
    items:
      - {key: tls.crt, path: {{ $file }}.crt}
      - {key: tls.key, path: {{ $file }}.key}
{{- end }}
- secret:
    name: tls-api-route-proof
    items: [{key: tls.key, path: api-route-proof.seed}]
{{- end -}}

{{- define "iori.validateApiBaoInputs" -}}
{{- $api := .Values.api -}}
{{- if not (and (eq .Release.Namespace "prt-iori") (eq .Release.Name "iori") $api.generateRuntimeKeys
                (empty $api.materialBinaryFiles) (empty $api.controllerEnrollmentSecrets)
                (get $api.materialFiles "config.json") (include "iori.apiPostgresCertificateAuthentication" .)) -}}
  {{- fail "the OpenBao API requires the iori release, mTLS PostgreSQL, public JSON configuration and Agent keys" -}}
{{- end -}}
{{- $_ := include "iori.apiBaoTrust" . -}}
{{- range $name, $text := $api.materialFiles -}}
  {{- if not (and (has $name (list "config.json" "controller-profiles.json")) (kindIs "string" $text)) -}}
    {{- fail "the OpenBao API accepts only config.json and controller-profiles.json" -}}
  {{- end -}}
  {{- $json := mustFromJson $text | mustToJson -}}
  {{- if regexMatch `(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"(password|secret|client[_-]?secret|private[_-]?key|seed|token|bearer|access[_-]?token|refresh[_-]?token|dsn)"\s*:|://[^/\s"]+:[^/\s"]+@)` $json -}}
    {{- fail "inline credentials are forbidden in public API configuration" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
