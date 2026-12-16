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
{{- $files := dict "kaname-ca.crt" "kaname-server" "public-gateway-ca.crt" "public-gateway"
         "backend-servers-ca.crt" "backend-servers" "candidate-client-ca.crt" "candidate-client"
         "controller-client-ca.crt" "controller-client" "maintenance-client-ca.crt" "operator-client"
         "workload-status-ca.crt" "workload-status" -}}
{{- if (.Values.kindApplication | default dict).enabled -}}
  {{- $_ := set $files "publisher-ca.crt" "application-publisher-server" -}}
{{- end -}}
{{- $files | mustToJson -}}
{{- end -}}

{{- define "iori.apiBaoLeaves" -}}
{{- $leaves := dict "workload-readback-client" "api-workload-readback-client" -}}
{{- if (.Values.kindApplication | default dict).enabled -}}
  {{- $_ := set $leaves "api-to-publisher" "application-publisher-client" -}}
{{- end -}}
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
      {{- if (.Values.kindApplication | default dict).enabled }}
      - {key: kaname-api.pb, path: kaname-api.pb}
      {{- end }}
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

{{- define "iori.baoPinRecord" -}}
{{- $cm := lookup "v1" "ConfigMap" .namespace .name | default dict -}}
{{- $m := $cm.metadata | default dict -}}
{{- $a := $m.annotations | default dict -}}
{{- if not (and (eq $cm.apiVersion "v1") (eq $cm.kind "ConfigMap") (eq $m.name .name) (eq $m.namespace .namespace)
                (kindIs "bool" $cm.immutable) $cm.immutable (not $m.deletionTimestamp) $m.uid (empty $m.ownerReferences) (empty $cm.binaryData)
                (eq (get ($m.labels | default dict) "app.kubernetes.io/managed-by") "Helm")
                (eq (get $a "meta.helm.sh/release-name") "bao-certificates")
                (eq (get $a "meta.helm.sh/release-namespace") .namespace)) -}}
  {{- fail (printf "expected immutable public pins in %s/%s from bao-certificates" .namespace .name) -}}
{{- end -}}
{{- $data := $cm.data | default dict -}}
{{- if ne (len $data) (add (len .tls) (len .signing) | int) -}}
  {{- fail "unexpected number of certificate pins" -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $role := concat .tls .signing -}}
  {{- $signer := has $role $.signing -}}
  {{- $key := printf "%s.%s" $role (ternary "ed25519" "spki.sha256" $signer) -}}
  {{- $pin := get $data $key -}}
  {{- $format := ternary "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" "^[0-9a-f]{64}$" $signer -}}
  {{- if not (and (kindIs "string" $pin) (regexMatch $format $pin)
                  (ne $pin (repeat 64 "0")) (ne $pin (repeat 43 "A")) (not (hasKey $seen $pin))) -}}
    {{- fail (printf "invalid or repeated certificate pin for %s" $role) -}}
  {{- end -}}
  {{- $_ := set $seen $pin true -}}
{{- end -}}
{{- $data | mustToJson -}}
{{- end -}}

{{- define "iori.baoPublicPins" -}}
{{- include "iori.baoPinRecord" (dict "namespace" "prt-iori" "name" "iori-certificates-public"
      "tls" (list "api-to-wal" "controller-wal" "fence-to-wal" "guard-to-wal" "proof-to-wal" "reconcile-to-wal" "route-to-wal")
      "signing" (list "api-route-proof" "vault-projection-proof-signing" "delivery-proof" "workload-owner")) -}}
{{- end -}}

{{- define "iori.kanameServerPins" -}}
{{- include "iori.baoPinRecord" (dict "namespace" "prt-kaname" "name" "kaname-server-public" "tls" (list "kaname-server") "signing" (list)) -}}
{{- end -}}
