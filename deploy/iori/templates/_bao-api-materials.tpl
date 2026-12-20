{{/* Only public configuration passes through Helm. Certificate private keys
     are mounted by name, without fetching any Secret into the release. */}}
{{- define "iori.baoTrustData" -}}
{{- if include "iori.useProjectedPins" .root -}}
  {{- $values := dict -}}
  {{- range $key := uniq .keys -}}
    {{- $_ := set $values $key (include "iori.trust.pem" $key) -}}
  {{- end -}}
  {{- $values | mustToJson -}}
{{- else -}}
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
{{- $cm.data | mustToJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.apiBaoTrust" -}}
{{- $authorities := include "iori.apiBaoAuthorities" . | mustFromJson -}}
{{- $data := include "iori.baoTrustData" (dict "root" . "keys" (include "iori.caIssuerKeys" $authorities | fromJsonArray)) | mustFromJson -}}
{{- $trust := dict -}}
{{- range $path, $authority := $authorities -}}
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
         "workload-status-ca.crt" "backend-servers" -}}
{{- if (.Values.kindApplication | default dict).enabled -}}
  {{- $_ := set $files "publisher-ca.crt" "application-publisher-server" -}}
{{- end -}}
{{- if (include "iori.apiEnvironmentWithdrawal" . | mustFromJson) -}}
  {{- $_ := set $files "withdrawal-issuer.crt" "iori-signing" -}}
{{- end -}}
{{- $files | mustToJson -}}
{{- end -}}

{{- define "iori.apiEnvironmentWithdrawal" -}}
{{- if and (.Values.kindApplication | default dict).enabled (include "iori.kindUnifiedWALInstallation" .) -}}
  {{- dict "permitCertificateFile" "/var/run/iori/api/withdrawal-permit.crt"
           "permitKeyFile" "/var/run/iori/api/withdrawal-permit.key"
           "issuerCaFile" "/var/run/iori/api/withdrawal-issuer.crt" | mustToJson -}}
{{- else -}}
  {{- dict | mustToJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.apiD5Owner" -}}
{{- $config := get .Values.api.materialFiles "config.json" | mustFromJson -}}
{{- $owner := dig "platform" "references" "databases" "owner" (dict) $config | default dict -}}
{{- if eq (trimSuffix ":443" ($owner.origin | default "")) "https://iori-database-reference-owner.prt-iori.svc.cluster.local" -}}
  {{- $tls := dict "certificateFile" "/var/run/iori/api/d5-reference-api-client.crt"
                  "keyFile" "/var/run/iori/api/d5-reference-api-client.key"
                  "caFile" "/var/run/iori/api/backend-servers-ca.crt" -}}
  {{- if not (and (eq $owner.peerUri "spiffe://iori-kind.local/owners/iori-database-reference-owner")
                  (deepEqual $owner.tls $tls)) -}}
    {{- fail "the API D5 owner requires the exact SPIFFE URI and its dedicated OpenBao-issued client and server trust" -}}
  {{- end -}}
  {{- "enabled" -}}
{{- end -}}
{{- end -}}

{{- define "iori.apiBaoLeaves" -}}
{{- $leaves := dict "kaname-registration-reader" "kaname-registration-reader" "api-to-kaname" "iori-api-to-kaname-client" -}}
{{- if (include "iori.apiEnvironmentWithdrawal" . | mustFromJson) -}}
  {{- $_ := set $leaves "withdrawal-permit" "iori-environment-withdrawal-permit" -}}
{{- end -}}
{{- if include "iori.apiD5Owner" . -}}
  {{- $_ := set $leaves "d5-reference-api-client" "d5-reference-api-client" -}}
{{- end -}}
{{- if (.Values.kindApplication | default dict).enabled -}}
  {{- $_ := set $leaves "api-to-publisher" "application-publisher-client" -}}
{{- end -}}
{{- range $path := list "api" "api-private" "api-projection" "api-maintenance" -}}
  {{- $_ := set $leaves $path "iori-api-server" -}}
{{- end -}}
{{- range $path := list "workload-readback-client" "api-to-fence" "api-to-proof" "api-to-registry" "api-to-route" "api-to-wal" -}}
  {{- $_ := set $leaves $path "iori-api-to-proxy-client" -}}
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
{{ include "iori.caIssuerSources" (include "iori.apiBaoAuthorities" . | fromJson) | fromJsonArray | toYaml }}
{{- range $file, $leaf := (include "iori.apiBaoLeaves" . | fromJson) }}
- secret:
    name: {{ include "iori.baoCertificateSecret" $leaf }}
    items:
      - {key: tls.crt, path: {{ $file }}.crt}
      - {key: tls.key, path: {{ $file }}.key}
{{- end }}
- secret:
    name: {{ include "iori.baoCertificateSecret" "api-route-proof" }}
    items: [{key: tls.key, path: api-route-proof.seed}]
{{- if and (.Values.nativeJobs | default dict).enabled (dig "nativeEnrollment" "migration" (dict) (.Values.databaseOrder | default dict)) }}
- secret:
    name: tls-iori-api-migration-approval-signer
    items: [{key: tls.key, path: migration-approval.seed}]
{{- end }}
{{- end -}}

{{- define "iori.validateApiBaoInputs" -}}
{{- $api := .Values.api -}}
{{- if not (and (eq .Release.Namespace "prt-iori") (eq .Release.Name "iori")
                (kindIs "bool" $api.generateRuntimeKeys) $api.generateRuntimeKeys
                (kindIs "bool" $api.database.kindGenesis) $api.database.kindGenesis) -}}
  {{- fail "the OpenBao API requires the iori release, mTLS PostgreSQL, public JSON configuration and Agent keys" -}}
{{- end -}}
{{- if not .Release.IsInstall -}}
  {{- fail "api.generateRuntimeKeys requires a fresh install with Helm-owned API config.json" -}}
{{- end -}}
{{- if not (and (kindIs "map" $api.materialFiles) (get $api.materialFiles "config.json")) -}}
  {{- fail "api.materialFiles requires public config.json" -}}
{{- end -}}
{{- $_ := include "iori.apiPostgresCertificateAuthentication" . -}}
{{- $_ := include "iori.apiBaoTrust" . -}}
{{- end -}}

{{- define "iori.validateApiLegacyMaterialOptions" -}}
{{- $api := .Values.api -}}
{{- if or (and $api.materialSecret (ne (toString $api.materialSecret) "iori-api-material"))
          (and $api.migrationSecret (ne (toString $api.migrationSecret) "iori-migrate-material"))
          $api.migrationCASecret $api.database.connectionSecret $api.database.caSecret -}}
  {{- fail "the OpenBao API does not accept legacy API or PostgreSQL Secret settings" -}}
{{- end -}}
{{- if not (and (or (not (hasKey $api "materialBinaryFiles"))
                    (and (kindIs "map" $api.materialBinaryFiles) (empty $api.materialBinaryFiles)))
                (or (not (hasKey $api "controllerEnrollmentSecrets"))
                    (and (kindIs "slice" $api.controllerEnrollmentSecrets) (empty $api.controllerEnrollmentSecrets)))) -}}
  {{- fail "the OpenBao API does not accept api.materialBinaryFiles or api.controllerEnrollmentSecrets" -}}
{{- end -}}
{{- end -}}

{{- define "iori.validateApiPublicFiles" -}}
{{- $api := .Values.api -}}
{{- if not (kindIs "map" $api.materialFiles) -}}
  {{- fail "api.materialFiles must map filenames to public JSON" -}}
{{- end -}}
{{- range $name, $text := $api.materialFiles -}}
  {{- if not (and (has $name (list "config.json" "controller-profiles.json")) (kindIs "string" $text)) -}}
    {{- fail "the OpenBao API accepts only config.json and controller-profiles.json" -}}
  {{- end -}}
  {{- if ne $text (get (fromJson (toJson (dict "text" $text))) "text") -}}
    {{- fail (printf "api.materialFiles entry %q must be valid UTF-8 text" $name) -}}
  {{- end -}}
  {{- $decoded := mustFromJson $text -}}
  {{- if and (eq $name "config.json") (not (kindIs "map" $decoded)) -}}
    {{- fail "API config.json must contain a public JSON object" -}}
  {{- end -}}
  {{- $json := mustToJson $decoded -}}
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
                (eq (get $a "meta.helm.sh/release-name") (.release | default "bao-certificates"))
                (eq (get $a "meta.helm.sh/release-namespace") .namespace)) -}}
  {{- fail (printf "expected immutable public pins in %s/%s from %s" .namespace .name (.release | default "bao-certificates")) -}}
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

{{- define "iori.useProjectedPins" -}}
{{- if and (.Values.kindApplication | default dict).enabled (include "iori.kindUnifiedWALInstallation" .) -}}true{{- end -}}
{{- end -}}

{{- define "iori.baoPublicPins" -}}
{{- $tls := list "iori-api-to-proxy-client" "iori-controller-to-proxy-client" "iori-acl-controller-to-proxy-client" "iori-proxy-internal-client" -}}
{{- $signing := list "api-route-proof" "vault-projection-proof-signing" "delivery-proof" "workload-owner" -}}
{{- if include "iori.useProjectedPins" . -}}
  {{- $pins := dict -}}
  {{- range $role := concat $tls $signing -}}
    {{- $key := printf "%s.%s" $role (ternary "ed25519" "spki.sha256" (has $role $signing)) -}}
    {{- $_ := set $pins $key (printf "@iori-public:%s" $key) -}}
  {{- end -}}
  {{- $pins | mustToJson -}}
{{- else -}}
  {{- include "iori.baoPinRecord" (dict "namespace" "prt-iori" "name" "iori-certificates-public" "tls" $tls "signing" $signing) -}}
{{- end -}}
{{- end -}}

{{- define "iori.projectedPinMount" -}}
- {name: iori-public-pins, mountPath: /var/run/iori/public-pins, readOnly: true}
{{- end -}}

{{- define "iori.projectedPinVolume" -}}
- name: iori-public-pins
  configMap:
    name: iori-certificates-public
    optional: false
    items:
      {{- range $key := keys (include "iori.baoPublicPins" . | mustFromJson) | sortAlpha }}
      - {key: {{ $key }}, path: {{ $key }}}
      {{- end }}
      {{- if and (.Values.nativeJobs | default dict).enabled (dig "nativeEnrollment" "migration" (dict) (.Values.databaseOrder | default dict)) }}
      - {key: iori-api-migration-approval.ed25519, path: iori-api-migration-approval.ed25519}
      {{- end }}
{{- end -}}

{{- define "iori.kindWorkloadProfileValid" -}}
{{- if include "iori.useProjectedPins" .root -}}
  {{- $expected := required "missing protected delivery binding" .root.Values.kindApplication.deliveryProfile -}}
  {{- if and (hasPrefix "@iori-profile:" $expected) (eq $expected .value) -}}true{{- end -}}
{{- else if regexMatch `^sha256:[a-f0-9]{64}$` (.value | default "") -}}true{{- end -}}
{{- end -}}

{{- define "iori.kanameServerPins" -}}
{{- include "iori.baoPinRecord" (dict "namespace" "prt-kaname" "name" "kaname-server-public"
      "release" (ternary "kaname" "bao-certificates" (not (empty (include "iori.useProjectedPins" .)))) "tls" (list "kaname-server") "signing" (list)) -}}
{{- end -}}
