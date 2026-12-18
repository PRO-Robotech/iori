{{- define "iori.platform.publicPKI" -}}
{{- $pkiKeys := . -}}
{{- $bundles := dict -}}
{{- $bundleKeys := dict "openbao-ca" (list "ca.crt") "openbao-pki" $pkiKeys -}}
{{- range $name, $keys := $bundleKeys -}}
  {{- $ca := lookup "v1" "ConfigMap" "prt-openbao" $name | default dict -}}
  {{- $metadata := $ca.metadata | default dict -}}
  {{- $annotations := $metadata.annotations | default dict -}}
  {{- $labels := $metadata.labels | default dict -}}
  {{- if not (and $ca.immutable (eq $metadata.name $name) (eq $metadata.namespace "prt-openbao")
                  (not $metadata.deletionTimestamp) $metadata.uid $metadata.resourceVersion (empty $metadata.ownerReferences)
                  (eq (get $annotations "meta.helm.sh/release-name") "openbao")
                  (eq (get $annotations "meta.helm.sh/release-namespace") "prt-openbao")
                  (eq (get $labels "app.kubernetes.io/managed-by") "Helm") (empty $ca.binaryData)) -}}
    {{- fail (printf "ConfigMap prt-openbao/%s must be immutable and owned by Helm release openbao" $name) -}}
  {{- end -}}
  {{- $data := $ca.data | default dict -}}
  {{- if ne (len $data) (len $keys) -}}
    {{- fail (printf "ConfigMap prt-openbao/%s has unexpected public CA keys" $name) -}}
  {{- end -}}
  {{- range $key := $keys -}}
    {{- if not (regexMatch `^(-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*)+$` (get $data $key | trim)) -}}
      {{- fail (printf "ConfigMap prt-openbao/%s requires a public PEM certificate in %s" $name $key) -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := set $bundles $name $data -}}
{{- end -}}
{{- $pki := get $bundles "openbao-pki" -}}
{{- $transportCA := get (get $bundles "openbao-ca") "ca.crt" -}}
{{- if ne $transportCA (get $pki "openbao-server.ca.crt") -}}
  {{- fail "OpenBao service trust must match the platform openbao-server issuing CA" -}}
{{- end -}}
{{- $pki | mustToJson -}}
{{- end -}}

{{- define "iori.platform.pkiKeys" -}}
{{- $inventory := .Files.Get "files/platform/inventory.yaml" | fromYaml -}}
{{- $pkiKeys := list "root.crt" "operator-client.ca.crt" -}}
{{- $certificateLocations := dict -}}
{{- $usageSuffixes := dict "client auth" "-client" "server auth" "-server" "code signing" "-signer" "" "-signer" -}}
{{- range $inventoryNamespace, $inventoryProfile := $inventory -}}
  {{- range $role, $cert := $inventoryProfile.certificates -}}
    {{- $location := printf "bao-certificates inventory %s/%s" $inventoryNamespace $role -}}
    {{- $name := required (printf "%s requires certificateName" $location) $cert.certificateName -}}
    {{- if not (and (kindIs "string" $name) (le (len $name) 253) (regexMatch `^tls-[a-z0-9]+(-[a-z0-9]+)+$` $name)) -}}
      {{- fail (printf "%s certificateName must be a lowercase DNS name with the tls- prefix" $location) -}}
    {{- end -}}
    {{- $usage := get $cert "usage" -}}
    {{- if not (and (kindIs "string" $usage) (hasKey $usageSuffixes $usage)) -}}
      {{- fail (printf "%s usage must be client auth, server auth, code signing, or empty for digital signature" $location) -}}
    {{- end -}}
    {{- if and (hasKey $cert "controlPlane") (not (kindIs "bool" $cert.controlPlane)) -}}
      {{- fail (printf "%s controlPlane must be a boolean" $location) -}}
    {{- end -}}
    {{- if and $cert.controlPlane (ne $usage "server auth") -}}
      {{- fail (printf "%s controlPlane requires server auth and adds client auth" $location) -}}
    {{- end -}}
    {{- $suffix := ternary "-peer" (get $usageSuffixes $usage) (default false $cert.controlPlane) -}}
    {{- if not (hasSuffix $suffix $name) -}}
      {{- fail (printf "%s certificateName %q must end in %s for its usages and controlPlane" $location $name $suffix) -}}
    {{- end -}}
    {{- if hasKey $certificateLocations $name -}}
      {{- fail (printf "%s certificateName %q is also used by %s" $location $name (get $certificateLocations $name)) -}}
    {{- end -}}
    {{- $_ := set $certificateLocations $name $location -}}
    {{- $pkiKeys = append $pkiKeys (printf "%s.ca.crt" $cert.authority) | uniq -}}
    {{- if hasSuffix "-postgres" $cert.authority -}}
      {{- $pkiKeys = append $pkiKeys (printf "%s.anchor.crt" $cert.authority) | uniq -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $pkiKeys | mustToJson -}}
{{- end -}}

{{- define "iori.platform.pki" -}}
{{- include "iori.platform.publicPKI" (include "iori.platform.pkiKeys" . | mustFromJson) -}}
{{- end -}}
