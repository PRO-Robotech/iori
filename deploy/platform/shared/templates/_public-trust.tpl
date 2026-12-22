{{/* An Issuer needs a PEM at install time, before its own namespace has
     any targets. Use the established Bundle in prt-openbao and match it to
     the sealed source. Never fall back to the catalogue on a missing target. */}}
{{- define "iori.trust.isCanonicalPEM" -}}
{{- if and (kindIs "string" .) (regexMatch `^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/]{64}\n)*([A-Za-z0-9+/]{4}){0,15}([A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)\n-----END CERTIFICATE-----$` .) -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.trust.source" -}}
{{- $cm := lookup "v1" "ConfigMap" "prt-trust-manager" "openbao-trust-source" | default dict -}}
{{- $m := $cm.metadata | default dict -}}
{{- $ann := $m.annotations | default dict -}}
{{- $labels := $m.labels | default dict -}}
{{- if not (and $cm.immutable (eq $m.name "openbao-trust-source") (eq $m.namespace "prt-trust-manager")
                $m.uid $m.resourceVersion (not $m.deletionTimestamp) (empty $m.ownerReferences) (empty $cm.binaryData)
                (eq (get $labels "app.kubernetes.io/managed-by") "Helm")
                (eq (get $ann "meta.helm.sh/release-name") "trust-manager")
                (eq (get $ann "meta.helm.sh/release-namespace") "prt-trust-manager")) -}}
  {{- fail "openbao-trust-source must be immutable and owned by Helm release trust-manager" -}}
{{- end -}}
{{- if or (not $cm.data) (ne (get $ann "iori.pro-robotech.io/openbao-pki-uid") $m.uid)
          (ne (get $ann "iori.pro-robotech.io/openbao-pki-sha256") (mustToJson $cm.data | sha256sum)) -}}
  {{- fail "OpenBao trust source UID or digest does not match its sealed contents" -}}
{{- end -}}
{{- range $key, $pem := $cm.data -}}
  {{- if not (include "iori.trust.isCanonicalPEM" $pem) -}}
    {{- fail (printf "OpenBao trust source requires one canonical CA without a trailing LF for %s" $key) -}}
  {{- end -}}
{{- end -}}
{{- $cm.data | mustToJson -}}
{{- end -}}

{{- define "iori.trust.target" -}}
{{- $name := include "iori.trust.name" .key -}}
{{- $cm := lookup "v1" "ConfigMap" "prt-openbao" $name | default dict -}}
{{- $m := $cm.metadata | default dict -}}
{{- $labels := $m.labels | default dict -}}
{{- $annotations := $m.annotations | default dict -}}
{{- $owners := $m.ownerReferences | default list -}}
{{- $owner := first $owners | default dict -}}
{{- $data := $cm.data | default dict -}}
{{- $pem := get $data (include "iori.trust.key" .key) -}}
{{- if not (and (eq $m.name $name) (eq $m.namespace "prt-openbao") $m.uid $m.resourceVersion
                (not $m.deletionTimestamp) (empty $cm.binaryData) (not $cm.immutable)
                (eq (len $owners) 1) (eq $owner.kind "Bundle") (eq $owner.apiVersion "trust.cert-manager.io/v1alpha1")
                (eq $owner.name $name) $owner.uid $owner.controller $owner.blockOwnerDeletion
                (eq (get $labels "trust.cert-manager.io/bundle") $name)
                (eq (len $data) 1) (kindIs "string" $pem) (eq (get $annotations "trust.cert-manager.io/hash") (sha256sum $pem))) -}}
  {{- fail (printf "expected the current trust-manager Bundle target prt-openbao/%s" $name) -}}
{{- end -}}
{{- if not (and (include "iori.trust.isCanonicalPEM" $pem)
                (eq $pem (get .source .key))) -}}
  {{- fail (printf "Bundle %s does not match the single sealed CA for %s" $name .key) -}}
{{- end -}}
{{- $pem -}}
{{- end -}}

{{- define "iori.trust.pem" -}}
{{- include "iori.trust.target" (dict "key" . "source" (include "iori.trust.source" . | mustFromJson)) -}}
{{- end -}}

{{- define "iori.platform.publicPKI" -}}
{{- $source := include "iori.trust.source" . | mustFromJson -}}
{{- if not (deepEqual (keys $source | sortAlpha) (sortAlpha .)) -}}
  {{- fail "openbao-trust-source has unexpected public CA keys" -}}
{{- end -}}
{{- $pki := dict -}}
{{- range $key := . -}}
  {{- $_ := set $pki $key (include "iori.trust.target" (dict "key" $key "source" $source)) -}}
{{- end -}}
{{- $pki | mustToJson -}}
{{- end -}}

{{- define "iori.platform.pkiKeys" -}}
{{- $inventory := .Files.Get "files/platform/inventory.yaml" | fromYaml -}}
{{- $certificateLocations := dict -}}
{{- $webhookNamespaces := dict "cnpg-webhook" "prt-cnpg" "victoria-webhook" "prt-observability"
      "kyverno-admission" "prt-kyverno" "kyverno-cleanup" "prt-kyverno" -}}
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
    {{- if or (hasKey $webhookNamespaces $role) (eq $cert.authority "root") -}}
      {{- if not (and (eq (get $webhookNamespaces $role) $inventoryNamespace) (eq $cert.authority "root")
                      (eq $usage "server auth") (not $cert.controlPlane) (not (empty $cert.dnsNames))
                      (empty $cert.commonName) (empty $cert.uris) (empty $cert.ipAddresses)) -}}
        {{- fail (printf "%s requires the pinned webhook namespace, system issuer and a DNS-only server profile" $location) -}}
      {{- end -}}
      {{- $_ := unset $webhookNamespaces $role -}}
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
  {{- end -}}
{{- end -}}
{{- if $webhookNamespaces -}}
  {{- fail "the system issuer requires all four platform webhooks" -}}
{{- end -}}
{{- keys (include "iori.trust.distribution" . | mustFromJson) | sortAlpha | mustToJson -}}
{{- end -}}

{{- define "iori.platform.pki" -}}
{{- include "iori.platform.publicPKI" (include "iori.platform.pkiKeys" . | mustFromJson) -}}
{{- end -}}

{{/* The native Job registration is sealed by the OpenBao installation
     that installs the two order-specific database client issuer roles. */}}
{{- define "iori.cnpgTenantMigrationInstalled" -}}
{{- $name := "openbao-native-job-public" -}}
{{- $record := lookup "v1" "ConfigMap" "prt-openbao" $name | default dict -}}
{{- if $record -}}
  {{- $meta := $record.metadata | default dict -}}
  {{- $values := $record.data | default dict -}}
  {{- $key := get $values "job-owner.ed25519" -}}
  {{- if not (and (eq $record.apiVersion "v1") (eq $record.kind "ConfigMap") (eq $record.immutable true)
                  (eq $meta.name $name) (eq $meta.namespace "prt-openbao") $meta.uid $meta.resourceVersion
                  (empty $meta.deletionTimestamp) (empty $meta.ownerReferences) (empty $record.binaryData)
                  (eq (dig "annotations" "meta.helm.sh/release-name" "" $meta) "openbao")
                  (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $meta) "prt-openbao")
                  (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")
                  (eq (len $values) 1) (kindIs "string" $key)
                  (regexMatch `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$` $key) (ne $key (repeat 43 "A"))) -}}
    {{- fail "the CNPG migration bootstrap requires the sealed OpenBao native Job installation" -}}
  {{- end -}}
  true
{{- end -}}
{{- end -}}
