{{- define "iori.portalNames" -}}
{{- if hasKey . "loginOnlyPurpose" -}}
  {{- if not (and .loginOnly (kindIs "string" .loginOnlyPurpose) (has .loginOnlyPurpose (list "vault" "kaname-catalog"))) -}}
    {{- fail "portal.loginOnlyPurpose requires loginOnly and must be vault or kaname-catalog" -}}
  {{- end -}}
{{- end -}}
{{- if not .loginOnly -}}
  {{- dict "service" "iori-portal" | toJson -}}
{{- else if eq (.loginOnlyPurpose | default "vault") "kaname-catalog" -}}
  {{- dict "service" "iori-kaname-portal" | toJson -}}
{{- else -}}
  {{- dict "service" "iori-vault-portal" | toJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.portalClientID" -}}
{{- $root := .root -}}
{{- $name := .receipt -}}
{{- $namespace := $root.Release.Namespace -}}
{{- if not (and (kindIs "string" $name) (regexMatch `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$` $name)
                .issuer .audience .origin .apiOrigin .release $root.Values.installationId) -}}
  {{- fail "portal OAuth requires a public receipt name and exact installation, release, issuer, audience and origins" -}}
{{- end -}}
{{- $receipt := lookup "v1" "ConfigMap" $namespace $name | default dict -}}
{{- $meta := $receipt.metadata | default dict -}}
{{- $data := $receipt.data | default dict -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- if not (and (eq $receipt.apiVersion "v1") (eq $receipt.kind "ConfigMap") $receipt.immutable
                (eq $meta.name $name) (eq $meta.namespace $namespace) $meta.uid (not $meta.deletionTimestamp)
                (empty $receipt.binaryData) (eq (len $data) 1)
                (eq (get ($meta.labels | default dict) "iori.pro-robotech.io/installation-id") $root.Values.installationId)
                (eq (get $annotations "iori.pro-robotech.io/portal-release") .release)
                (eq (get $annotations "iori.pro-robotech.io/kaname-issuer") .issuer)
                (eq (get $annotations "iori.pro-robotech.io/kaname-audience") .audience)
                (eq (get $annotations "iori.pro-robotech.io/portal-oauth-callback") (printf "%s/cli/v1/oauth/callback" .origin))
                (eq (get $annotations "iori.pro-robotech.io/portal-api-origin") .apiOrigin)
                (regexMatch `^oic-[0-9abcdefghjkmnpqrstvwxyz]{17}$` (get $data "client-id"))) -}}
  {{- fail "portal OAuth requires an immutable public receipt bound to this installation, release, issuer, audience and callback" -}}
{{- end -}}
{{- get $data "client-id" -}}
{{- end -}}

{{- define "iori.vaultPortalClientIDs" -}}
{{- $root := .root -}}
{{- $enrollment := $root.Values.vaultRoute.portalEnrollment -}}
{{- $portal := $root.Values.portal | default dict -}}
{{- if not (and $root.Values.vaultRoute.enabled (kindIs "map" $enrollment) (eq (len $enrollment) 3)
                $enrollment.receiptName $enrollment.portalOrigin $enrollment.portalRelease
                $portal.enabled (not $portal.loginOnly) $portal.oauthReceipt) -}}
  {{- fail "vaultRoute.portalEnrollment requires distinct public receipts and origins for the primary and Vault portals" -}}
{{- end -}}
{{- $publicRelease := $portal.externalRelease | default $root.Release.Name -}}
{{- if not (and (eq $portal.kaname.issuer .issuer) (ne $portal.kaname.audience .audience)
                (ne $portal.origin $enrollment.portalOrigin) (ne $portal.oauthReceipt $enrollment.receiptName)
                (ne $publicRelease $enrollment.portalRelease)) -}}
  {{- fail "the two portal enrollments must use the same issuer with distinct releases, origins, audiences and receipts" -}}
{{- end -}}
{{- $common := dict "root" $root "issuer" .issuer "apiOrigin" $portal.apiOrigin -}}
{{- $public := include "iori.portalClientID" (merge (dict "receipt" $portal.oauthReceipt "audience" $portal.kaname.audience
      "origin" $portal.origin "release" $publicRelease) $common) -}}
{{- $vault := include "iori.portalClientID" (merge (dict "receipt" $enrollment.receiptName "audience" .audience
      "origin" $enrollment.portalOrigin "release" $enrollment.portalRelease) $common) -}}
{{- if eq $public $vault -}}
  {{- fail "the two enrollments must have independent OAuth client IDs" -}}
{{- end -}}
{{- dict "public" $public "vault" $vault | toJson -}}
{{- end -}}

{{- define "iori.bindVaultPortalClient" -}}
{{- if and .kaname.portalClientId (ne .kaname.portalClientId .clientIDs.vault) -}}
  {{- fail "the configured Vault OAuth client differs from its enrollment" -}}
{{- end -}}
{{- $bindings := .bindings.clientBindings | default dict -}}
{{- if not (kindIs "map" $bindings) -}}
  {{- fail "Vault clientBindings must be a map" -}}
{{- end -}}
{{- if and (hasKey $bindings .clientIDs.public) (ne (get $bindings .clientIDs.public) .clientIDs.vault) -}}
  {{- fail "the configured public OAuth client binding differs from its enrollment" -}}
{{- end -}}
{{- $_ := set .kaname "portalClientId" .clientIDs.vault -}}
{{- $_ := set $bindings .clientIDs.public .clientIDs.vault -}}
{{- $_ := set .bindings "clientBindings" $bindings -}}
{{- end -}}

{{- define "iori.requireExternalPortal" -}}
{{- $portal := .Values.portal -}}
{{- $release := $portal.externalRelease -}}
{{- $namespace := .Release.Namespace -}}
{{- if not (and $portal.enabled .Values.api.enabled (not $portal.loginOnly)
                (not (hasKey $portal "certificates")) (not (hasKey $portal "publicFiles"))
                (kindIs "string" $release) (ne $release .Release.Name)
                (regexMatch `^[a-z0-9]([a-z0-9-]{0,51}[a-z0-9])?$` $release)
                (kindIs "map" $portal.kaname) (not (hasKey $portal.kaname "clientId"))) -}}
  {{- fail "portal.externalRelease requires an API release and the separately installed public portal profile" -}}
{{- end -}}
{{- $name := "iori-portal" -}}
{{- $deployment := lookup "apps/v1" "Deployment" $namespace $name -}}
{{- $service := lookup "v1" "Service" $namespace $name -}}
{{- $policy := lookup "networking.k8s.io/v1" "NetworkPolicy" $namespace $name -}}
{{- range $object := list $deployment $service $policy -}}
  {{- $meta := get ($object | default dict) "metadata" | default dict -}}
  {{- if not (and $meta.uid (not $meta.deletionTimestamp)
      (eq (dig "annotations" "meta.helm.sh/release-name" "" $meta) $release)
      (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $meta) $namespace)
      (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")) -}}
    {{- fail "portal.externalRelease must own the installed iori-portal Deployment, Service and NetworkPolicy" -}}
  {{- end -}}
{{- end -}}
{{- $desired := int $deployment.spec.replicas -}}
{{- $status := $deployment.status | default dict -}}
{{- $labels := dict "app.kubernetes.io/name" $name "app.kubernetes.io/instance" $name -}}
{{- if not (and (eq $desired 1) (eq (int $status.observedGeneration) (int $deployment.metadata.generation))
                (eq (int $status.updatedReplicas) $desired) (eq (int $status.readyReplicas) $desired) (eq (int $status.availableReplicas) $desired)
                (deepEqual $service.spec.selector $labels) (deepEqual $policy.spec.podSelector.matchLabels $labels)) -}}
  {{- fail "portal.externalRelease requires the ready public portal and its matching Service and NetworkPolicy selectors" -}}
{{- end -}}
{{- $peer := dig "peers" "ingress" (dict) $portal -}}
{{- $rule := first ($policy.spec.ingress | default list) | default dict -}}
{{- $source := first ($rule.from | default list) | default dict -}}
{{- $port := first ($rule.ports | default list) | default dict -}}
{{- if not (and $peer.namespace $peer.podLabels (eq (toString $port.port) "8443") (eq $port.protocol "TCP")
                (deepEqual (dig "podSelector" "matchLabels" (dict) $source) $peer.podLabels)
                (eq (dig "namespaceSelector" "matchLabels" "kubernetes.io/metadata.name" "" $source) $peer.namespace)) -}}
  {{- fail "portal.externalRelease must accept traffic from the configured Gateway proxy" -}}
{{- end -}}
{{- $_ := include "iori.portalClientID" (dict "root" . "receipt" $portal.oauthReceipt "issuer" $portal.kaname.issuer
    "audience" $portal.kaname.audience "origin" $portal.origin "apiOrigin" $portal.apiOrigin "release" $release) -}}
{{- end -}}

{{- define "iori.standalonePortalCertificate" -}}
{{- $name := .name -}}
{{- $lane := .lane -}}
{{- $label := `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$` -}}
{{- if not (and (kindIs "string" $name) (regexMatch $label $name)) -}}
  {{- fail (printf "portal.certificates.%s requires a Certificate name" $lane) -}}
{{- end -}}
{{- $certificate := lookup "cert-manager.io/v1" "Certificate" .namespace $name | default dict -}}
{{- $spec := $certificate.spec | default dict -}}
{{- $issuerRef := $spec.issuerRef | default dict -}}
{{- $usage := ternary "server auth" "client auth" (eq $lane "https") -}}
{{- $oppositeUsage := ternary "client auth" "server auth" (eq $lane "https") -}}
{{- if not (and (eq $certificate.apiVersion "cert-manager.io/v1") (eq $certificate.kind "Certificate")
                (eq (dig "metadata" "name" "" $certificate) $name) (eq (dig "metadata" "namespace" "" $certificate) .namespace)
                (dig "metadata" "uid" "" $certificate) (not (dig "metadata" "deletionTimestamp" "" $certificate))
                (regexMatch $label ($spec.secretName | default ""))
                (eq (dig "privateKey" "rotationPolicy" "" $spec) "Always")
                (kindIs "slice" $spec.usages) (has $usage $spec.usages) (not (has $oppositeUsage $spec.usages))
                (not $spec.isCA) (eq $issuerRef.kind "Issuer") (eq $issuerRef.group "cert-manager.io")
                (regexMatch $label ($issuerRef.name | default ""))) -}}
  {{- fail (printf "portal.certificates.%s requires a cert-manager Certificate with a dedicated %s key and rotationPolicy Always" $lane $usage) -}}
{{- end -}}
{{- $issuer := lookup "cert-manager.io/v1" "Issuer" .namespace $issuerRef.name | default dict -}}
{{- $vault := dig "spec" "vault" (dict) $issuer -}}
{{- if not (and (eq $issuer.apiVersion "cert-manager.io/v1") (eq $issuer.kind "Issuer")
                (eq (dig "metadata" "name" "" $issuer) $issuerRef.name) (eq (dig "metadata" "namespace" "" $issuer) .namespace)
                (dig "metadata" "uid" "" $issuer) (not (dig "metadata" "deletionTimestamp" "" $issuer))
                (eq $vault.server "https://openbao.prt-openbao.svc.cluster.local:8200")
                (regexMatch `^pki-[a-z0-9-]+/sign/[a-z0-9-]+$` ($vault.path | default ""))
                (eq (dig "auth" "kubernetes" "mountPath" "" $vault) "/v1/auth/k8s-kind")
                (dig "auth" "kubernetes" "serviceAccountRef" "name" "" $vault)) -}}
  {{- fail (printf "portal.certificates.%s requires an installed OpenBao-backed cert-manager Issuer" $lane) -}}
{{- end -}}
{{- dict "secretName" $spec.secretName | toJson -}}
{{- end -}}

{{- define "iori.standalonePortalAgentHCL" -}}
log_level = "warn"
exit_after_auth = true

vault {
  address = "https://openbao.prt-openbao.svc.cluster.local:8200"
  ca_cert = "/etc/iori-openbao-agent/ca.crt"
}

auto_auth {
  method "kubernetes" {
    mount_path = "auth/k8s-kind"
    config = {
      role = {{ printf "%s-reader" .name | quote }}
      token_path = "/etc/iori-openbao-identity/token"
    }
  }
}

template_config {
  exit_on_retry_failure = true
}

{{- $path := printf "platform-secrets/data/prt-iori/standalone-portal/%s/v1/credentials" .name }}
{{- $check := printf `{{ $credential := .Data.data }}{{ if or (ne (printf "%%v" .Data.metadata.version) "1") .Data.metadata.destroyed .Data.metadata.deletion_time (ne $credential.client_id %q) (not (sprig_regexMatch "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" $credential.client_secret)) }}{{ sprig_fail "OpenBao credentials do not match the standalone portal receipt" }}{{ end }}{{ $credential.client_secret }}` .clientID }}
template {
  destination = {{ printf "%s/oauth-client-secret" .mount | quote }}
  contents = {{ printf "{{ with secret %q }}%s{{ end }}" $path $check | quote }}
  create_dest_dirs = false
  error_on_missing_key = true
  perms = "0400"
  backup = false
}
{{- end -}}

{{- define "iori.standalonePortalAgent" -}}
{{- $role := printf "%s-reader" .name -}}
{{- $data := dict "agent.hcl" (include "iori.standalonePortalAgentHCL" .) "ca.crt" (include "iori.openBaoAgentCA" .root) -}}
{{- $name := printf "%s-agent-%s" $role (toJson $data | sha256sum | trunc 12) -}}
{{- $config := dict "apiVersion" "v1" "kind" "ConfigMap" "metadata" (dict "name" $name "namespace" .root.Release.Namespace)
                    "immutable" true "data" $data -}}
{{- $mount := include "iori.openBaoKeysMount" . -}}
{{- $container := include "iori.openBaoAgentContainer" (dict "root" .root "mount" $mount "oauth" (dict)) | fromYaml -}}
{{- $mounts := list -}}
{{- range $container.volumeMounts -}}
  {{- if ne .name "openbao-keys" -}}{{- $mounts = append $mounts . -}}{{- end -}}
{{- end -}}
{{- $_ := set $container "volumeMounts" (append $mounts (dict "name" "portal-oauth" "mountPath" .mount)) -}}
{{- $volumes := list -}}
{{- range (include "iori.openBaoAgentVolumes" (dict "name" $name "role" $role "oauth" (dict)) | fromYamlArray) -}}
  {{- if ne .name "openbao-keys" -}}{{- $volumes = append $volumes . -}}{{- end -}}
{{- end -}}
{{- $volumes = append $volumes (dict "name" "portal-oauth" "emptyDir" (dict "medium" "Memory" "sizeLimit" "1Mi")) -}}
{{- dict "configMap" $config "container" $container "volumes" $volumes | toJson -}}
{{- end -}}
