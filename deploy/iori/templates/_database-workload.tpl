{{- define "iori.databaseWorkloadProfile" -}}
{{- $root := .root -}}
{{- $values := $root.Values.proxy.databaseWorkload -}}
{{- if not (and .guard $root.Values.proxy.workloadDelivery.enabled $root.Values.api.baoCertificates.enabled
                (include "iori.kindUnifiedWALInstallation" $root) $root.Values.databaseOrder.bootstrap
                (eq $root.Release.Name "iori") (eq $root.Release.Namespace "prt-iori")) -}}
  {{- fail "proxy.databaseWorkload requires the unified OpenBao Kind release with the workload guard, delivery and database order bootstrap" -}}
{{- end -}}
{{- range $key := keys $values -}}
  {{- if not (has $key (list "enabled" "componentId")) -}}
    {{- fail (printf "proxy.databaseWorkload does not accept %s" $key) -}}
  {{- end -}}
{{- end -}}
{{- if not (and (kindIs "string" $values.componentId) (regexMatch `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$` $values.componentId)) -}}
  {{- fail "proxy.databaseWorkload requires an exact componentId" -}}
{{- end -}}
{{- $mount := "/var/run/iori/database-workload" -}}
{{- $name := "iori-database-workload" -}}
{{- $metaPort := 19443 -}}
{{- $providerPort := 20443 -}}
{{- $proxyURI := "spiffe://iori-kind.local/owners/iori-proxy" -}}
{{- $metadataOrigin := printf "https://iori-vault-workload-route.prt-iori.svc.cluster.local:%d" $metaPort -}}
{{- $providerOrigin := printf "https://iori-controller-native-create.prt-iori.svc.cluster.local:%d" $providerPort -}}
{{- $api := get $root.Values.api.materialFiles "config.json" | mustFromJson -}}
{{- $authorities := dig "runtime" "kanameAuthorities" (dict) $api -}}
{{- $pins := include "iori.kanamePublicationPins" (dict "image" $root.Values.api.kanamePublicationImage
      "adapter" $root.Values.kindApplication.images.adapter "receipt" (lookup "v1" "ConfigMap" "prt-kaname" "kaname-publication-receipt")
      "deployment" (lookup "apps/v1" "Deployment" "prt-kaname" "kaname")) | mustFromJson -}}
{{- $leaves := dict "metadata" "iori-proxy-server" "verifier" "iori-proxy-to-database-metadata-client"
      "provider" "iori-proxy-to-database-provider-client" "registration" "iori-proxy-to-database-registration-client"
      "iam" "iori-proxy-to-database-iam-client" "binding" "iori-proxy-to-database-binding-lease-client"
      "data" "iori-proxy-to-database-data-lease-client" -}}
{{- $cas := dict "metadata-client-ca.crt" "proxy-client" "backend-ca.crt" "backend-servers" "kaname-ca.crt" "kaname-server"
      "openbao-serving-ca.crt" "openbao-server" "openbao-data-client-ca.crt" "d5-binding-client" -}}
{{- $sources := include "iori.baoProxyTLS" (dict "root" $root "leaves" $leaves "authorities" $cas) | fromJsonArray -}}
{{- $sources = concat $sources (include "iori.caBundleSources" (dict "openbao-root.crt" "root.crt") | fromJsonArray) -}}
{{- /* The remote leaves and the verifier pin are public. Their private keys remain with their respective callers. */ -}}
{{- $public := list "declaration.crt" "provisioner.crt" "verifier-leaf.crt" "provider-server.crt" "lease-server.crt" "openbao-server-chain.crt" -}}
{{- $pinsMap := lookup "v1" "ConfigMap" $root.Release.Namespace "iori-database-workload-public" | default dict -}}
{{- if not (and $pinsMap.immutable (dig "metadata" "uid" "" $pinsMap) (not (dig "metadata" "deletionTimestamp" "" $pinsMap)) (empty $pinsMap.binaryData)
                (deepEqual (sortAlpha (keys ($pinsMap.data | default dict))) (sortAlpha $public))) -}}
  {{- fail "proxy.databaseWorkload requires the installed immutable iori-database-workload-public certificate record" -}}
{{- end -}}
{{- $publicItems := list -}}
{{- range $path := $public -}}
  {{- $cert := get $pinsMap.data $path -}}
  {{- if not (and (kindIs "string" $cert)
                (regexMatch `^(-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*)+$` $cert)
                (or (eq $path "openbao-server-chain.crt") (eq (len (regexFindAll "BEGIN CERTIFICATE" $cert -1)) 1))) -}}
    {{- fail (printf "proxy.databaseWorkload public record requires the certificate in %s" $path) -}}
  {{- end -}}
  {{- $publicItems = append $publicItems (dict "key" $path "path" $path) -}}
{{- end -}}
{{- $sources = append $sources (dict "configMap" (dict "name" "iori-database-workload-public" "items" $publicItems)) -}}
{{- $leaseReceipt := lookup "v1" "ConfigMap" $root.Release.Namespace "iori-d5-lease-key" | default dict -}}
{{- if not (and $leaseReceipt.immutable (dig "metadata" "uid" "" $leaseReceipt) (not (dig "metadata" "deletionTimestamp" "" $leaseReceipt))
                 (eq (dig "data" "phase" "" $leaseReceipt) "ready")
                 (eq (dig "metadata" "annotations" "iori.pro-robotech.io/installation-id" "" $leaseReceipt) $root.Values.installationId)
                 (regexMatch `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$` (dig "data" "ed25519" "" $leaseReceipt))) -}}
  {{- fail "proxy.databaseWorkload requires the ready D5 lease key receipt for this installation" -}}
{{- end -}}
{{- $sources = append $sources (dict "configMap" (dict "name" "iori-d5-lease-key" "items" (list (dict "key" "ed25519" "path" "lease-public.ed25519")))) -}}
{{- $sources = append $sources (dict "configMap" (dict "name" "iori-api-config" "items" (list (dict "key" "kaname-api.pb" "path" "kaname-api.pb")))) -}}
{{- range $purpose := list "binding" "data" -}}
  {{- $sources = append $sources (dict "serviceAccountToken" (dict "audience" (printf "iori://kind/iori-database-%s-probe" $purpose)
        "path" (printf "%s-probe-token" $purpose) "expirationSeconds" 600)) -}}
{{- end -}}
{{- $tls := dict -}}
{{- range $role, $ca := dict "verifier" "backend-ca.crt" "provider" "backend-ca.crt" "registration" "kaname-ca.crt" "iam" "kaname-ca.crt" -}}
  {{- $_ := set $tls $role (dict "certificateFile" (printf "%s/%s.crt" $mount $role) "keyFile" (printf "%s/%s.key" $mount $role)
        "caFile" (printf "%s/%s" $mount $ca)) -}}
{{- end -}}
{{- $metadataListen := dict "address" (printf ":%d" $metaPort) "certificateFile" (printf "%s/metadata.crt" $mount)
      "keyFile" (printf "%s/metadata.key" $mount) "clientCAFile" (printf "%s/metadata-client-ca.crt" $mount) -}}
{{- $peers := list
      (dict "role" "declaration" "uri" "spiffe://iori-kind.local/database-workload/declaration" "certificateFile" (printf "%s/declaration.crt" $mount))
      (dict "role" "workload-provisioner" "uri" "spiffe://iori-kind.local/database-workload/provisioner" "certificateFile" (printf "%s/provisioner.crt" $mount))
      (dict "role" "workload-verifier" "uri" "spiffe://iori-kind.local/database-workload/verifier" "certificateFile" (printf "%s/verifier-leaf.crt" $mount)) -}}
{{- $kanameAddress := "kaname-internal.prt-kaname.svc.cluster.local:9091" -}}
{{- $kanameURI := "spiffe://kaname.local/ns/prt-kaname/sa/kaname" -}}
{{- $registration := dict "address" $kanameAddress "peerUri" $kanameURI "tls" $tls.registration -}}
{{- $iam := dict "address" $kanameAddress "peerUri" $kanameURI "tls" $tls.iam -}}
{{- $kaname := dict "sourceRevision" $authorities.sourceRevision "descriptorSha256" $authorities.descriptorSha256
      "descriptorFile" (printf "%s/kaname-api.pb" $mount) "registration" $registration -}}
{{- $lease := dict "origin" "https://iori-openbao-binding-lease.prt-iori.svc.cluster.local" "peerUri" "spiffe://iori-kind.local/owners/iori-openbao-binding-lease"
      "servingCertificateFile" (printf "%s/lease-server.crt" $mount) "leasePublicKeyFile" (printf "%s/lease-public.ed25519" $mount)
      "clientCertificateFile" (printf "%s/data.crt" $mount) "clientKeyFile" (printf "%s/data.key" $mount) -}}
{{- $data := dict "vaultPathPrefix" "iori-database/data/orders" "rootCAFile" (printf "%s/openbao-root.crt" $mount)
      "servingCAFile" (printf "%s/openbao-serving-ca.crt" $mount) "servingCertificateFile" (printf "%s/openbao-server-chain.crt" $mount)
      "clientCAFile" (printf "%s/openbao-data-client-ca.crt" $mount) "kubernetesCAFile" (printf "%s/kube-ca.crt" $mount)
      "kubernetesTokenFile" (printf "%s/kube-token" $mount) "probeTokenFile" (printf "%s/data-probe-token" $mount) "lease" $lease -}}
{{- $cfg := dict "version" 1 "installationId" $root.Values.installationId "componentId" $values.componentId
      "guardConfigFile" (printf "%s/config.json" .guard.mount) "kaname" $kaname "iam" $iam
      "modelRevision" $pins.modelRevision "modelDigest" $pins.modelDigest "metadataListen" $metadataListen
      "metadataPeers" $peers "metadataVerifier" (dict "origin" $metadataOrigin "peerUri" $proxyURI "tls" $tls.verifier)
      "provider" (dict "origin" $providerOrigin "peerUri" "spiffe://iori-kind.local/owners/iori-database-provider" "tls" $tls.provider)
      "providerCertificateFile" (printf "%s/provider-server.crt" $mount) "bindingProbeTokenFile" (printf "%s/binding-probe-token" $mount)
      "bindingClientCertificateFile" (printf "%s/binding.crt" $mount) "bindingClientKeyFile" (printf "%s/binding.key" $mount) "data" $data -}}
{{- $egress := list
      (dict "to" (list (dict "podSelector" (dict "matchLabels" (include "iori.workloadGuardLabels" $root | fromJson))))
            "ports" (list (dict "protocol" "TCP" "port" $metaPort)))
      (dict "to" (list (dict "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "iori-controller" "app.kubernetes.io/instance" "iori-controller"))))
            "ports" (list (dict "protocol" "TCP" "port" $providerPort)))
      (dict "to" (list (dict "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "iori-openbao-binding-lease"))))
            "ports" (list (dict "protocol" "TCP" "port" 8443))) -}}
{{- dict "name" $name "mode" "openbao-database-workload" "mount" $mount "config" $cfg "port" $metaPort
      "files" (dict) "materialKind" "ConfigMap" "tlsLeaf" "tls-iori-proxy-server" "projectedSources" $sources
      "kubernetesToken" true "egress" $egress | toJson -}}
{{- end -}}
