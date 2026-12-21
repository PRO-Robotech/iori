{{/* Native Environment enrollment creates this KV v2 mount in the assigned OpenBao namespace. */}}
{{- define "iori.databaseBindingMount" -}}iori-d5-kv{{- end -}}

{{- define "iori.databaseMetadataPort" -}}19443{{- end -}}
{{- define "iori.databaseMetadataOrigin" -}}
  {{- printf "https://iori-vault-workload-route.prt-iori.svc.cluster.local:%s" (include "iori.databaseMetadataPort" .) -}}
{{- end -}}

{{- define "iori.cnpgKindProjectionPinMount" -}}/var/run/iori/cnpg-projection-pin{{- end -}}
{{- define "iori.cnpgKindProjectionPinKey" -}}target-server.spki.sha256{{- end -}}
{{- define "iori.cnpgKindProjectionPinFile" -}}
{{- printf "%s/%s" (include "iori.cnpgKindProjectionPinMount" .) (include "iori.cnpgKindProjectionPinKey" .) -}}
{{- end -}}

{{- define "iori.databaseWorkloadProfile" -}}
{{- $root := .root -}}
{{- $values := $root.Values.proxy.databaseWorkload -}}
{{- if not (and .guard $root.Values.proxy.workloadDelivery.enabled $root.Values.api.baoCertificates.enabled
                (include "iori.kindUnifiedWALInstallation" $root) $root.Values.databaseOrder.bootstrap
                (eq $root.Release.Name "iori") (eq $root.Release.Namespace "prt-iori")) -}}
  {{- fail "proxy.databaseWorkload requires the unified OpenBao Kind release with the workload guard, delivery and database order bootstrap" -}}
{{- end -}}
{{- if not ($root.Values.openBaoBindingLease | default dict).enabled -}}
  {{- fail "proxy.databaseWorkload requires openBaoBindingLease.enabled in the same Kind installation" -}}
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
{{- $metaPort := include "iori.databaseMetadataPort" $root | int -}}
{{- $providerPort := include "iori.databaseProviderPort" $root | int -}}
{{- $proxyURI := "spiffe://iori-kind.local/owners/iori-proxy" -}}
{{- $metadataOrigin := include "iori.databaseMetadataOrigin" $root -}}
{{- $providerOrigin := include "iori.databaseProviderOrigin" $root -}}
{{- $api := get $root.Values.api.materialFiles "config.json" | mustFromJson -}}
{{- $authorities := dig "runtime" "kanameAuthorities" (dict) $api -}}
{{- $pins := include "iori.kanamePublicationPins" (dict "image" $root.Values.api.kanamePublicationImage
      "receipt" (lookup "v1" "ConfigMap" "prt-kaname" "kaname-publication-receipt")
      "deployment" (lookup "apps/v1" "Deployment" "prt-kaname" "kaname")) | mustFromJson -}}
{{- $leaves := dict "metadata" "iori-proxy-server" "verifier" "iori-proxy-to-database-metadata-client"
      "provider" "iori-proxy-internal-client" "registration" "iori-proxy-to-kaname-registration-client"
      "iam" "iori-proxy-to-kaname-client" "binding" "iori-proxy-to-database-binding-lease-client"
      "data" "iori-proxy-to-database-data-lease-client" -}}
{{- $cas := dict "metadata-client-ca.crt" "proxy-client" "backend-ca.crt" "backend-servers" "kaname-ca.crt" "kaname-server"
      "openbao-serving-ca.crt" "openbao-server" "openbao-data-client-ca.crt" "d5-binding-client" -}}
{{- $sources := include "iori.baoProxyTLS" (dict "root" $root "leaves" $leaves "authorities" $cas) | fromJsonArray -}}
{{- $sources = concat $sources (include "iori.caBundleSources" (dict "openbao-root.crt" "root.crt") | fromJsonArray) -}}
{{- /* Only public key pins cross owner boundaries. Each remote server
      presents its live certificate to the TLS client on every call. */ -}}
{{- $clientPins := list "iori-api-to-proxy-client" "iori-controller-to-proxy-client" -}}
{{- $databasePins := list "iori-proxy-to-database-metadata-client" "iori-controller-database-provider-server" "d5-lease-server" -}}
{{- if dig "nativeEnrollment" "migration" (dict) ($root.Values.databaseOrder | default dict) -}}
  {{- $databasePins = append $databasePins "iori-proxy-server" -}}
{{- end -}}
{{- range $name, $roles := dict "iori-certificates-public" $clientPins "iori-d5-certificates-public" $databasePins -}}
  {{- $items := list -}}
  {{- range $role := $roles -}}
    {{- $key := printf "%s.spki.sha256" $role -}}
    {{- $items = append $items (dict "key" $key "path" $key) -}}
  {{- end -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" $name "items" $items)) -}}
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
      (dict "role" "declaration" "uri" "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"
            "spkiSha256File" (printf "%s/iori-api-to-proxy-client.spki.sha256" $mount))
      (dict "role" "workload-provisioner" "uri" "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"
            "spkiSha256File" (printf "%s/iori-controller-to-proxy-client.spki.sha256" $mount))
      (dict "role" "workload-verifier" "uri" "spiffe://iori-kind.local/database-workload/verifier"
            "spkiSha256File" (printf "%s/iori-proxy-to-database-metadata-client.spki.sha256" $mount)) -}}
{{- $kanameAddress := "kaname-internal.prt-kaname.svc.cluster.local:9091" -}}
{{- $kanameURI := "spiffe://kaname.local/ns/prt-kaname/sa/kaname" -}}
{{- $registration := dict "address" $kanameAddress "peerUri" $kanameURI "tls" $tls.registration -}}
{{- $iam := dict "address" $kanameAddress "peerUri" $kanameURI "tls" $tls.iam -}}
{{- $kaname := dict "sourceRevision" $authorities.sourceRevision "descriptorSha256" $authorities.descriptorSha256
      "descriptorFile" (printf "%s/kaname-api.pb" $mount) "registration" $registration -}}
{{- $lease := dict "origin" "https://iori-openbao-binding-lease.prt-iori.svc.cluster.local" "peerUri" "spiffe://iori-kind.local/owners/iori-openbao-binding-lease"
      "leasePublicKeyFile" (printf "%s/lease-public.ed25519" $mount)
      "clientCertificateFile" (printf "%s/data.crt" $mount) "clientKeyFile" (printf "%s/data.key" $mount) -}}
{{- $data := dict "vaultPathPrefix" (printf "%s/data/orders" (include "iori.databaseBindingMount" $root)) "rootCAFile" (printf "%s/openbao-root.crt" $mount)
      "servingCAFile" (printf "%s/openbao-serving-ca.crt" $mount) "servingCertificateSource" "tls"
      "clientCAFile" (printf "%s/openbao-data-client-ca.crt" $mount) "kubernetesCAFile" (printf "%s/kube-ca.crt" $mount)
      "kubernetesTokenFile" (printf "%s/kube-token" $mount) "probeTokenFile" (printf "%s/data-probe-token" $mount) "lease" $lease -}}
{{- $cfg := dict "version" 1 "installationId" $root.Values.installationId "componentId" $values.componentId
      "guardConfigFile" (printf "%s/config.json" .guard.mount) "kaname" $kaname "iam" $iam
      "modelRevision" $pins.modelRevision "modelDigest" $pins.modelDigest "metadataListen" $metadataListen
      "metadataPeers" $peers "metadataVerifier" (dict "origin" $metadataOrigin "peerUri" $proxyURI "tls" $tls.verifier)
      "provider" (dict "origin" $providerOrigin "peerUri" (include "iori.databaseProviderURI" $root) "tls" $tls.provider)
      "servingPinsDirectory" $mount "bindingProbeTokenFile" (printf "%s/binding-probe-token" $mount)
      "bindingClientCertificateFile" (printf "%s/binding.crt" $mount) "bindingClientKeyFile" (printf "%s/binding.key" $mount) "data" $data -}}
{{- $egress := list
      (dict "to" (list (dict "podSelector" (dict "matchLabels" (include "iori.workloadGuardLabels" $root | fromJson))))
            "ports" (list (dict "protocol" "TCP" "port" $metaPort)))
      (dict "to" (list (dict "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "iori-controller" "app.kubernetes.io/instance" "iori-controller"))))
            "ports" (list (dict "protocol" "TCP" "port" $providerPort)))
      (dict "to" (list (dict "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "iori-openbao-binding-lease"
                                                                    "app.kubernetes.io/instance" $root.Release.Name))))
            "ports" (list (dict "protocol" "TCP" "port" 8443))) -}}
{{- $files := dict -}}
{{- if include "iori.kindNativeDatabaseOrders" $root -}}
  {{- $native := include "iori.kindNativeDatabaseWorkload" (dict "root" $root "mount" $mount "captureTLS" $tls.verifier) | mustFromJson -}}
  {{- $_ := mergeOverwrite $cfg $native.config -}}
  {{- $files = $native.files -}}
  {{- $sources = concat $sources $native.sources -}}
  {{- if and (include "iori.nativeJobsEnabled" $root) $root.Values.databaseOrder.nativeEnrollment.migration (not (include "iori.kindMigrationBrokerCustody" $root)) -}}
    {{- $egress = append $egress (dict "to" (list (include "iori.cnpgQualificationCapturePeer" $root | mustFromJson))
          "ports" (list (dict "protocol" "TCP" "port" 18447))) -}}
  {{- end -}}
  {{- if include "iori.apiCNPGKindWriterFenceEnabled" $root -}}
    {{- $egress = append $egress (dict "to" (list (dict "podSelector" (dict "matchLabels"
          (dict "app.kubernetes.io/name" "iori-api" "app.kubernetes.io/instance" "iori-api"))))
          "ports" (list (dict "protocol" "TCP" "port" 11443))) -}}
  {{- end -}}
{{- end -}}
{{- dict "name" $name "mode" "openbao-database-workload" "mount" $mount "config" $cfg "port" $metaPort
      "files" $files "materialKind" "ConfigMap" "tlsLeaf" "tls-iori-proxy-server" "projectedSources" $sources
      "kubernetesToken" true "egress" $egress | toJson -}}
{{- end -}}

{{- define "iori.kindNativeDatabaseWorkload" -}}
{{- $root := .root -}}
{{- $mount := .mount -}}
{{- $public := include "iori.databaseOpenBaoV2Mount" $root -}}
{{- $seeds := "/var/run/iori/database-v2-proof-keys" -}}
{{- $controller := get $root.Values.assignmentController.materialFiles "config.json" | mustFromJson -}}
{{- $ca := printf "%s/postgres-ca.crt" $mount -}}
{{- $sql := dict "clientCommonName" "iori_database_qualification_proxy"
      "directory" (dict "dsnFile" (printf "%s/qualification-directory.dsn" $mount) "caFile" $ca)
      "connection" (dict "dsnFile" (printf "%s/qualification.dsn" $mount) "caFile" $ca) -}}
{{- $audit := include "iori.kindNativeDatabasePublic" "iori-cnpg-native-audit-epoch" | mustFromJson -}}
{{- $issuer := dict "controllerId" $controller.iori.controllerId "homeAccountId" $controller.iori.accountId
      "auditEpochUid" $audit.metadata.uid
      "cnpgFile" (printf "%s/cnpg.json" $mount) "approvalSeedFile" (printf "%s/database-v2-approval.seed" $seeds)
      "read" (dict "timeout" $controller.databaseOrderRuntime.reconcileTimeout "sql" $sql
                "capturePublicKeyFile" (printf "%s/capture.ed25519" $mount)) -}}
{{- $_ := set $issuer "centralCapture" (dict "owner" (dict "origin" (include "iori.databaseEnrollmentDirectoryOrigin" $root)
          "peerUri" "spiffe://iori-kind.local/owners/iori-api" "tls" .captureTLS)
          "peerSpkiSha256File" (include "iori.cnpgKindProjectionPinFile" $root)) -}}
{{- $admission := dict "audience" $controller.databaseOrderRuntime.audience
      "proof" $controller.databaseOrderRuntime.admission.proof "seedFile" (printf "%s/database-v2-admission.seed" $seeds) -}}
{{- $cnpg := include "iori.kindNativeCNPGProfile" (dict "root" $root "caFile" (printf "%s/kube-ca.crt" $mount)
                 "tokenFile" (printf "%s/kube-token" $mount) "approvalFile" (printf "%s/approval.ed25519" $public)
                 "approvedDirectory" "/var/lib/iori-controller/journal") -}}
{{- $host := printf "%s-rw.%s.svc" $root.Values.postgresql.name $root.Release.Namespace -}}
{{- $files := dict "cnpg.json" $cnpg
      "qualification.dsn" (include "iori.walCertificateDSN" (dict "role" "iori_db_order_qualification" "host" $host "identity" (printf "%s/qualification" $mount)))
      "qualification-directory.dsn" (include "iori.walCertificateDSN" (dict "role" "iori_db_order_scope_directory" "host" $host "identity" (printf "%s/qualification-directory" $mount))) -}}
{{- $proxy := get (include "iori.postgresComponentClients" $root | fromJson) "iori-proxy" -}}
{{- $leaves := dict "qualification" "iori-postgres-db-order-proxy-qualification"
                    "qualification-directory" $proxy.certificate -}}
{{- $sources := include "iori.baoProxyTLS" (dict "root" $root "leaves" $leaves) | fromJsonArray -}}
{{- $sources = append $sources (include "iori.postgresCASource" (dict "projected" true "cluster" $root.Values.postgresql.name "path" "postgres-ca.crt") | mustFromJson) -}}
{{- $sources = append $sources (dict "configMap" (dict "name" "iori-controller-qualification-postgres"
      "items" (list (dict "key" "capture.ed25519" "path" "capture.ed25519")))) -}}
{{- dict "config" (dict "orderAdmission" $admission "qualificationIssuer" $issuer "networkAccess" true) "files" $files "sources" $sources | mustToJson -}}
{{- end -}}
