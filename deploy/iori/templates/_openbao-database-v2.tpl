{{- define "iori.databaseOpenBaoV2Enabled" -}}
{{- if and (include "iori.kindUnifiedWALInstallation" .) (eq .Values.certificateProfile "iori-database")
           .Values.assignmentController.enabled .Values.api.enabled (dig "databaseWorkload" "enabled" false .Values.proxy) -}}
  {{- $controller := mustFromJson (get .Values.assignmentController.materialFiles "config.json") -}}
  {{- $api := mustFromJson (get .Values.api.materialFiles "config.json") -}}
  {{- $catalog := dig "platform" "references" "databases" (dict) $api -}}
  {{- if and $controller.databaseOrderRuntime $catalog.owner (not $catalog.emptyCatalog) -}}
    {{- if not (and .Values.openBaoBindingLease.enabled (include "iori.databaseOrderStatusTransport" . | mustFromJson)) -}}
      {{- fail "databaseOrderRuntime requires the serving OpenBao binding lease and database order directory" -}}
    {{- end -}}
    true
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2PublicRecord" -}}
{{- $record := lookup "v1" "ConfigMap" "prt-openbao" .name | default dict -}}
{{- $meta := get $record "metadata" | default dict -}}
{{- $annotations := get $meta "annotations" | default dict -}}
{{- $values := get $record "data" | default dict -}}
{{- if not (and (eq $record.apiVersion "v1") (eq $record.kind "ConfigMap") (eq $record.immutable true)
                (eq $meta.name .name) (eq $meta.namespace "prt-openbao") $meta.uid $meta.resourceVersion
                (not $meta.deletionTimestamp) (empty $meta.ownerReferences) (empty $record.binaryData)
                (eq (get $annotations "meta.helm.sh/release-name") "openbao")
                (eq (get $annotations "meta.helm.sh/release-namespace") "prt-openbao")
                (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")
                (eq (len $values) (len .fields))) -}}
  {{- fail (printf "databaseOrderRuntime requires the sealed OpenBao ConfigMap prt-openbao/%s" .name) -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $key, $regex := .fields }}
  {{- $value := get $values $key -}}
  {{- if not (and (kindIs "string" $value) (regexMatch $regex $value) (ne $value (repeat 64 "0")) (not (hasKey $seen $value))) -}}
    {{- fail (printf "invalid OpenBao database public field %s" $key) -}}
  {{- end -}}
  {{- $_ := set $seen $value true -}}
{{- end -}}
{{- $values | mustToJson -}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2Mount" -}}/var/run/iori/database-v2{{- end -}}
{{- define "iori.databaseOpenBaoV2Port" -}}21443{{- end -}}
{{- define "iori.databaseOpenBaoNativeAuditPort" -}}22443{{- end -}}
{{- define "iori.databaseOpenBaoV2BrokerURI" -}}spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy{{- end -}}
{{- define "iori.databaseOpenBaoV2PublisherURI" -}}spiffe://iori-kind.local/ns/prt-openbao/sa/openbao-platform-database{{- end -}}
{{- define "iori.databaseEnrollmentDirectoryOrigin" -}}https://iori-api-projection.prt-iori.svc.cluster.local:11443{{- end -}}
{{- define "iori.databaseOpenBaoV2ProxyKeys" -}}
{{- dict "database-v2/admission-seed/v1" "database-v2-admission.seed" "database-v2/approval-seed/v1" "database-v2-approval.seed" | mustToJson -}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2TLS" -}}
{{- dict "certificateFile" (printf "%s/%s.crt" .mount .leaf) "keyFile" (printf "%s/%s.key" .mount .leaf)
         "caFile" (printf "%s/backend-servers-ca.crt" .mount) | mustToJson -}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2EndpointPins" -}}
{{- $hex := "^[a-f0-9]{64}$" -}}
{{- include "iori.databaseOpenBaoV2PublicRecord" (dict "name" "openbao-database-v2-endpoints" "fields"
      (dict "openbao-server.spki.sha256" $hex "openbao-platform-database-server.spki.sha256" $hex
            "openbao-platform-database-client.spki.sha256" $hex "openbao-native-audit-server.spki.sha256" $hex)) -}}
{{- end -}}

{{- define "iori.cnpgMigrationStageEnabled" -}}
{{- if and (include "iori.nativeJobsEnabled" .) (eq .Values.certificateProfile "iori-database")
          (include "iori.kindCNPGMigrationProfile" . | mustFromJson) -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.cnpgMigrationStagePort" -}}21444{{- end -}}

{{- define "iori.databaseOpenBaoV2Config" -}}
{{- $mount := include "iori.databaseOpenBaoV2Mount" . -}}
{{- $port := include "iori.databaseOpenBaoV2Port" . -}}
{{- $fields := dict "auditEpoch" "^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$"
                  "auditEpochHmac" "^hmac-sha256:[a-f0-9]{64}$" -}}
{{- range $purpose := list "issuance" "grant" "enrollment-lease" "permit" "outcome" "resources" "publication" "admission" "approval" "close" -}}
  {{- $_ := set $fields (printf "%s.ed25519" $purpose) "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" -}}
{{- end -}}
{{- $public := include "iori.databaseOpenBaoV2PublicRecord" (dict "name" "openbao-database-v2-public" "fields" $fields) | mustFromJson -}}
{{- if include "iori.kindNativeDatabaseOrders" . -}}
  {{- if ne (get .Values.databaseOrder.nativeEnrollment.verification "approval.ed25519") (get $public "approval.ed25519") -}}
    {{- fail "native CNPG qualification approval key differs from the installed OpenBao approval signer" -}}
  {{- end -}}
{{- end -}}
{{- $platformPins := include "iori.databaseOpenBaoV2EndpointPins" . | mustFromJson -}}
{{- $agentKeys := dict "database-v2/fingerprint/v1" "database-v2-fingerprint.key" -}}
{{- range $purpose := list "issuance" "permit" "outcome" "resources" "publication" -}}
  {{- $_ := set $agentKeys (printf "database-v2/%s-seed/v1" $purpose) (printf "database-v2-%s.seed" $purpose) -}}
{{- end -}}
{{- if and (get (.Values.nativeJobs | default dict) "enabled") (include "iori.nativeJobsEnabled" .) -}}
  {{- $agentKeys = merge $agentKeys (include "iori.nativeJobControllerKey" . | mustFromJson) -}}
{{- end -}}
{{- $agent := include "iori.openBaoAgent" (dict "root" . "role" "iori-database-v2-runtime-material" "keys" $agentKeys) | mustFromJson -}}
{{- $brokerTLS := include "iori.databaseOpenBaoV2TLS" (dict "mount" "/var/run/iori/controller" "leaf" "controller-plan-policy") | mustFromJson -}}
{{- $principal := dict "origin" "https://kubernetes.default.svc" "caFile" "/var/run/iori/kubernetes/ca.crt"
           "tokenFile" "/var/run/iori/kubernetes/token" -}}
{{- $platformTLS := include "iori.databaseOpenBaoV2TLS" (dict "mount" $mount "leaf" "client") | mustFromJson -}}
{{- $platformKube := dict "origin" "https://kubernetes.default.svc" "caFile" "/var/run/iori/kind-identity/kubernetes/ca.crt"
           "tokenFile" "/var/run/iori/kind-identity/kubernetes/token" -}}
{{- $platformOwner := dict "origin" (printf "https://openbao-platform-controller.prt-openbao.svc.cluster.local:%s" $port)
         "peerUri" "spiffe://iori-kind.local/owners/openbao-platform-database" "tls" $brokerTLS -}}
{{- $valuesOwner := dict "origin" (printf "https://iori-vault-workload-route.prt-iori.svc.cluster.local:%s" $port)
         "peerUri" "spiffe://iori-kind.local/owners/iori-proxy" "tls" $brokerTLS -}}
{{- $metadataOwner := dict "origin" (printf "https://iori-openbao-binding-lease.prt-iori.svc.cluster.local:%s" $port)
         "peerUri" "spiffe://iori-kind.local/owners/iori-openbao-binding-lease" "tls" $brokerTLS -}}
{{- $ports := dict "platform" (dict "owner" $platformOwner "peerSpkiSha256" (get $platformPins "openbao-platform-database-server.spki.sha256"))
                   "values" (dict "owner" $valuesOwner "peerSpkiSha256File" (printf "%s/iori-proxy-server.spki.sha256" $mount))
                   "metadata" (dict "owner" $metadataOwner "peerSpkiSha256File" (printf "%s/d5-lease-server.spki.sha256" $mount))
                   "kubernetes" $principal "grantPublicKeyFile" (printf "%s/grant.ed25519" $mount)
                   "openBaoCAFile" "/var/run/iori/kubernetes/openbao-root.crt" -}}
{{- $keys := include "iori.openBaoKeysMount" . -}}
{{- $runtime := dict "ports" $ports "auditDeviceEpoch" $public.auditEpoch "auditEpochHmac" $public.auditEpochHmac
           "fingerprintKeyId" "installation-v1" "fingerprintKeyFile" (printf "%s/database-v2-fingerprint.key" $keys)
           "issuanceSeedFile" (printf "%s/database-v2-issuance.seed" $keys) "issuancePublicKeyFile" (printf "%s/issuance.ed25519" $mount)
           "enrollmentLeasePublicKeyFile" (printf "%s/enrollment-lease.ed25519" $mount) -}}
{{- $profiles := include "iori.databaseOpenBaoV2AuthorityProfiles" (dict "root" . "mount" $mount "port" $port "platformKube" $platformKube
                     "platformTLS" $platformTLS "runtime" $runtime "public" $public
                     "serverPin" (get $platformPins "openbao-server.spki.sha256")) | mustFromJson -}}
{{- $publish := dict "peerUri" (include "iori.databaseOpenBaoV2PublisherURI" .)
                      "peerSpkiSha256" (get $platformPins "openbao-platform-database-client.spki.sha256") "useActiveAssignment" true -}}
{{- $audit := include "iori.databaseOpenBaoNativeAudit" (dict "root" . "epoch" $runtime.auditDeviceEpoch
       "pin" (get $platformPins "openbao-native-audit-server.spki.sha256")) | mustFromJson -}}
{{- dict "runtime" $runtime "publicationPeer" $publish "agent" $agent "audit" $audit
     "ioriData" (merge $profiles.iori (omit $public "auditEpoch" "auditEpochHmac"))
     "platformData" (merge $profiles.platform (pick $public "grant.ed25519" "enrollment-lease.ed25519")) | mustToJson -}}
{{- end -}}

{{- define "iori.databaseOpenBaoNativeAudit" -}}
{{- $port := include "iori.databaseOpenBaoNativeAuditPort" .root -}}
{{- $mount := "/var/run/iori/openbao-native-audit" -}}
{{- $role := "iori-controller-openbao-audit-client" -}}
{{- $kv := include "iori.databaseBindingMount" .root -}}
{{- $tls := include "iori.databaseOpenBaoV2TLS" (dict "mount" "/var/run/iori/controller" "leaf" "openbao-audit-client") | mustFromJson -}}
{{- $owner := dict "origin" (printf "https://openbao-native-audit.prt-openbao.svc.cluster.local:%s" $port)
         "peerUri" "spiffe://iori-kind.local/owners/openbao-native-audit" "tls" $tls -}}
{{- $cert := include "iori.baoProxyTLS" (dict "root" .root "leaves" (dict "openbao-audit-client" $role)) | fromJsonArray -}}
{{- $server := dict "version" 1 "timeout" "2s" "installationId" .root.Values.installationId "deviceId" "mvp" "deviceEpoch" .epoch
            "vaultOrigin" "https://openbao.prt-openbao.svc.cluster.local:8200" "kvMount" $kv "vaultPathPrefix" (printf "%s/data/orders" $kv)
            "peerUri" "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-openbao-audit" "peerSpkiSha256File" (printf "%s/client.spki.sha256" $mount)
            "listen" (dict "address" (printf ":%s" $port) "certificateFile" (printf "%s/tls.crt" $mount)
                      "keyFile" (printf "%s/tls.key" $mount) "clientCAFile" (printf "%s/client-ca.crt" $mount)) -}}
{{- dict "client" (dict "owner" $owner "peerSpkiSha256" .pin) "clientSources" $cert "server" $server | mustToJson -}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2AuthorityProfiles" -}}
{{- $base := dict "version" 1 "peerUri" (include "iori.databaseOpenBaoV2BrokerURI" .root) "installationId" .root.Values.installationId
        "openBaoServerSpkiSha256" .serverPin "grantPublicKeyFile" .runtime.ports.grantPublicKeyFile
        "openBaoCAFile" (printf "%s/openbao-root.crt" .mount)
        "kubernetesTokenFile" (printf "%s/kubernetes-token" .mount) "audienceTokenFile" (printf "%s/audience-token" .mount) -}}
{{- $clientCA := printf "%s/proxy-client-ca.crt" .mount -}}
{{- $address := printf ":%s" .port -}}
{{- $valuesProfile := merge (dict "listen" (dict "address" $address "certificateFile" "/var/run/iori/database-workload/metadata.crt"
         "keyFile" "/var/run/iori/database-workload/metadata.key" "clientCAFile" "/var/run/iori/database-workload/metadata-client-ca.crt")
         "kubernetesTokenFile" "/var/run/iori/database-workload/kube-token" "openBaoCAFile" "/var/run/iori/database-workload/openbao-root.crt"
         "peerSpkiSha256File" (printf "%s/controller.spki.sha256" .mount)) $base -}}
{{- $metadataProfile := merge (dict "listen" (dict "address" $address "certificateFile" "/var/run/iori/openbao-binding-lease/tls.crt"
         "keyFile" "/var/run/iori/openbao-binding-lease/tls.key" "clientCAFile" $clientCA)
         "peerSpkiSha256File" (printf "%s/controller.spki.sha256" .mount)) $base -}}
{{- $directory := dict "origin" (include "iori.databaseProviderOrigin" .root) "peerUri" (include "iori.databaseProviderURI" .root) -}}
{{- $platformKeys := include "iori.openBaoKeysMount" .root -}}
{{- $platformProfile := merge (dict "kubernetesTokenFile" .platformKube.tokenFile
        "listen" (dict "address" $address "certificateFile" (printf "%s/server.crt" .mount)
                   "keyFile" (printf "%s/server.key" .mount) "clientCAFile" $clientCA)
        "platform" (dict "directory" (dict "owner" (merge (dict "tls" .platformTLS) $directory)) "kubernetes" .platformKube
                           "grantSeedFile" (printf "%s/grant.seed" $platformKeys)
                           "enrollmentLeaseSeedFile" (printf "%s/enrollment-lease.seed" $platformKeys)
                           "enrollmentLeasePublicFile" .runtime.enrollmentLeasePublicKeyFile "auditDeviceEpoch" .public.auditEpoch)) $base -}}
{{- $openBaoController := dict "enrollmentVersion" 2 "installationId" .root.Values.installationId
         "enrollmentOrigin" (include "iori.databaseEnrollmentDirectoryOrigin" .root)
         "vaultPathPrefix" (printf "%s/data/orders" (include "iori.databaseBindingMount" .root))
         "openBaoServerSpkiSha256" .serverPin "directory" (merge $directory (dict "caFile" .platformTLS.caFile
           "clientCertificateFile" .platformTLS.certificateFile "clientKeyFile" .platformTLS.keyFile)) "kubernetes" .platformKube -}}
{{- dict "iori" (dict "values.json" ($valuesProfile | toJson) "metadata.json" ($metadataProfile | toJson))
         "platform" (dict "authority.json" ($platformProfile | toJson) "controller.json" ($openBaoController | toJson)) | mustToJson -}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2AuthorityEnv" -}}
- {name: IORI_OPENBAO_V2_AUTHORITY_PROFILE, value: {{ printf "%s/%s.json" (include "iori.databaseOpenBaoV2Mount" .root) .purpose | quote }}}
- {name: IORI_OPENBAO_V2_POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
- {name: IORI_OPENBAO_V2_POD_UID, valueFrom: {fieldRef: {fieldPath: metadata.uid}}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2Volume" -}}
- name: database-openbao-v2
  projected:
    defaultMode: 0440
    sources:
      {{- if eq .purpose "broker" }}
      - configMap:
          name: iori-openbao-database-v2
          items:
            {{- range $purpose := list "grant" "issuance" "enrollment-lease" "permit" "outcome" "resources" "publication" "admission" "approval" "close" }}
            - {key: {{ $purpose }}.ed25519, path: {{ $purpose }}.ed25519}
            {{- end }}
      - configMap:
          name: iori-d5-certificates-public
          items:
            - {key: iori-proxy-server.spki.sha256, path: iori-proxy-server.spki.sha256}
            - {key: d5-lease-server.spki.sha256, path: d5-lease-server.spki.sha256}
      {{- else }}
      - configMap:
          name: iori-openbao-database-v2
          items:
            - {key: grant.ed25519, path: grant.ed25519}
            - {key: {{ .purpose }}.json, path: {{ .purpose }}.json}
            {{- if eq .purpose "values" }}
            - {key: approval.ed25519, path: approval.ed25519}
            - {key: admission.ed25519, path: admission.ed25519}
            {{- end }}
      - configMap:
          name: iori-certificates-public
          items:
            - {key: iori-controller-to-proxy-client.spki.sha256, path: controller.spki.sha256}
      {{- if eq .purpose "metadata" }}
      {{- include "iori.caIssuerSources" (dict "proxy-client-ca.crt" "proxy-client") | fromJsonArray | toYaml | nindent 6 }}
      {{- include "iori.caBundleSources" (dict "openbao-root.crt" "root.crt") | fromJsonArray | toYaml | nindent 6 }}
      - serviceAccountToken:
          expirationSeconds: 600
          path: kubernetes-token
      {{- end }}
      - serviceAccountToken:
          audience: {{ printf "iori://kind/iori-database-current-%s" .purpose | quote }}
          expirationSeconds: 600
          path: audience-token
      {{- end }}
{{- end -}}

{{- define "iori.databaseOpenBaoV2EndpointLabels" -}}
{{- $labels := dict "app.kubernetes.io/name" . "app.kubernetes.io/instance" (ternary "iori" . (eq . "iori-openbao-binding-lease")) -}}
{{- if eq . "openbao" -}}
  {{- $_ := set $labels "component" "server" -}}
{{- end -}}
{{- $labels | toJson -}}
{{- end -}}

{{- define "iori.databaseOpenBaoV2NetworkRule" -}}
- {{ .direction }}:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: {{ .namespace }}}
      podSelector:
        matchLabels: {{ include "iori.databaseOpenBaoV2EndpointLabels" .peer }}
  ports: [{protocol: TCP, port: {{ .port }}}]
{{- end -}}

{{- define "iori.databaseOpenBaoV2RBAC" -}}
{{- include "iori.databaseOpenBaoV2KubernetesWriter" . -}}
{{- range $entry := list
       (dict "id" "broker-observers" "namespace" "prt-iori" "actor" "iori-controller" "actorNS" "prt-iori" "accounts" (list "iori-proxy" "iori-openbao-binding-lease"))
       (dict "id" "broker-auditor" "namespace" "prt-openbao" "actor" "iori-controller" "actorNS" "prt-iori" "accounts" (list "openbao-platform-controller"))
       (dict "id" "platform-actors" "namespace" "prt-iori" "actor" "openbao-platform-controller" "actorNS" "prt-openbao" "accounts" (list "iori-controller" "iori-proxy")
             "public" (list "iori-certificates-public" "iori-d5-certificates-public"))
       (dict "id" "platform-certificate-requester" "namespace" "prt-cert-manager" "actor" "openbao-platform-controller" "actorNS" "prt-openbao" "accounts" (list "cert-manager")) }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: iori-database-v2-{{ $entry.id }}
  namespace: {{ $entry.namespace }}
rules:
  - apiGroups: [""]
    resources: [serviceaccounts]
    resourceNames: {{ $entry.accounts | toJson }}
    verbs: [get]
  {{- if $entry.public }}
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: {{ $entry.public | toJson }}
    verbs: [get]
  {{- end }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: iori-database-v2-{{ $entry.id }}
  namespace: {{ $entry.namespace }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: iori-database-v2-{{ $entry.id }}}
subjects:
  - {kind: ServiceAccount, name: {{ $entry.actor }}, namespace: {{ $entry.actorNS }}}
{{- end -}}
{{- end -}}
