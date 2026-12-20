{{- define "iori.kindNativeDatabaseOrders" -}}
{{- $orders := .Values.databaseOrder | default dict -}}
{{- if and (hasKey $orders "nativeRuntime") (not (kindIs "bool" $orders.nativeRuntime)) -}}
  {{- fail "databaseOrder.nativeRuntime must be a boolean" -}}
{{- end -}}

{{- if $orders.nativeRuntime -}}
  {{- if not (and (.Values.kindApplication | default dict).enabled (include "iori.kindUnifiedWALInstallation" .)
                  (eq .Values.certificateProfile "iori-database") (.Values.openBaoBindingLease | default dict).enabled
                  (eq (toJson $orders.managedQualification) "true")) -}}
    {{- fail "databaseOrder.nativeRuntime requires the unified Kind iori-database profile, OpenBao binding lease and managed CNPG qualification" -}}
  {{- end -}}
  true
{{- end -}}
{{- end -}}

{{- define "iori.kindNativeDatabaseCaptureResource" -}}
{{- if include "iori.kindNativeDatabaseOrders" . -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: iori-cnpg-qualification-runtime
  namespace: prt-cnpg
immutable: true
data:
  {{- include "iori.kindCNPGQualificationCaptureProfiles" . | mustFromJson | toYaml | nindent 2 }}
{{ include "iori.cnpgTenantTLSGuard" . }}
{{- if include "iori.kindMigrationBrokerCustody" . }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: iori-cnpg-migration-approval-public, namespace: prt-iori}
rules:
  - {apiGroups: [""], resources: [configmaps], resourceNames: [iori-certificates-public], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: iori-cnpg-migration-approval-public, namespace: prt-iori}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: iori-cnpg-migration-approval-public}
subjects:
  - {kind: ServiceAccount, name: iori-cnpg-qualification-capture, namespace: prt-cnpg}
{{- end }}
{{- end -}}
{{- end -}}

{{- define "iori.kindNativeDatabasePublic" -}}
{{- $cm := lookup "v1" "ConfigMap" "prt-cnpg" . | default dict -}}
{{- $m := get $cm "metadata" | default dict -}}
{{- if not (and (eq $cm.kind "ConfigMap") (eq $cm.apiVersion "v1") (eq $cm.immutable true)
                (eq $m.name .) (eq $m.namespace "prt-cnpg") $m.uid $m.resourceVersion
                (not $m.deletionTimestamp) (empty $m.ownerReferences) (empty $cm.binaryData)
                (kindIs "map" $cm.data) $cm.data) -}}
  {{- fail (printf "databaseOrder.nativeRuntime requires the immutable enrollment ConfigMap prt-cnpg/%s" .) -}}
{{- end -}}
{{- $cm | mustToJson -}}
{{- end -}}

{{- define "iori.kindNativeDatabaseEnrollment" -}}
{{- $root := .root -}}
{{- $hex := "^[a-f0-9]{64}$" -}}
{{- $ed := "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" -}}
{{- $uid := "^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$" -}}
{{- $authority := include "iori.kindNativeDatabasePublic" "iori-cnpg-native-audit-epoch" | mustFromJson -}}
{{- $authority = required "native CNPG audit enrollment must contain authority.json" (get $authority.data "authority.json") | mustFromJson -}}
{{- $api := get $authority "apiServer" | default dict -}}
{{- $ns := get $authority "namespace" | default dict -}}
{{- $apiOrigin := get .bindings "network.kubernetesOrigin" -}}
{{- $namespaceUID := include "iori.kindCNPGInfrastructureNamespaceUID" $root -}}
{{- if not (and (eq (toString $authority.version) "1") (eq $api.origin $apiOrigin)
                (regexMatch $hex ($authority.configurationSha256 | default "")) (ne $authority.configurationSha256 (repeat 64 "0"))
                (regexMatch $uid ($api.uid | default "")) (regexMatch $hex ($api.spkiSha256 | default "")) (ne $api.spkiSha256 (repeat 64 "0"))
                (eq $ns.name "prt-cnpg") (eq $ns.uid $namespaceUID) (eq $ns.clusterId "iori-kind") (eq $ns.installationId $root.Values.installationId)
                (eq $authority.createWebhookName "cnpg-create.iori.pro-robotech.io")) -}}
  {{- fail "native CNPG audit enrollment differs from the installed Kind API server or CREATE webhook" -}}
{{- end -}}
{{- $record := include "iori.kindNativeDatabasePublic" "iori-cnpg-qualification-public" | mustFromJson -}}
{{- $verification := dict -}}
{{- $seen := dict -}}
{{- range $field, $pattern := dict "capture.ed25519" $ed "approval.ed25519" $ed "reader-server.spki.sha256" $hex "wal-client.spki.sha256" $hex -}}
  {{- $value := get $record.data $field -}}
  {{- if not (and (kindIs "string" $value) (regexMatch $pattern $value) (ne $value (repeat 64 "0"))
                  (ne $value (repeat 43 "A")) (not (hasKey $seen $value))) -}}
    {{- fail (printf "invalid native CNPG qualification enrollment field %s" $field) -}}
  {{- end -}}
  {{- $_ := set $seen $value true -}}
  {{- $_ := set $verification $field $value -}}
{{- end -}}
{{- $kube := include "iori.managedCNPGQualification" $root | mustFromJson -}}
{{- if not (and (eq $kube.namespaceUid $namespaceUID) (eq $kube.liveWebhookConfig "iori-controller-cnpg-create")) -}}
  {{- fail "native CNPG qualification does not use the Iori CREATE webhook and live infrastructure namespace" -}}
{{- end -}}
{{- $_ := set $kube "serverCA" (include "iori.cnpgServerCA" (dict "uid" $uid) | mustFromJson) -}}
{{- $_ := mergeOverwrite $kube (dict "origin" $apiOrigin "serverSpkiSha256" $api.spkiSha256 "clusterId" "iori-kind" "timeout" "3s") -}}
{{- $result := dict "kubernetes" $kube "webhookName" $authority.createWebhookName "verification" $verification -}}
{{- if $root.Values.nativeJobs.enabled -}}
  {{- with include "iori.cnpgMigrationEnrollment" (dict "uid" $uid) | mustFromJson -}}
    {{- $uids := list .bootstrapUid .replicationIssuer.uid .brokerIssuer.uid $namespaceUID $kube.serverCA.issuerUid $kube.serverCA.secretUid -}}
    {{- if ne (len (uniq $uids)) (len $uids) -}}
      {{- fail "CNPG migration identities must use distinct live objects" -}}
    {{- end -}}
    {{- $_ := set $result "migration" . -}}
  {{- end -}}
{{- end -}}
{{- $result | mustToJson -}}
{{- end -}}

{{- define "iori.kindNativeCNPGProfile" -}}
{{- $enrolled := .root.Values.databaseOrder.nativeEnrollment -}}
{{- $kube := mergeOverwrite (deepCopy $enrolled.kubernetes) (dict "caFile" .caFile "readTokenFile" .tokenFile) -}}
{{- $profile := dict "version" 1 "kubernetes" $kube "webhookName" $enrolled.webhookName
                     "approvalPublicKeyFile" .approvalFile "approvedDirectory" .approvedDirectory -}}
{{- if $enrolled.migration -}}
  {{- $_ := set $profile "migration" $enrolled.migration -}}
{{- end -}}
{{- if and $kube.managedQualification .activation -}}
  {{- $_ := set $profile "qualificationActivation" .activation -}}
  {{- $_ := set $profile "tenantMetrics" true -}}
{{- end -}}
{{- $profile | mustToJson -}}
{{- end -}}

{{- define "iori.kindNativeDatabaseMetadata" -}}
{{- $ca := "/var/run/iori/api/backend-servers-ca.crt" -}}
{{- $tls := dict "caFile" $ca "certificateFile" "/var/run/iori/api/api-to-fence.crt" "keyFile" "/var/run/iori/api/api-to-fence.key" -}}
{{- dict "timeout" "2s" "owner" (dict "origin" (include "iori.databaseMetadataOrigin" .)
                "peerUri" "spiffe://iori-kind.local/owners/iori-proxy" "tls" $tls) | mustToJson -}}
{{- end -}}
