{{- define "iori.kindCNPGOrderAudit" -}}
{{- $epoch := include "iori.kindNativeDatabasePublic" "iori-cnpg-native-audit-epoch" | mustFromJson -}}
{{- $pub := include "iori.kindNativeDatabasePublic" "iori-cnpg-qualification-public" | mustFromJson -}}
{{- $a := get $epoch.data "authority.json" | mustFromJson -}}
{{- $role := "iori-cnpg-item-reader" -}}
{{- $reader := lookup "v1" "ServiceAccount" "prt-cnpg" $role | default dict -}}
{{- $node := get $a "node" | default dict -}}
{{- $uid := "^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$" -}}
{{- $hex := "^[a-f0-9]{64}$" -}}
{{- $ed := "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" -}}
{{- $readerUid := dig "metadata" "uid" "" $reader -}}
{{- $server := get $pub.data "reader-server.spki.sha256" -}}
{{- $cut := get $pub.data "audit.ed25519" -}}
{{- $lease := get $pub.data "lease.ed25519" -}}
{{- range $cm := list $epoch $pub -}}
  {{- if not (and (eq (dig "metadata" "annotations" "meta.helm.sh/release-name" "" $cm) "cnpg")
                  (eq (dig "metadata" "annotations" "meta.helm.sh/release-namespace" "" $cm) "prt-cnpg")
                  (eq (dig "metadata" "labels" "app.kubernetes.io/managed-by" "" $cm) "Helm")) -}}
    {{- fail "CNPG audit projections must belong to the installed prt-cnpg release" -}}
  {{- end -}}
{{- end -}}
{{- if not (and (eq $reader.apiVersion "v1") (eq $reader.kind "ServiceAccount")
                (eq (dig "metadata" "name" "" $reader) $role) (eq (dig "metadata" "namespace" "" $reader) "prt-cnpg")
                (eq (dig "metadata" "annotations" "meta.helm.sh/release-name" "" $reader) "cnpg")
                (eq (dig "metadata" "annotations" "meta.helm.sh/release-namespace" "" $reader) "prt-cnpg")
                (eq (dig "metadata" "labels" "app.kubernetes.io/managed-by" "" $reader) "Helm")
                (eq (toJson $reader.automountServiceAccountToken) "false") (empty $reader.secrets)
                (empty $reader.metadata.deletionTimestamp) (empty $reader.metadata.ownerReferences)
                (regexMatch $uid $readerUid) (regexMatch $uid ($node.uid | default ""))
                (regexMatch "^[a-z0-9]([a-z0-9-]{0,47}[a-z0-9])?-control-plane$" ($node.name | default ""))
                (eq (len (uniq (list $readerUid $node.uid $a.apiServer.uid $a.namespace.uid))) 4)
                (regexMatch $hex $server) (ne $server (repeat 64 "0"))
                (regexMatch $ed $cut) (regexMatch $ed $lease) (ne $cut (repeat 43 "A")) (ne $lease (repeat 43 "A"))
                (eq (len (uniq (list $cut $lease (get $pub.data "approval.ed25519") (get $pub.data "capture.ed25519")))) 4)) -}}
  {{- fail "Kind CNPG audit requires its exact reader, node lifetime and independent verification keys" -}}
{{- end -}}
{{- $tls := dict "caFile" "/var/run/iori/controller/backend-servers-ca.crt"
     "certificateFile" "/var/run/iori/database-qualification/audit-reader.crt"
     "keyFile" "/var/run/iori/database-qualification/audit-reader.key" -}}
{{- $owner := dict "origin" "https://iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local:18447"
     "peerUri" "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture" "tls" $tls -}}
{{- $readerIdentity := dict "username" (printf "system:serviceaccount:prt-cnpg:%s" $role) "uid" $readerUid
     "tokenFile" "/var/run/iori/cnpg-native/item-request.token" "kindNode" (dict "name" $node.name "uid" $node.uid) -}}
{{- dict "owner" $owner "kindConfigurationSha256" $a.configurationSha256
         "kindPeerSpkiSha256" $server "cutPublicKey" $cut "itemReader" $readerIdentity | mustToJson -}}
{{- end -}}

{{- define "iori.kindCNPGWriterGuard" -}}
{{- $kubernetes := .root.Values.databaseOrder.nativeEnrollment.kubernetes -}}
{{- $epoch := include "iori.kindNativeDatabasePublic" "iori-cnpg-native-audit-epoch" | mustFromJson -}}
{{- $a := get $epoch.data "authority.json" | mustFromJson -}}
{{- $pub := include "iori.kindNativeDatabasePublic" "iori-cnpg-qualification-public" | mustFromJson -}}
{{- $profile := include "iori.kindNativeDatabasePublic" $kubernetes.profileConfigMap | mustFromJson -}}
{{- if not (and (eq $profile.metadata.uid $kubernetes.profileConfigMapUid) (eq $a.apiServer.spkiSha256 $kubernetes.serverSpkiSha256)
          (eq .audit.kindPeerSpkiSha256 (get $pub.data "reader-server.spki.sha256")) (eq $a.namespace.uid $kubernetes.namespaceUid)) -}}
  {{- fail "CNPG writer guard must match installed profile, reader and API server" -}}
{{- end -}}
{{- $central := dict "origin" (include "iori.databaseEnrollmentDirectoryOrigin" .root)
     "peerUri" "spiffe://iori-kind.local/owners/iori-api" "tls" .audit.owner.tls -}}
{{- $kind := dict "reader" $central "clientPinsUid" (include "iori.apiCNPGKindGuardClientPinsUID" .root)
             "profile" (get $profile.data "installation-profile.json" | mustFromJson) -}}
{{- $cfg := dict "version" 3 "apiServerUid" $a.apiServer.uid "validatingWebhookConfiguration" $kubernetes.liveWebhookConfig
     "timeout" "25s" "endpoint" (dict "serviceNamespace" "prt-iori" "serviceName" "iori-controller-native-create" "servicePort" 443)
     "qualifier" (dict "username" $kubernetes.qualifierUsername "uid" $kubernetes.qualifierUid)
     "vwcReadTokenFile" "/var/run/iori/cnpg-native/webhook-inventory.token" "leasePublicKey" (get $pub.data "lease.ed25519") "kind" $kind -}}
apiVersion: v1
kind: ConfigMap
metadata: {name: iori-cnpg-writer-guard, namespace: prt-iori}
immutable: true
data:
  guard.json: {{ $cfg | mustToJson | quote }}
{{- end -}}
