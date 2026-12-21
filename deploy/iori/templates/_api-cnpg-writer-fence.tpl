{{- define "iori.apiCNPGKindWriterFenceEnabled" -}}
{{- $orders := .Values.databaseOrder | default dict -}}
{{- if and (get $orders "kindWriterFence") (get $orders "nativeRuntime") -}}
  {{- if not (and (include "iori.kindNativeDatabaseOrders" .) .Values.api.enabled .Values.api.generateRuntimeKeys
                  .Values.vaultProjection.enabled (eq .Release.Namespace "prt-iori") (eq .Release.Name "iori")) -}}
    {{- fail "Kind CNPG writer fence requires the native database profile and the central API projection" -}}
  {{- end -}}
  true
{{- end -}}
{{- end -}}

{{- define "iori.apiCNPGKindWriterFenceProfile" -}}
{{- $epoch := include "iori.kindNativeDatabasePublic" "iori-cnpg-native-audit-epoch" | mustFromJson -}}
{{- $public := include "iori.kindNativeDatabasePublic" "iori-cnpg-qualification-public" | mustFromJson -}}
{{- $body := required "missing CNPG authority.json" (get $epoch.data "authority.json") | mustFromJson -}}
{{- $api := get $body "apiServer" -}}
{{- $node := dig "node" "name" "" $body -}}
{{- $uid := `^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$` -}}
{{- if not (and (eq $api.origin .Values.databaseOrder.nativeEnrollment.kubernetes.origin)
                (eq $api.spkiSha256 .Values.databaseOrder.nativeEnrollment.kubernetes.serverSpkiSha256)
                (regexMatch `^[a-z0-9]([a-z0-9-]{0,47}[a-z0-9])?-control-plane$` $node)
                (regexMatch $uid $epoch.metadata.uid) (regexMatch $uid $public.metadata.uid)
                (ne $epoch.metadata.uid $public.metadata.uid)) -}}
  {{- fail "Kind CNPG writer fence requires the same audit epoch and Kubernetes API as the qualification profile" -}}
{{- end -}}
{{- $qualification := pick .Values.databaseOrder.nativeEnrollment "kubernetes" "migration" -}}
{{- $profile := dict "qualification" $qualification "apiServer" $api "controlPlaneNode" $node "auditEpochUid" $epoch.metadata.uid
         "qualificationPublicUid" $public.metadata.uid
         "qualificationClientsUid" (include "iori.apiCNPGKindGuardClientPinsUID" .)
         "leasePublicKey" (get $public.data "lease.ed25519") "auditPublicKey" (get $public.data "audit.ed25519")
         "capturePublicKey" (get $public.data "capture.ed25519") "qualifierUid" .Values.databaseOrder.nativeEnrollment.kubernetes.qualifierUid -}}
{{- if include "iori.apiDatabaseMigrationEnabled" . -}}
  {{- $_ := set $profile "migrationObservations" true -}}
{{- end -}}
{{- if include "iori.kindMigrationBrokerCustody" . -}}
  {{- $_ := set $profile "migrationBroker" true -}}
{{- end -}}
{{- $profile | mustToJson -}}
{{- end -}}

{{- define "iori.apiCNPGKindWriterFenceServerCertificate" -}}
{{- $config := get .Values.api.materialFiles "config.json" | mustFromJson -}}
{{- $listener := dig "vaultProjectionAuthority" "listen" (dict) $config -}}
{{- $certificate := get $listener "certificateFile" -}}
{{- if not (and (eq (get $listener "address") ":11443") (kindIs "string" $certificate)
                (regexMatch `^/var/run/iori/api/[a-z-]+\.crt$` $certificate)) -}}
  {{- fail "Kind CNPG writer fence requires a projected API server certificate on the projection listener :11443" -}}
{{- end -}}
{{- $role := get (include "iori.apiBaoLeaves" . | fromJson) (trimSuffix ".crt" (base $certificate)) -}}
{{- if ne $role "iori-api-server" -}}
  {{- fail "Kind CNPG writer fence requires a projected API server certificate on the projection listener :11443" -}}
{{- end -}}
{{- include "iori.baoCertificateSecret" $role -}}
{{- end -}}

{{- define "iori.apiCNPGKindWriterFenceVolume" -}}
- name: cnpg-writer-fence
  projected:
    defaultMode: 288
    sources:
      - configMap:
          name: kube-root-ca.crt
          items: [{key: ca.crt, path: kube-ca.crt}]
      - configMap:
          name: trust-native-admission-server
          items: [{key: ca.crt, path: webhook-ca.crt}]
      - configMap:
          name: iori-certificates-public
          items: [{key: iori-cnpg-operator-fence-signing.ed25519, path: operator-fence.ed25519}]
      - secret:
          name: tls-iori-cnpg-operator-fence-signer
          items: [{key: tls.key, path: operator-fence.key}]
      - serviceAccountToken: {expirationSeconds: 600, path: token}
{{- end -}}

{{- define "iori.apiCNPGKindGuardClientPinsUID" -}}
{{- $name := "iori-cnpg-qualification-clients" -}}
{{- $pins := lookup "v1" "ConfigMap" "prt-cnpg" $name | default dict -}}
{{- $uid := dig "metadata" "uid" "" $pins -}}
{{- if not (and (eq (get $pins "apiVersion") "v1") (eq (get $pins "kind") "ConfigMap")
                (eq (dig "metadata" "name" "" $pins) $name) (eq (dig "metadata" "namespace" "" $pins) "prt-cnpg")
                (regexMatch `^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$` $uid)
                (eq (dig "metadata" "labels" "app.kubernetes.io/managed-by" "" $pins) "Helm")
                (eq (dig "metadata" "annotations" "meta.helm.sh/release-name" "" $pins) "cnpg")
                (eq (dig "metadata" "annotations" "meta.helm.sh/release-namespace" "" $pins) "prt-cnpg")
                (empty (dig "metadata" "ownerReferences" (list) $pins))
                (empty (dig "metadata" "deletionTimestamp" "" $pins))) -}}
  {{- fail "Kind CNPG writer guard requires the existing Helm reservation of qualification client pins" -}}
{{- end -}}
{{- $uid -}}
{{- end -}}
