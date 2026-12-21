{{- define "iori.kindMigrationBrokerCustody" -}}
{{- $orders := .Values.databaseOrder | default dict -}}
{{- if and (hasKey $orders "migrationBrokerCustody") (not (kindIs "bool" $orders.migrationBrokerCustody)) -}}
  {{- fail "databaseOrder.migrationBrokerCustody must be a boolean" -}}
{{- end -}}
{{- if and (include "iori.nativeJobsEnabled" .) (dig "nativeEnrollment" "migration" (dict) $orders) -}}
  {{- if and (hasKey $orders "migrationBrokerCustody") (not $orders.migrationBrokerCustody) -}}
    {{- fail "native CNPG migrations require databaseOrder.migrationBrokerCustody" -}}
  {{- end -}}
  {{- if not (and (include "iori.apiCNPGKindWriterFenceEnabled" .) (include "iori.apiDatabaseMigrationEnabled" .)) -}}
    {{- fail "migrationBrokerCustody requires the installed central API projection for native CNPG migrations" -}}
  {{- end -}}
  {{- range $namespace, $name := dict "prt-cnpg" "iori-cnpg-migration-broker" "prt-openbao" "openbao-native-audit" -}}
    {{- $record := lookup "networking.k8s.io/v1" "NetworkPolicy" $namespace $name | default dict -}}
    {{- $metadata := get $record "metadata" | default dict -}}
    {{- if not (and (eq $record.apiVersion "networking.k8s.io/v1") (eq $record.kind "NetworkPolicy")
                    (eq $metadata.namespace $namespace) (eq $metadata.name $name) $metadata.uid (empty $metadata.deletionTimestamp)
                    (eq (dig "annotations" "iori.pro-robotech.io/migration-broker-custody" "" $metadata) "true")
                    (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $metadata) $namespace)
                    (eq (dig "annotations" "meta.helm.sh/release-name" "" $metadata) (trimPrefix "prt-" $namespace))
                    (eq (dig "labels" "app.kubernetes.io/managed-by" "" $metadata) "Helm")) -}}
      {{- fail (printf "migrationBrokerCustody requires the installed %s/%s policy" $namespace $name) -}}
    {{- end -}}
  {{- end -}}
  true
{{- end -}}
{{- end -}}

{{- define "iori.nativeJobMigrationDelivery" -}}
{{- $root := .root -}}
{{- $database := "/var/run/iori/database-workload" -}}
{{- $enrollment := $root.Values.databaseOrder.nativeEnrollment -}}
{{- $pins := include "iori.databaseOpenBaoV2EndpointPins" $root | mustFromJson -}}
{{- $verifier := dict "certificateFile" (printf "%s/verifier.crt" $database) "keyFile" (printf "%s/verifier.key" $database)
                      "caFile" (printf "%s/backend-ca.crt" $database) -}}
{{- $stage := dict "owner" (dict "origin" (printf "https://openbao-platform-controller.prt-openbao.svc.cluster.local:%s" (include "iori.cnpgMigrationStagePort" $root))
      "peerUri" "spiffe://iori-kind.local/owners/openbao-platform-database" "tls" $verifier)
      "peerSpkiSha256" (get $pins "openbao-platform-database-server.spki.sha256") -}}
{{- $proof := dict "owner" (dict "origin" (include "iori.databaseEnrollmentDirectoryOrigin" $root)
      "peerUri" "spiffe://iori-kind.local/owners/iori-api" "tls" $verifier)
      "peerSpkiSha256File" (include "iori.cnpgKindProjectionPinFile" $root) -}}
{{- $holder := dict "publicCaFile" (printf "%s/openbao-root.crt" $database)
      "caDerSha256" $enrollment.kubernetes.serverCA.rootDerSha256 "recipientUid" $enrollment.kubernetes.qualifierUid -}}
{{- $leases := dict "database" (include "iori.nativeJobDatabase" "migration" | mustFromJson) "wal" .wal "timeout" "5s" -}}
{{- dict "cnpgFile" (printf "%s/cnpg.json" $database)
      "approvalKeyFile" (printf "%s/%s" $database (include "iori.migrationApprovalPublicKey" $root))
      "lease" $leases "leaseWALPeerSpkiFile" (printf "%s/iori-proxy-server.spki.sha256" $database)
      "stage" $stage "centralDatabaseProof" $proof "brokerHolder" $holder
      "openBaoCaFile" (printf "%s/openbao-serving-ca.crt" $database)
      "openBaoServerSpkiSha256" (get $pins "openbao-server.spki.sha256") | mustToJson -}}
{{- end -}}
