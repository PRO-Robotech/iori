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
{{- $capture := dict "owner" (dict "origin" "https://iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local:18447"
      "peerUri" "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture" "tls" $verifier)
      "peerSpkiSha256" (get $enrollment.verification "reader-server.spki.sha256") -}}
{{- $proof := dict -}}
{{- if and (include "iori.apiCNPGKindWriterFenceEnabled" $root) (include "iori.apiDatabaseMigrationEnabled" $root) -}}
  {{- $audit := include "iori.kindNativeDatabasePublic" "iori-cnpg-native-audit-epoch" | mustFromJson -}}
  {{- $epoch := get $audit.data "authority.json" | mustFromJson -}}
  {{- $_ := set $proof "centralDatabaseProof" (dict "owner" (dict "origin" (include "iori.databaseEnrollmentDirectoryOrigin" $root)
        "peerUri" "spiffe://iori-kind.local/owners/iori-api" "tls" $verifier)
        "apiServerUid" $epoch.apiServer.uid "clientPinsUid" (include "iori.apiCNPGKindGuardClientPinsUID" $root)) -}}
{{- else -}}
  {{- $provider := dict "certificateFile" (printf "%s/provider.crt" $database) "keyFile" (printf "%s/provider.key" $database) "caFile" $verifier.caFile -}}
  {{- $_ := set $proof "databaseProof" (dict "owner" (dict "origin" (include "iori.databaseProviderOrigin" $root)
        "peerUri" (include "iori.databaseProviderURI" $root) "tls" $provider)
        "peerSpkiSha256File" (printf "%s/%s" $database (include "iori.databaseProviderStatusPin" $root))) -}}
{{- end -}}
{{- $leases := dict "database" (include "iori.nativeJobDatabase" "migration" | mustFromJson) "wal" .wal "timeout" "5s" -}}
{{- merge (dict "cnpgFile" (printf "%s/cnpg.json" $database)
      "approvalKeyFile" "/var/run/iori/public-pins/iori-api-migration-approval.ed25519"
      "lease" $leases "leaseWALPeerSpkiFile" (printf "%s/iori-proxy-server.spki.sha256" $database)
      "stage" $stage "capture" $capture
      "openBaoCaFile" (printf "%s/openbao-serving-ca.crt" $database)
      "openBaoServerSpkiSha256" (get $pins "openbao-server.spki.sha256")) $proof | mustToJson -}}
{{- end -}}
