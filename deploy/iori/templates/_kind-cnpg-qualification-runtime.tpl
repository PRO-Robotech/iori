{{- define "iori.kindCNPGQualificationCaptureProfiles" -}}
{{- $mount := "/var/run/iori/cnpg-native-audit" -}}
{{- $qualification := printf "%s/qualification" $mount -}}
{{- $tls := printf "%s/tls" $mount -}}
{{- $api := get .Values.api.materialFiles "config.json" | mustFromJson -}}
{{- $controller := get .Values.assignmentController.materialFiles "config.json" | mustFromJson -}}
{{- $guard := .Values.proxy.workloadGuard.configurationJSON | mustFromJson -}}
{{- $owner := first $controller.accountTemplate.owners -}}
{{- $databaseRegistry := $controller.accountTemplate.installationWorkload.databaseOrderRegistry -}}
{{- $apiWorkload := $api.vaultProjectionAuthority.nativeWorkloads -}}
{{- $vaultAudience := $api.runtime.workloadEnrollment.vaultAudience -}}
{{- $vaultProfile := $api.platform.vault.profileDigest -}}
{{- $target := deepCopy $guard.nativeObservation.target -}}
{{- $wal := deepCopy $guard.wal -}}
{{- if not (and (eq $owner.kind "workloads") (eq $owner.targetId "initial-workload")
              (eq $owner.workloadComponentId $apiWorkload.componentId) $databaseRegistry.requiredPlatforms
              (eq $controller.iori.controllerId $apiWorkload.controllerSubjectId)
              (eq $vaultAudience $guard.kaname.audience)
              (eq $vaultAudience $owner.embeddedWorkload.localPlan.preparation.vaultAudience)
              (regexMatch `^sha256:[0-9a-f]{64}$` $vaultProfile)
              (eq $apiWorkload.profileDigest $guard.proof.profileDigest)
              (eq $target.origin "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
              (eq $target.peerUri "spiffe://iori-kind.local/owners/iori-api")
              (eq $wal.profile "kind-single-node")) -}}
  {{- fail "CNPG qualification capture requires the same installed workload, API target and WAL profile as the Iori controller" -}}
{{- end -}}
{{- $ca := printf "%s/backend-ca.crt" $tls -}}
{{- $_ := set $target "tls" (dict "caFile" $ca "certificateFile" (printf "%s/target.crt" $tls) "keyFile" (printf "%s/target.key" $tls)) -}}
{{- $_ := set $wal.owner "tls" (dict "caFile" $ca "certificateFile" (printf "%s/wal.crt" $tls) "keyFile" (printf "%s/wal.key" $tls)) -}}
{{- $pgCA := printf "%s/postgres-ca.crt" $tls -}}
{{- $sql := dict "clientCommonName" "iori_database_qualification_capture"
      "directory" (dict "dsnFile" (printf "%s/directory.dsn" $qualification) "caFile" $pgCA)
      "connection" (dict "dsnFile" (printf "%s/postgres.dsn" $qualification) "caFile" $pgCA) -}}
{{- $read := dict "timeout" $controller.databaseOrderRuntime.reconcileTimeout "sql" $sql
       "capturePublicKeyFile" (printf "%s/capture.ed25519" $qualification) -}}
{{- $cnpg := include "iori.kindNativeCNPGProfile" (dict "root" . "caFile" (printf "%s/qualifier/ca.crt" $mount)
                      "tokenFile" (printf "%s/qualifier/profile-reader.token" $mount)
                      "approvalFile" (printf "%s/approval.ed25519" $qualification) "approvedDirectory" $qualification) -}}
{{- $capture := dict "serverMetadata" true "cnpgFile" (printf "%s/cnpg.json" $qualification) "controllerId" $controller.iori.controllerId
      "homeAccountId" $controller.iori.accountId "vaultAudience" $vaultAudience "vaultProfileDigest" $vaultProfile
      "workload" (dict "targetId" $owner.targetId "componentId" $owner.workloadComponentId "requiredPlatforms" $databaseRegistry.requiredPlatforms)
      "target" (dict "owner" $target "peerSpkiSha256" "@iori-public:target-server.spki.sha256")
      "targetTimeout" $api.vaultProjectionAuthority.timeout
      "wal" $wal "walPeerSpkiSha256" "@iori-public:wal-server.spki.sha256" "read" $read
      "caller" (dict "peerUri" "spiffe://iori-kind.local/database-workload/verifier" "peerSpkiSha256" "@iori-public:verifier.spki.sha256")
      "captureSeedFile" (printf "%s/capture.key" $tls) "dryRunTokenFile" (printf "%s/qualifier/token" $mount) -}}
{{- $profiles := dict "cnpg.json" $cnpg "capture.json" ($capture | mustToJson) -}}
{{- if include "iori.kindMigrationBrokerCustody" . -}}
  {{- $pins := include "iori.databaseOpenBaoV2EndpointPins" . | mustFromJson -}}
  {{- $_ := set $profiles "migration-broker.json" (dict "version" 1
           "recipientUid" .Values.databaseOrder.nativeEnrollment.kubernetes.qualifierUid
           "openBaoServerSpkiSha256" (get $pins "openbao-server.spki.sha256") | mustToJson) -}}
  {{- $_ := set $profiles "migration-openbao-ca.crt" (include "iori.trust.pem" "openbao-server.ca.crt") -}}
{{- end -}}
{{- $profiles | mustToJson -}}
{{- end -}}
