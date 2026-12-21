{{- define "iori.apiDatabaseMigrationEnabled" -}}
{{- if and .Values.api.enabled (include "iori.nativeJobsEnabled" .) (include "iori.kindNativeDatabaseOrders" .)
           (dig "nativeEnrollment" "migration" (dict) (.Values.databaseOrder | default dict)) -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.apiDatabaseMigrationMount" -}}/var/run/iori/database-migration-approval{{- end -}}

{{- define "iori.migrationApprovalPublicKey" -}}iori-api-migration-approval.ed25519{{- end -}}

{{- define "iori.migrationApprovalPublicKeySource" -}}
{{- $key := include "iori.migrationApprovalPublicKey" . -}}
{{- dict "configMap" (dict "name" "iori-certificates-public" "items" (list (dict "key" $key "path" $key))) | mustToJson -}}
{{- end -}}

{{- define "iori.apiDatabaseMigrationRuntime" -}}
{{- $mount := include "iori.apiDatabaseMigrationMount" . -}}
{{- dict "signingSeedFile" (printf "%s/migration-approval.seed" $mount)
         "approvalPeerSpkiSha256File" (printf "%s/iori-proxy-server.spki.sha256" $mount) | mustToJson -}}
{{- end -}}

{{- define "iori.apiDatabaseMigrationVolume" -}}
- name: database-migration-approval
  projected:
    defaultMode: 288
    sources:
      - secret:
          name: tls-iori-api-migration-approval-signer
          items: [{key: tls.key, path: migration-approval.seed}]
      - {{ include "iori.migrationApprovalPublicKeySource" . }}
      - configMap:
          name: iori-d5-certificates-public
          items: [{key: iori-proxy-server.spki.sha256, path: iori-proxy-server.spki.sha256}]
{{- end -}}
