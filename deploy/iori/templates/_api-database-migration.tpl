{{- define "iori.apiDatabaseMigrationEnabled" -}}
{{- if and .Values.api.enabled (include "iori.nativeJobsEnabled" .) (include "iori.kindNativeDatabaseOrders" .)
           (dig "nativeEnrollment" "migration" (dict) (.Values.databaseOrder | default dict)) -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.apiDatabaseMigrationMount" -}}/var/run/iori/database-migration-approval{{- end -}}

{{- define "iori.apiDatabaseMigrationRuntime" -}}
{{- dict "signingSeedFile" (printf "%s/migration-approval.seed" (include "iori.apiDatabaseMigrationMount" .))
         "approvalPeerSpkiSha256File" "/var/run/iori/public-pins/iori-proxy-server.spki.sha256" | mustToJson -}}
{{- end -}}

{{- define "iori.apiDatabaseMigrationVolume" -}}
- name: database-migration-approval
  projected:
    defaultMode: 288
    sources:
      - secret:
          name: tls-iori-api-migration-approval-signer
          items: [{key: tls.key, path: migration-approval.seed}]
{{- end -}}
