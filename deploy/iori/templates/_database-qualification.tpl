{{- define "iori.databaseOrderQualificationInstalled" -}}
{{- $controller := .Values.assignmentController -}}
{{- if and (include "iori.useProjectedPins" .) (eq .Values.certificateProfile "iori-database")
           (.Values.databaseOrder | default dict).bootstrap .Values.postgresql.enabled
           $controller.enabled $controller.workloadJournal.enabled -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.databaseOrderQualificationConnections" -}}
{{- $host := printf "%s-rw.%s.svc" .root.Values.postgresql.name .root.Release.Namespace -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: iori-controller-qualification-postgres
  namespace: {{ .root.Release.Namespace | quote }}
immutable: true
data:
  qualification.dsn: {{ include "iori.walCertificateDSN" (dict "role" "iori_db_order_qualification" "host" $host "identity" (printf "%s/qualification" .mount)) | quote }}
  qualification-directory.dsn: {{ include "iori.walCertificateDSN" (dict "role" "iori_db_order_scope_directory" "host" $host "identity" (printf "%s/directory" .mount)) | quote }}
  {{- if include "iori.kindNativeDatabaseOrders" .root }}
  {{- $activation := dict "writerTokenFile" "/var/run/iori/kubernetes/effect-token"
        "caFile" (printf "%s/activation-ca.crt" .mount) "certificateFile" (printf "%s/activation.crt" .mount) }}
  cnpg.json: {{ include "iori.kindNativeCNPGProfile" (dict "root" .root "caFile" "/var/run/iori/kubernetes/ca.crt"
                      "tokenFile" (printf "%s/profile-reader-token" .mount) "approvalFile" "/var/run/iori/database-v2/approval.ed25519"
                      "approvedDirectory" "/var/lib/iori-controller/journal" "activation" $activation) | quote }}
  capture.ed25519: {{ get .root.Values.databaseOrder.nativeEnrollment.verification "capture.ed25519" | quote }}
  {{- end }}
{{- end -}}

{{- define "iori.databaseOrderQualificationVolume" -}}
- name: database-qualification
  projected:
    defaultMode: 0440
    sources:
      - configMap:
          name: iori-controller-qualification-postgres
          items:
            - {key: qualification.dsn, path: qualification.dsn}
            - {key: qualification-directory.dsn, path: qualification-directory.dsn}
      {{- if include "iori.kindNativeDatabaseOrders" . }}
            - {key: cnpg.json, path: cnpg.json}
            - {key: capture.ed25519, path: capture.ed25519}
      - serviceAccountToken:
          path: profile-reader-token
          expirationSeconds: 600
      - secret:
          name: {{ include "iori.baoCertificateSecret" "iori-controller-cnpg-audit-reader-client" }}
          items: [{key: tls.crt, path: audit-reader.crt}, {key: tls.key, path: audit-reader.key}]
        {{- if .Values.databaseOrder.nativeEnrollment.kubernetes.managedQualification }}
      - secret:
          name: tls-iori-controller-admission-server
          items: [{key: ca.crt, path: activation-ca.crt}, {key: tls.crt, path: activation.crt}]
        {{- end }}
      {{- end }}
      {{- include "iori.postgresCASource" (dict "projected" true "cluster" "iori-postgres" "path" "ca.crt")
            | mustFromJson | list | toYaml | nindent 6 }}
      - secret:
          name: {{ include "iori.baoCertificateSecret" "iori-postgres-db-order-qualification" }}
          items: [{key: tls.crt, path: qualification.crt}, {key: tls.key, path: qualification.key}]
      - secret:
          name: {{ include "iori.baoCertificateSecret" "iori-postgres-db-order-qualification-directory" }}
          items: [{key: tls.crt, path: directory.crt}, {key: tls.key, path: directory.key}]
{{- end -}}
