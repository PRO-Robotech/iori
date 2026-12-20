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
      {{- include "iori.postgresCASource" (dict "projected" true "cluster" "iori-postgres" "path" "ca.crt")
            | mustFromJson | list | toYaml | nindent 6 }}
      - secret:
          name: {{ include "iori.baoCertificateSecret" "iori-postgres-db-order-qualification" }}
          items: [{key: tls.crt, path: qualification.crt}, {key: tls.key, path: qualification.key}]
      - secret:
          name: {{ include "iori.baoCertificateSecret" "iori-postgres-db-order-qualification-directory" }}
          items: [{key: tls.crt, path: directory.crt}, {key: tls.key, path: directory.key}]
{{- end -}}
