{{- define "iori.cnpgMigrationBrokerCustody" -}}
{{- $managed := .Values.managedQualification | default dict -}}
{{- if and (hasKey $managed "migrationBrokerCustody") (not (kindIs "bool" $managed.migrationBrokerCustody)) -}}
  {{- fail "managedQualification.migrationBrokerCustody must be a boolean" -}}
{{- end -}}
{{- if and $managed.kindAudit (include "iori.cnpgTenantMigrationInstalled" .) -}}
  {{- if and (hasKey $managed "migrationBrokerCustody") (not $managed.migrationBrokerCustody) -}}
    {{- fail "native CNPG migrations require managedQualification.migrationBrokerCustody" -}}
  {{- end -}}
  true
{{- end -}}
{{- end -}}
