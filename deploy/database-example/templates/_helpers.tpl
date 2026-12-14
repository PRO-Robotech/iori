{{- define "iori-database-example.image" -}}
{{- $image := required "a digest-pinned image must be configured for PostgreSQL and the publisher" . -}}
{{- if not (regexMatch "^[a-zA-Z0-9][a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}$" $image) -}}
{{- fail "images must have an explicit OCI sha256 digest" -}}
{{- end -}}
{{- $image -}}
{{- end -}}

{{- define "iori-database-example.postgresImage" -}}
{{- $image := include "iori-database-example.image" . -}}
{{- if not (regexMatch "^.+:[0-9]+[.][0-9]+([._-][a-zA-Z0-9._-]+)?@sha256:[a-f0-9]{64}$" $image) -}}
{{- fail "postgres.image must have a PostgreSQL version tag and an OCI sha256 digest" -}}
{{- end -}}
{{- $image -}}
{{- end -}}

{{- define "iori-database-example.name" -}}
{{- printf "%s-postgres" (trunc 40 .Release.Name | trimSuffix "-") -}}
{{- end -}}

{{- define "iori-database-example.postgresCASecret" -}}
{{- $certificates := .Values.postgres.certificates | default dict -}}
{{- if or $certificates.serverTLSSecret $certificates.serverCASecret -}}
{{- required "postgres.certificates.serverCASecret is required with serverTLSSecret" $certificates.serverCASecret -}}
{{- else -}}
{{- printf "%s-ca" (include "iori-database-example.name" .) -}}
{{- end -}}
{{- end -}}
