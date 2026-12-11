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
{{- printf "%s-pg" (trunc 40 .Release.Name | trimSuffix "-") -}}
{{- end -}}
