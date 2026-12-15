{{- define "iori.walGenesisIntake" -}}
{{- $database := .Values.postgresql -}}
{{- $wal := .Values.walAdmission -}}
{{- $cluster := $database.name -}}
{{- $name := $wal.name | default "iori-mvp" -}}
{{- $installation := .Values.installationId -}}
{{- if not (and .Release.IsInstall $database.bootstrapCredentials $database.walObservationSQL
                 (eq (toString $database.instances) "2") (eq (default "production" $wal.profile) "kind-single-node")) -}}
  {{- fail "WAL genesis requires a fresh Kind database install, bootstrap credentials, WAL observation SQL and exactly two instances" -}}
{{- end -}}
{{- if not (and (regexMatch `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` $cluster)
                 (regexMatch `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` $installation)) -}}
  {{- fail "invalid CNPG cluster name or installation ID for WAL genesis" -}}
{{- end -}}
{{- with (lookup "postgresql.cnpg.io/v1" "Cluster" .Release.Namespace $cluster) -}}
  {{- fail "WAL genesis cannot reuse an existing CNPG Cluster" -}}
{{- end -}}
{{- range (lookup "v1" "PersistentVolumeClaim" .Release.Namespace "").items -}}
  {{- if or (hasPrefix (printf "%s-" $cluster) .metadata.name) (eq (get (.metadata.labels | default dict) "cnpg.io/cluster") $cluster) -}}
    {{- fail "WAL genesis cannot reuse existing CNPG claims" -}}
  {{- end -}}
{{- end -}}
{{- $record := lookup "iori.pro-robotech.io/v1alpha1" "WALAdmission" .Release.Namespace $name -}}
{{- if not $record -}}
  {{- fail "install the closed Kind WALAdmission before the genesis database" -}}
{{- end -}}
{{- if not (and (eq (toString $record.metadata.generation) "1") (not $record.metadata.deletionTimestamp)
                 (eq (toString $record.spec.version) "1")
                 (eq $record.spec.generation "0") (eq $record.spec.active false)
                 (eq $record.spec.profile "kind-single-node") (eq $record.spec.installationId $installation)
                 (regexMatch `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` $record.metadata.uid)
                 $record.metadata.resourceVersion) -}}
  {{- fail "WAL genesis requires the original closed Kind WALAdmission for this installation" -}}
{{- end -}}
{{- $intake := dict "version" 1 "profile" "kind-single-node" "installationId" $installation
                    "namespace" .Release.Namespace "cluster" $cluster "admission" $name
                    "admissionUid" $record.metadata.uid "admissionResourceVersion" (toString $record.metadata.resourceVersion)
                    "nonce" (randAlphaNum 48 | sha256sum) -}}
{{- $_ := set $intake "identity" ($intake | toJson | sha256sum) -}}
{{- $intake | toJson -}}
{{- end -}}
