{{/* Only static TLS, SQL and grant checks can use a declaration. The WAL owner
     reads live identities and resource versions at startup before opening the API. */}}
{{- define "iori.kindDatabaseDefinition" -}}
{{- if include "iori.kindUnifiedWALInstallation" . -}}
  {{- $resources := include (printf "%s/postgresql.yaml" .Template.BasePath) . | trim | splitList "\n---\n" -}}
  {{- $cluster := first $resources | fromYaml -}}
  {{- if not (and (eq $cluster.apiVersion "postgresql.cnpg.io/v1") (eq $cluster.kind "Cluster")
                  (eq $cluster.metadata.namespace .Release.Namespace) (eq $cluster.metadata.name .Values.postgresql.name)) -}}
    {{- fail "expected the declared CNPG Cluster in the unified Iori release" -}}
  {{- end -}}
  {{- $cluster | mustToJson -}}
{{- else -}}
  {{- lookup "postgresql.cnpg.io/v1" "Cluster" .Release.Namespace .Values.postgresql.name | default dict | mustToJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.apiPostgresCertificateAuthentication" -}}
{{- if .Values.api.database.kindGenesis -}}
  {{- $namespace := .Release.Namespace -}}
  {{- $name := .Values.postgresql.name -}}
  {{- $cluster := include "iori.kindDatabaseDefinition" . | mustFromJson -}}
  {{- if not $cluster -}}
    {{- fail "install the Kind PostgreSQL Cluster before enabling the Iori API" -}}
  {{- end -}}
  {{- if ne (include "iori.cnpgCertificateAuthentication" $cluster) "true" -}}
    {{- fail "the Iori API cannot determine certificate authentication for the installed Kind PostgreSQL Cluster" -}}
  {{- end -}}
  {{- include "iori.requireKindPostgresCertificateProfile" (dict "namespace" $namespace "name" $name "cluster" $cluster) -}}
  {{- $role := dict -}}
  {{- range (dig "spec" "managed" "roles" (list) $cluster) -}}
    {{- if eq .name "iori_api" -}}
      {{- $role = . -}}
    {{- end -}}
  {{- end -}}
  {{- if not (and $role.login $role.disablePassword (not $role.passwordSecret) (deepEqual $role.inRoles (list "iori_runtime"))) -}}
    {{- fail "the Kind PostgreSQL profile must authenticate iori_api by certificate and grant iori_runtime" -}}
  {{- end -}}
  {{- range list "runtime.dsn" "pg-ca.crt" "postgres-client.crt" "postgres-client.key" -}}
    {{- if or (hasKey $.Values.api.materialFiles .) (hasKey ($.Values.api.materialBinaryFiles | default dict) .) -}}
      {{- fail (printf "API materials must omit %q when Kind PostgreSQL certificates are projected" .) -}}
    {{- end -}}
  {{- end -}}
  {{- $apiTLS := include "iori.baoCertificateSecret" "iori-postgres-api" -}}
  {{- $migrationTLS := include "iori.baoCertificateSecret" "iori-postgres-migrate" -}}
  {{- if has .Values.api.materialSecret (list $apiTLS $migrationTLS "iori-postgres-ca") -}}
    {{- fail "api.materialSecret must be separate from the Kind PostgreSQL certificate materials" -}}
  {{- end -}}
  true
{{- end -}}
{{- end -}}

{{- define "iori.apiPostgresConnections" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: iori-api-postgres-connections
  namespace: {{ .Release.Namespace | quote }}
immutable: true
data:
  {{- $host := printf "%s-rw.%s.svc" .Values.postgresql.name .Release.Namespace }}
  {{- if include "iori.nativeJobsEnabled" . }}
  job-outcome.dsn: {{ include "iori.apiPostgresDSN" (dict "host" $host "user" "iori_job_outcome_reader" "mount" "/var/run/iori/api") | quote }}
  {{- end }}
  runtime.dsn: {{ include "iori.apiPostgresDSN" (dict "host" $host "user" "iori_api" "mount" "/var/run/iori/api") | quote }}
  dsn: {{ include "iori.apiPostgresDSN" (dict "host" $host "user" "iori_migrate" "mount" "/var/run/iori/migrate") | quote }}
{{- end -}}

{{- define "iori.apiPostgresDSN" -}}
{{- printf "postgresql://%s@%s:5432/iori?sslmode=verify-full&sslcert=%s/postgres-client.crt&sslkey=%s/postgres-client.key" .user .host .mount .mount -}}
{{- end -}}

{{- define "iori.postgresCASource" -}}
{{- if .projected -}}
  {{- first (include "iori.caBundleSources" (dict .path (printf "%s.anchor.crt" .cluster)) | fromJsonArray) | mustToJson -}}
{{- else -}}
  {{- dict "secret" (dict "name" (printf "%s-ca" .cluster) "items" (list (dict "key" "ca.crt" "path" .path))) | mustToJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.apiPostgresSources" -}}
- configMap:
    name: iori-api-postgres-connections
    items:
      - {key: {{ .dsn }}, path: {{ .dsn }}}
      {{- if and (eq .dsn "runtime.dsn") (include "iori.nativeJobsEnabled" .root) }}
      - {key: job-outcome.dsn, path: job-outcome.dsn}
      {{- end }}
{{- include "iori.postgresCASource" (dict "projected" (include "iori.useProjectedPins" .root) "cluster" "iori-postgres" "path" .ca)
      | mustFromJson | list | toYaml | nindent 0 }}
- secret:
    name: {{ .certificate }}
    items:
      - {key: tls.crt, path: postgres-client.crt}
      - {key: tls.key, path: postgres-client.key}
{{- end -}}

{{- define "iori.postgresComponentClients" -}}
{{- dict
    "iori-api" (dict "certificate" "iori-postgres-api" "commonName" "iori_api" "users" (list "iori_job_outcome_reader"))
    "iori-controller" (dict "certificate" "iori-controller-to-postgres-client" "commonName" "iori_controller"
                            "users" (list "iori_workload_fence" "iori_workload_plan" "iori_job_ledger" "iori_db_order_scope_registrar"))
    "iori-proxy" (dict "certificate" "iori-proxy-to-postgres-client" "commonName" "iori_proxy"
                       "users" (list "iori_vault_projection_proof" "iori_vault_route" "iori_vault_workload_guard"
                                     "iori_workload_fence_reader" "iori_workload_readback" "iori_job_plan" "iori_job_issuance" "iori_job_issuance_reader" "iori_job_activation" "iori_job_migration"
                                     "iori_job_pod_reader" "iori_db_order_scope_directory"))
    | mustToJson -}}
{{- end -}}

{{- define "iori.baoAdapterDatabase" -}}
{{- $root := .root -}}
{{- $roles := dict "vault-route" "iori_vault_route_runtime" "vault-workload-guard" "iori_vault_route_runtime"
                   "vault-projection-proof" "iori_vault_projection_reader" "vault-projection-reconcile" "iori_vault_projection_runtime"
                   "workload-fence-reader" "" "workload-readback" "iori_workload_readback_runtime"
                   "job-plan" "iori_job_plan_runtime" "job-issuance" "iori_job_issuance_native_runtime"
                   "job-issuance-reader" "iori_job_issuance_native_reader"
                   "job-activation" "iori_job_activation_runtime" "job-migration" "iori_job_migration_runtime"
                   "job-pod-reader" "iori_job_pod_reader_runtime" -}}
{{- if not (hasKey $roles .role) -}}
  {{- fail "the OpenBao adapter requires a known CNPG mTLS role" -}}
{{- end -}}
{{- $namespace := $root.Release.Namespace -}}
{{- $name := $root.Values.postgresql.name -}}
{{- $cluster := include "iori.kindDatabaseDefinition" $root | mustFromJson -}}
{{- include "iori.requireKindPostgresCertificateProfile" (dict "namespace" $namespace "name" $name "cluster" $cluster) -}}
{{- $user := printf "iori_%s" (.role | replace "-" "_") -}}
{{- $grant := get $roles .role -}}
{{- $member := dict -}}
{{- range $r := $cluster.spec.managed.roles -}}
  {{- if eq $r.name $user -}}{{- $member = $r -}}{{- end -}}
{{- end -}}
{{- if not (and $member.login $member.disablePassword (empty $member.passwordSecret)
                (not (or $member.superuser $member.createrole $member.createdb $member.replication $member.bypassrls))
                (or (and $grant $member.inherit (deepEqual $member.inRoles (list $grant)))
                    (and (not $grant) (empty $member.inRoles) (not $member.inherit)))) -}}
  {{- fail (printf "expected the installed certificate-only CNPG role and grants for %s" $user) -}}
{{- end -}}
{{- $leaf := .leaf | default "postgres-client" -}}
{{- $dsn := include "iori.adapterPostgresDSN" . -}}
{{- $certificate := printf "iori-postgres-%s" .role -}}
{{- $proxy := get (include "iori.postgresComponentClients" $root | fromJson) "iori-proxy" -}}
{{- if and (has $user $proxy.users) (or (ne .role "vault-projection-proof") (include "iori.vaultProjectionProofInProxy" $root)) -}}
  {{- $certificate = $proxy.certificate -}}
{{- end -}}
{{- $sources := include "iori.baoProxyTLS" (dict "root" $root "leaves" (dict $leaf $certificate)) | fromJsonArray -}}
{{- if not .sharedCA -}}
  {{- $sources = concat $sources (include "iori.caBundleSources" (dict "postgres-ca.crt" "iori-postgres.anchor.crt") | fromJsonArray) -}}
{{- end -}}
{{- dict "dsn" $dsn "sources" $sources | mustToJson -}}
{{- end -}}

{{- define "iori.adapterPostgresConnections" -}}
{{- $connections := dict
  "route" (dict "role" "vault-route" "mount" "/var/run/iori/vault-route" "path" "route.dsn")
  "projection-proof" (dict "role" "vault-projection-proof" "mount" "/run/iori/vault-projection-proof" "path" "projection.dsn")
  "projection-reconcile" (dict "role" "vault-projection-reconcile" "mount" "/run/iori/vault-projection-reconcile" "path" "projection.dsn")
  "fence" (dict "role" "workload-fence-reader" "mount" "/var/run/iori/workload-fence-readback" "path" "fence.dsn")
  "guard" (dict "role" "vault-workload-guard" "mount" "/var/run/iori/vault-workload-route" "path" "attempt.dsn")
  "guard-witness" (dict "role" "workload-fence-reader" "mount" "/var/run/iori/vault-workload-route" "path" "witness.dsn" "leaf" "witness-postgres")
  "readback" (dict "role" "workload-readback" "mount" "/var/run/iori/workload-observation" "path" "readback.dsn") -}}
{{- if include "iori.nativeJobsEnabled" . -}}
  {{- range $store := list "plan" "issuance" "issuance-reader" "activation" "migration" "pod-reader" -}}
    {{- $name := printf "job-%s" $store -}}
    {{- $_ := set $connections $name (dict "role" $name "mount" (printf "/var/run/iori/%s" $name) "path" (printf "%s.dsn" $store)) -}}
  {{- end -}}
{{- end -}}
{{- $connections | mustToJson -}}
{{- end -}}

{{- define "iori.adapterPostgresProjection" -}}
{{- $profile := get (include "iori.adapterPostgresConnections" .root | fromJson) .connection -}}
{{- $source := include "iori.baoAdapterDatabase" (merge (dict "root" .root "mount" .mount "sharedCA" true) $profile) | fromJson -}}
{{- $name := "iori-postgres-adapter-connections" -}}
{{- $key := printf "%s.dsn" .connection -}}
{{- $namespace := .root.Release.Namespace -}}
{{- if include "iori.kindUnifiedWALInstallation" .root -}}
  {{- if ne $source.dsn (include "iori.adapterPostgresDSN" $profile) -}}
    {{- fail (printf "the declared CNPG adapter connection %s/%s does not match its mount" $name $key) -}}
  {{- end -}}
{{- else -}}
{{- $object := lookup "v1" "ConfigMap" $namespace $name | default dict -}}
{{- $meta := $object.metadata | default dict -}}
{{- if not (and (eq $object.apiVersion "v1") (eq $object.kind "ConfigMap") $object.immutable
                (eq $meta.name $name) (eq $meta.namespace $namespace) (not $meta.deletionTimestamp)
                (empty $meta.ownerReferences) (empty $object.binaryData)
                (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")
                (eq (dig "annotations" "meta.helm.sh/release-name" "" $meta) "iori-postgres")
                (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $meta) $namespace)
                (eq (get ($object.data | default dict) $key) $source.dsn)) -}}
  {{- fail (printf "the adapter requires the installed immutable mTLS connection %s/%s" $name $key) -}}
{{- end -}}
{{- end -}}
{{- $sources := prepend $source.sources (dict "configMap" (dict "name" $name "items" (list (dict "key" $key "path" $profile.path)))) -}}
{{- if not .sharedCA -}}
  {{- $ca := include "iori.postgresCASource" (dict "projected" (include "iori.useProjectedPins" .root)
                    "cluster" "iori-postgres" "path" "postgres-ca.crt") | mustFromJson -}}
  {{- $sources = append $sources $ca -}}
{{- end -}}
{{- $sources | toJson -}}
{{- end -}}

{{- define "iori.adapterPostgresDSN" -}}
{{- $user := printf "iori_%s" (.role | replace "-" "_") -}}
{{- $leaf := .leaf | default "postgres-client" -}}
{{- include "iori.walCertificateDSN" (dict "role" $user "host" "iori-postgres-rw.prt-iori.svc" "identity" (printf "%s/%s" .mount $leaf)) -}}
{{- end -}}

{{- define "iori.requireKindPostgresCertificateProfile" -}}
{{- $namespace := .namespace -}}
{{- $name := .name -}}
{{- $cluster := .cluster | default dict -}}
{{- if ne (include "iori.cnpgCertificateAuthentication" $cluster) "true" -}}
  {{- fail "the installed Cluster must be the certificate-only Kind PostgreSQL Cluster" -}}
{{- end -}}
{{- $init := dig "spec" "bootstrap" "initdb" (dict) $cluster -}}
{{- $trust := dig "spec" "certificates" (dict) $cluster -}}
{{- if not (and (eq $namespace "prt-iori") (eq $name "iori-postgres")
                (eq $cluster.metadata.namespace $namespace) (eq $cluster.metadata.name $name)
                (not $cluster.metadata.deletionTimestamp) (eq $init.database "iori") (eq $init.owner "iori_migrate")
                (eq $trust.clientCASecret "iori-postgres-ca") (eq $trust.serverCASecret "iori-postgres-ca")
                (eq $trust.serverTLSSecret "tls-iori-postgres-server")
                (eq $trust.replicationTLSSecret (include "iori.baoCertificateSecret" "iori-postgres-replication"))) -}}
  {{- fail "the installed Cluster must match the exact Kind PostgreSQL certificate profile" -}}
{{- end -}}
{{- end -}}
