{{- define "iori.apiPostgresCertificateAuthentication" -}}
{{- if .Values.api.database.kindGenesis -}}
  {{- $namespace := .Release.Namespace -}}
  {{- $name := .Values.postgresql.name -}}
  {{- $cluster := lookup "postgresql.cnpg.io/v1" "Cluster" $namespace $name -}}
  {{- if not $cluster -}}
    {{- fail "install the Kind PostgreSQL Cluster before enabling the Iori API" -}}
  {{- end -}}
  {{- $init := dig "spec" "bootstrap" "initdb" (dict) $cluster -}}
  {{- $ownerSecret := dig "secret" "name" "" $init -}}
  {{- $trust := dig "spec" "certificates" (dict) $cluster -}}
  {{- if eq (include "iori.cnpgCertificateAuthentication" $cluster) "true" -}}
    {{- if not (and (eq $namespace "prt-iori") (eq $name "iori-postgres")
                    (eq $cluster.metadata.namespace $namespace) (eq $cluster.metadata.name $name)
                    (not $cluster.metadata.deletionTimestamp) (eq $init.database "iori") (eq $init.owner "iori_migrate")
                    (eq $trust.clientCASecret "iori-postgres-ca") (eq $trust.serverCASecret "iori-postgres-ca")
                    (eq $trust.serverTLSSecret "tls-iori-postgres-server")
                    (eq $trust.replicationTLSSecret "tls-iori-postgres-replication")) -}}
      {{- fail "the Iori API requires the exact Kind PostgreSQL certificate profile" -}}
    {{- end -}}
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
      {{- if or (hasKey $.Values.api.materialFiles .) (hasKey $.Values.api.materialBinaryFiles .) -}}
        {{- fail (printf "API materials must omit %q when Kind PostgreSQL certificates are projected" .) -}}
      {{- end -}}
    {{- end -}}
    {{- if has .Values.api.materialSecret (list "tls-iori-postgres-api" "tls-iori-postgres-migrate" "iori-postgres-ca") -}}
      {{- fail "api.materialSecret must be separate from the Kind PostgreSQL certificate materials" -}}
    {{- end -}}
    true
  {{- else if or (ne $ownerSecret "iori-db-migrate-login") (eq $trust.serverTLSSecret "tls-iori-postgres-server")
                  (eq $trust.replicationTLSSecret "tls-iori-postgres-replication") -}}
    {{- fail "the Iori API cannot determine authentication for the installed Kind PostgreSQL Cluster" -}}
  {{- end -}}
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
  runtime.dsn: {{ include "iori.apiPostgresDSN" (dict "host" $host "user" "iori_api" "mount" "/var/run/iori/api") | quote }}
  dsn: {{ include "iori.apiPostgresDSN" (dict "host" $host "user" "iori_migrate" "mount" "/var/run/iori/migrate") | quote }}
{{- end -}}

{{- define "iori.apiPostgresDSN" -}}
{{- printf "postgresql://%s@%s:5432/iori?sslmode=verify-full&sslcert=%s/postgres-client.crt&sslkey=%s/postgres-client.key" .user .host .mount .mount -}}
{{- end -}}

{{- define "iori.apiPostgresSources" -}}
- configMap:
    name: iori-api-postgres-connections
    items:
      - {key: {{ .dsn }}, path: {{ .dsn }}}
- secret:
    name: iori-postgres-ca
    items:
      - {key: ca.crt, path: {{ .ca }}}
- secret:
    name: {{ .certificate }}
    items:
      - {key: tls.crt, path: postgres-client.crt}
      - {key: tls.key, path: postgres-client.key}
{{- end -}}

{{- define "iori.baoAdapterDatabase" -}}
{{- $root := .root -}}
{{- $roles := dict "vault-route" "iori_vault_route_runtime" "vault-workload-guard" "iori_vault_route_runtime"
                   "vault-projection-proof" "iori_vault_projection_reader" "vault-projection-reconcile" "iori_vault_projection_runtime"
                   "workload-fence-reader" "" "workload-readback" "iori_workload_readback_runtime" -}}
{{- if not (and (hasKey $roles .role) (include "iori.apiPostgresCertificateAuthentication" $root)) -}}
  {{- fail "the OpenBao adapter requires a known CNPG mTLS role" -}}
{{- end -}}
{{- $cluster := lookup "postgresql.cnpg.io/v1" "Cluster" "prt-iori" "iori-postgres" -}}
{{- $user := printf "iori_%s" (.role | replace "-" "_") -}}
{{- $grant := get $roles .role -}}
{{- $member := dict -}}
{{- range $r := $cluster.spec.managed.roles -}}
  {{- if eq $r.name $user -}}{{- $member = $r -}}{{- end -}}
{{- end -}}
{{- if not (and $member.login $member.disablePassword (empty $member.passwordSecret)
                (not (or $member.superuser $member.createrole $member.createdb $member.replication $member.bypassrls))
                (or (and $grant (deepEqual $member.inRoles (list $grant))) (and (not $grant) (empty $member.inRoles) (not $member.inherit)))) -}}
  {{- fail (printf "expected the installed certificate-only CNPG role and grants for %s" $user) -}}
{{- end -}}
{{- $leaf := .leaf | default "postgres-client" -}}
{{- $dsn := printf "postgresql://%s@iori-postgres-rw.prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=%s/%s.crt&sslkey=%s/%s.key" $user .mount $leaf .mount $leaf -}}
{{- $sources := include "iori.baoProxyTLS" (dict "root" $root "leaves" (dict $leaf (printf "iori-postgres-%s" .role))) | fromJsonArray -}}
{{- if not .sharedCA -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" "bao-certificates-trust" "items" (list (dict "key" "iori-postgres.anchor.crt" "path" "postgres-ca.crt")))) -}}
{{- end -}}
{{- dict "dsn" $dsn "sources" $sources | mustToJson -}}
{{- end -}}
