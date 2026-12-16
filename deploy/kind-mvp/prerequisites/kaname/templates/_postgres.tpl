{{- define "kaname-installation.kindPostgresClientPath" -}}
{{- printf "/etc/kaname/postgres-tls/%s" . -}}
{{- end -}}

{{- define "kaname-installation.kindPostgresDSN" -}}
{{- $user := index . 0 -}}
{{- $path := include "kaname-installation.kindPostgresClientPath" (index . 1) -}}
{{- printf "postgres://%s@kaname-postgres-rw.prt-kaname.svc:5432/kaname?sslmode=verify-full&sslrootcert=/etc/kaname/postgres-ca/ca.crt&sslcert=%s/tls.crt&sslkey=%s/tls.key" $user $path $path -}}
{{- end -}}

{{- define "kaname-installation.kindPostgresClientVolume" -}}
- name: postgres-tls-{{ . }}
  secret:
    secretName: tls-kaname-postgres-{{ . }}
    defaultMode: 0440
    items:
      - {key: tls.crt, path: tls.crt}
      - {key: tls.key, path: tls.key}
{{- end -}}

{{- define "kaname-installation.kindPostgresClientMount" -}}
- name: postgres-tls-{{ . }}
  mountPath: {{ include "kaname-installation.kindPostgresClientPath" . }}
  readOnly: true
{{- end -}}

{{- define "kaname-installation.kindPostgresVolumes" -}}
{{- range $role := list "migrator" "runtime" "role-writer" -}}
{{ include "kaname-installation.kindPostgresClientVolume" $role }}
{{ end -}}
- name: postgres-openssl-ca
  secret:
    secretName: kaname-postgres-ca
    items: [{key: ca.crt, path: ca.crt}]
{{- end -}}
