{{- define "kaname-installation.publicationContainer" -}}
{{- $root := index . 0 -}}
{{- $step := index . 1 -}}
{{- $fingerprint := index . 2 -}}
- name: {{ $step.name }}
  {{- if $step.postgres }}
  image: {{ $root.Values.database.image | quote }}
  command: ["/bin/sh", "/owner/prepare-database.sh", {{ $step.phase | quote }}]
  env:
    - name: PGHOST
      value: kaname-postgres-rw.prt-kaname.svc
    - name: PGPORT
      value: "5432"
    - name: PGDATABASE
      value: kaname
    - name: PGUSER
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-app
          key: username
    - name: PGPASSWORD
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-app
          key: password
    - name: PGSSLMODE
      value: verify-full
    - name: PGSSLROOTCERT
      value: /etc/kaname/postgres-ca/ca.crt
    - name: PGCONNECT_TIMEOUT
      value: "5"
  {{- else }}
  image: {{ $root.Values.kaname.image | quote }}
  imagePullPolicy: {{ $root.Values.kaname.imagePullPolicy }}
  command: ["/bin/sh", "/owner/publish.sh", {{ $step.phase | quote }}]
  env:
    - name: MIGRATOR_DSN
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-migration-dsn
          key: dsn
    - name: KANAME_EXECUTOR_DSN
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-migration-dsn
          key: executor
    - name: DELIVERY
      value: /etc/kaname/manifests
    {{- if eq $step.phase "complete" }}
    - name: BOOTSTRAP_PUBLIC_KEY_SHA256
      value: {{ $fingerprint | quote }}
    {{- end }}
  {{- end }}
  volumeMounts:
    - name: owner
      mountPath: /owner
      readOnly: true
    - name: postgres-ca
      mountPath: /etc/kaname/postgres-ca
      readOnly: true
    - name: work
      mountPath: /work
    {{- if not $step.postgres }}
    - name: delivery
      mountPath: /etc/kaname/manifests
      readOnly: true
    {{- end }}
  resources:
    requests:
      cpu: 50m
      memory: 96Mi
    limits:
      cpu: "1"
      memory: 512Mi
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: [ALL]
{{- end -}}
