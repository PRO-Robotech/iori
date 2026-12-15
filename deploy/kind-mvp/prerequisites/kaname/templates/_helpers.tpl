{{- define "kaname-installation.publicationContainer" -}}
{{- $root := index . 0 -}}
{{- $step := index . 1 -}}
{{- $keySHA256 := index . 2 -}}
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
      value: {{ $root.Values.kaname.moduleManifests.dir | default "/etc/kaname/manifests" | quote }}
    {{- if eq $step.phase "complete" }}
    - name: BOOTSTRAP_PUBLIC_KEY_SHA256
      value: {{ $keySHA256 | quote }}
    {{- with $root.Values.publication.initialFederationSHA256 }}
    - name: INITIAL_FEDERATION_SHA256
      value: {{ . | quote }}
    {{- end }}
    {{- end }}
  {{- end }}
  volumeMounts:
    - name: owner
      mountPath: /owner
      readOnly: true
    - name: postgres-ca
      mountPath: /etc/kaname/postgres-ca
      readOnly: true
    - name: publication-work
      mountPath: /work
    {{- if not $step.postgres }}
    - name: module-manifests
      mountPath: {{ $root.Values.kaname.moduleManifests.dir | default "/etc/kaname/manifests" | quote }}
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

{{- define "kaname-installation.receiptContainer" -}}
{{- $installation := index . 0 -}}
{{- $phase := index . 1 -}}
- name: {{ ternary "claim-receipt" "publish-receipt" (eq $phase "claim") }}
  image: {{ $installation.publisherImage | quote }}
  imagePullPolicy: IfNotPresent
  command: ["python3", "-B", "/receipt/publish-receipt.py", {{ $phase | quote }}]
  env:
    - name: RELEASE_NAME
      value: {{ $installation.root.Release.Name | quote }}
    - name: RELEASE_NAMESPACE
      valueFrom:
        fieldRef:
          fieldPath: metadata.namespace
    - name: DELIVERY_FINGERPRINT
      valueFrom:
        fieldRef:
          fieldPath: metadata.annotations['kaname.cloud/publication-delivery-fingerprint']
  resources:
    requests: {cpu: 20m, memory: 24Mi}
    limits: {cpu: 200m, memory: 96Mi}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
  volumeMounts:
    - {name: publication-work, mountPath: /work, readOnly: {{ eq $phase "seal" }}}
    - {name: receipt-script, mountPath: /receipt, readOnly: true}
    - {name: receipt-kube, mountPath: /kube, readOnly: true}
{{- end -}}

{{- define "kaname-installation.publicationInitContainers" -}}
{{- $installation := . -}}
{{- include "kaname-installation.publicationContainer" (list .root (dict "name" "inspect-database" "phase" "inspect" "postgres" true) .keySHA256) }}
{{ include "kaname-installation.receiptContainer" (list . "claim") }}
{{- range $step := list (dict "name" "prepare-database" "phase" "prepare" "postgres" true)
                         (dict "name" "publish-catalog" "phase" "publish")
                         (dict "name" "enroll-writer-seats" "phase" "seats" "postgres" true)
                         (dict "name" "complete-publication" "phase" "complete")
                         (dict "name" "confirm-database" "phase" "confirm" "postgres" true) }}
{{ include "kaname-installation.publicationContainer" (list $installation.root $step $installation.keySHA256) }}
{{- end }}
{{ include "kaname-installation.receiptContainer" (list . "seal") }}
{{- end -}}

{{- define "kaname-installation.publicationVolumes" -}}
- name: publication-work
  emptyDir: {}
- name: owner
  configMap:
    name: kaname-publication-owner
- name: receipt-script
  configMap:
    name: kaname-publication-owner
    items: [{key: publish-receipt.py, path: publish-receipt.py}]
- name: receipt-kube
  projected:
    defaultMode: 0440
    sources:
      - serviceAccountToken:
          path: token
          expirationSeconds: 600
      - configMap:
          name: kube-root-ca.crt
          items: [{key: ca.crt, path: ca.crt}]
{{- end -}}
