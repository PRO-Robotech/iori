{{- define "iori.kaname.authorityDelivery" -}}
{{- $manifests := dict -}}
{{- range $file := list "iori.iam.yaml" "iori-installation.iam.yaml" "iori-controller.iam.yaml" "iori-acl-controller.iam.yaml" -}}
  {{- $path := printf "files/authority/%s" $file -}}
  {{- $_ := set $manifests $file (required (printf "missing Kaname authority manifest %s" $path) ($.Files.Get $path)) -}}
{{- end -}}
{{- $manifests | mustToJson -}}
{{- end -}}

{{- define "iori.kaname.publicationPins" -}}
- name: BOOTSTRAP_PUBLIC_KEY_SHA256
  valueFrom:
    configMapKeyRef:
      name: bao-certificates-public
      key: bootstrap-public.sha256
- name: INITIAL_FEDERATION_SHA256
  valueFrom:
    configMapKeyRef:
      name: iori-kind-identity
      key: initial-federation.sha256
- name: ACL_INITIAL_FEDERATION_SHA256
  valueFrom:
    configMapKeyRef:
      name: iori-kind-identity
      key: acl-initial-federation.sha256
{{- end -}}

{{- define "kaname-installation.publicationInitContainers" -}}
{{- $root := .root -}}
- name: publish-model
  image: {{ $root.Values.kaname.image | quote }}
  imagePullPolicy: {{ $root.Values.kaname.imagePullPolicy }}
  command: [/usr/local/bin/kaname-migrator]
  args:
    - model
    - startup
    - --installation-state-file
    - /etc/kaname/publication/state.json
    - --database-pin-file
    - /etc/kaname/database/database.json
    - --manifest-dir
    - {{ $root.Values.kaname.moduleManifests.dir | quote }}
    - --manifest-sha256
    - {{ .manifestSHA256 | quote }}
    - --bootstrap-pem-sha256
    - $(BOOTSTRAP_PUBLIC_KEY_SHA256)
    - --initial-federation-file
    - /etc/kaname/publication-input/initial-federation.json
    - --initial-federation-sha256
    - $(INITIAL_FEDERATION_SHA256)
    - --acl-initial-federation-file
    - /etc/kaname/publication-input/acl-initial-federation.json
    - --acl-initial-federation-sha256
    - $(ACL_INITIAL_FEDERATION_SHA256)
  env:
    - name: MIGRATOR_DSN
      value: {{ include "kaname-installation.kindPostgresDSN" (list "kaname_migrator" "migrator") | quote }}
    - name: KANAME_EXECUTOR_DSN
      value: {{ include "kaname-installation.kindPostgresDSN" (list "kaname_role_writer" "role-writer") | quote }}
    {{- include "iori.kaname.publicationPins" . | nindent 4 }}
  volumeMounts:
    - {name: publication-input, mountPath: /etc/kaname/publication-input, readOnly: true}
    - {name: publication-state, mountPath: /etc/kaname/publication, readOnly: true}
    - {name: publication-database, mountPath: /etc/kaname/database, readOnly: true}
    - {name: postgres-ca, mountPath: /etc/kaname/postgres-ca, readOnly: true}
    {{- include "kaname-installation.kindPostgresClientMount" "migrator" | nindent 4 }}
    {{- include "kaname-installation.kindPostgresClientMount" "role-writer" | nindent 4 }}
    - name: module-manifests
      mountPath: {{ $root.Values.kaname.moduleManifests.dir | quote }}
      readOnly: true
  resources:
    requests: {cpu: 50m, memory: 96Mi}
    limits: {cpu: "1", memory: 512Mi}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
{{- end -}}

{{- define "kaname-installation.publicationVolumes" -}}
- name: publication-input
  configMap:
    name: iori-kind-identity
    defaultMode: 0440
    items:
      - {key: initial-federation.json, path: initial-federation.json}
      - {key: acl-initial-federation.json, path: acl-initial-federation.json}
- name: publication-state
  projected:
    defaultMode: 0440
    sources:
      - configMap:
          name: kaname-publication-receipt
          optional: false
          items: [{key: state.json, path: state.json}]
      - configMap:
          name: kaname-publication-receipt
          optional: true
          items: [{key: receipt.json, path: receipt.json}]
- name: publication-database
  configMap:
    name: kaname-model-database
    defaultMode: 0440
    items: [{key: database.json, path: database.json}]
{{- end -}}
