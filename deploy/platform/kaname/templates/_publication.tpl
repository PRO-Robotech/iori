{{- define "iori.kaname.authorityDelivery" -}}
{{- $manifests := dict -}}
{{- range $file := list "iori.iam.yaml" "iori-installation.iam.yaml" "iori-controller.iam.yaml" -}}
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
{{- end -}}

{{- define "kaname-installation.publicationContainer" -}}
{{- $root := index . 0 -}}
{{- $step := index . 1 -}}
- name: {{ $step.name }}
  {{- if $step.postgres }}
  image: {{ $root.Values.adapterImage | quote }}
  imagePullPolicy: IfNotPresent
  args: [kaname-publication-database, {{ $step.phase | quote }}]
  {{- else }}
  image: {{ $root.Values.kaname.image | quote }}
  imagePullPolicy: {{ $root.Values.kaname.imagePullPolicy }}
  command: [/var/run/iori/hook/iori-adapter]
  args: [kaname-publication-catalog, {{ $step.phase | quote }}]
  env:
    - name: MIGRATOR_DSN
      value: {{ include "kaname-installation.kindPostgresDSN" (list "kaname_migrator" "migrator") | quote }}
    - name: KANAME_EXECUTOR_DSN
      value: {{ include "kaname-installation.kindPostgresDSN" (list "kaname_role_writer" "role-writer") | quote }}
    - name: DELIVERY
      value: {{ $root.Values.kaname.moduleManifests.dir | default "/etc/kaname/manifests" | quote }}
    {{- if eq $step.phase "complete" }}
    {{- include "iori.kaname.publicationPins" . | nindent 4 }}
    {{- end }}
  {{- end }}
  volumeMounts:
    - {name: owner, mountPath: /owner, readOnly: true}
    {{- include "kaname-installation.kindPostgresClientMount" "migrator" | nindent 4 }}
    - {name: postgres-ca, mountPath: /etc/kaname/postgres-ca, readOnly: true}
    {{- if not $step.postgres }}
    - {name: iori-hook, mountPath: /var/run/iori/hook, readOnly: true}
    {{- include "kaname-installation.kindPostgresClientMount" "role-writer" | nindent 4 }}
    {{- end }}
    - {name: publication-work, mountPath: /work}
    {{- if not $step.postgres }}
    - name: module-manifests
      mountPath: {{ $root.Values.kaname.moduleManifests.dir | default "/etc/kaname/manifests" | quote }}
      readOnly: true
    {{- end }}
  resources:
    requests: {cpu: 50m, memory: 96Mi}
    limits: {cpu: "1", memory: 512Mi}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
{{- end -}}

{{- define "kaname-installation.receiptContainer" -}}
{{- $installation := index . 0 -}}
{{- $phase := index . 1 -}}
- name: {{ ternary "claim-receipt" "publish-receipt" (eq $phase "claim") }}
  image: {{ $installation.adapterImage | quote }}
  imagePullPolicy: IfNotPresent
  args: [kaname-publication-receipt, {{ $phase | quote }}]
  env:
    - name: RELEASE_NAME
      value: {{ $installation.root.Release.Name | quote }}
    - name: RELEASE_NAMESPACE
      valueFrom:
        fieldRef:
          fieldPath: metadata.namespace
    - name: PUBLICATION_RECEIPT_PROFILE
      value: {{ get $installation.annotations "kaname.cloud/publication-profile" | quote }}
    - name: DELIVERY_FINGERPRINT
      valueFrom:
        fieldRef:
          fieldPath: metadata.annotations['kaname.cloud/publication-delivery-fingerprint']
    {{- include "iori.kaname.publicationPins" . | nindent 4 }}
  resources:
    requests: {cpu: 20m, memory: 24Mi}
    limits: {cpu: 200m, memory: 96Mi}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
  volumeMounts:
    - {name: publication-work, mountPath: /work, readOnly: {{ eq $phase "seal" }}}
    - {name: receipt-kube, mountPath: /kube, readOnly: true}
    - {name: owner, mountPath: /owner, readOnly: true}
{{- end -}}

{{- define "kaname-installation.publicationInitContainers" -}}
{{- $installation := . -}}
{{- include "kaname-installation.publicationContainer" (list .root (dict "name" "inspect-database" "phase" "inspect" "postgres" true)) }}
{{ include "kaname-installation.receiptContainer" (list . "claim") }}
{{- range $step := list (dict "name" "prepare-database" "phase" "prepare" "postgres" true)
                         (dict "name" "publish-catalog" "phase" "publish")
                         (dict "name" "enroll-writer-seats" "phase" "seats" "postgres" true)
                         (dict "name" "complete-publication" "phase" "complete")
                         (dict "name" "confirm-database" "phase" "confirm" "postgres" true) }}
{{ include "kaname-installation.publicationContainer" (list $installation.root $step) }}
{{- end }}
{{ include "kaname-installation.receiptContainer" (list . "seal") }}
{{- end -}}

{{- define "kaname-installation.publicationVolumes" -}}
- name: publication-work
  emptyDir: {}
- name: owner
  projected:
    defaultMode: 0440
    sources:
      - configMap:
          name: kaname-publication-owner
          items: [{key: migration-version, path: migration-version}]
      - configMap:
          name: iori-kind-identity
          items: [{key: initial-federation.json, path: initial-federation.json}]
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
