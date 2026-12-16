{{- define "kaname-installation.publicationContainer" -}}
{{- $root := index . 0 -}}
{{- $step := index . 1 -}}
{{- $keySHA256 := index . 2 -}}
{{- $kindIdentity := $root.Values.publication.kindIdentity -}}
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
      {{- if $kindIdentity }}
      value: kaname_migrator
      {{- else }}
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-app
          key: username
    - name: PGPASSWORD
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-app
          key: password
      {{- end }}
    - name: PGSSLMODE
      value: verify-full
    - name: PGSSLROOTCERT
      {{- if $kindIdentity }}
      value: /etc/kaname/postgres-openssl-ca/ca.crt
    - name: PGSSLCERT
      value: {{ printf "%s/tls.crt" (include "kaname-installation.kindPostgresClientPath" "migrator") }}
    - name: PGSSLKEY
      value: {{ printf "%s/tls.key" (include "kaname-installation.kindPostgresClientPath" "migrator") }}
      {{- else }}
      value: /etc/kaname/postgres-ca/ca.crt
      {{- end }}
    - name: PGCONNECT_TIMEOUT
      value: "5"
  {{- else }}
  image: {{ $root.Values.kaname.image | quote }}
  imagePullPolicy: {{ $root.Values.kaname.imagePullPolicy }}
  command: ["/bin/sh", "/owner/publish.sh", {{ $step.phase | quote }}]
  env:
    - name: MIGRATOR_DSN
      {{- if $kindIdentity }}
      value: {{ include "kaname-installation.kindPostgresDSN" (list "kaname_migrator" "migrator") | quote }}
    - name: KANAME_EXECUTOR_DSN
      value: {{ include "kaname-installation.kindPostgresDSN" (list "kaname_role_writer" "role-writer") | quote }}
      {{- else }}
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-migration-dsn
          key: dsn
    - name: KANAME_EXECUTOR_DSN
      valueFrom:
        secretKeyRef:
          name: kaname-postgres-migration-dsn
          key: executor
      {{- end }}
    - name: DELIVERY
      value: {{ $root.Values.kaname.moduleManifests.dir | default "/etc/kaname/manifests" | quote }}
    {{- if eq $step.phase "complete" }}
    - name: BOOTSTRAP_PUBLIC_KEY_SHA256
      value: {{ $keySHA256 | quote }}
    {{- with (include "kaname-installation.federation" $root | fromJson).sha256 }}
    - name: INITIAL_FEDERATION_SHA256
      value: {{ . | quote }}
    {{- end }}
    {{- end }}
  {{- end }}
  volumeMounts:
    - name: owner
      mountPath: /owner
      readOnly: true
    {{- if $kindIdentity }}
    {{- include "kaname-installation.kindPostgresClientMount" "migrator" | nindent 4 }}
    {{- if $step.postgres }}
    - name: postgres-openssl-ca
      mountPath: /etc/kaname/postgres-openssl-ca
      readOnly: true
    {{- else }}
    {{- include "kaname-installation.kindPostgresClientMount" "role-writer" | nindent 4 }}
    {{- end }}
    {{- end }}
    {{- if not (and $kindIdentity $step.postgres) }}
    - name: postgres-ca
      mountPath: /etc/kaname/postgres-ca
      readOnly: true
    {{- end }}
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

{{/* The publisher and the immutable owner bundle must consume one document.
     A Kind identity is always fetched through a namespaced, read-only lookup. */}}
{{- define "kaname-installation.federation" -}}
{{- $p := .Values.publication -}}
{{- if not (kindIs "bool" $p.kindIdentity) -}}
  {{- fail "publication.kindIdentity must be a boolean" -}}
{{- end -}}
{{- $doc := $p.initialFederation -}}
{{- $digest := $p.initialFederationSHA256 -}}
{{- if $p.kindIdentity -}}
  {{- if or $doc $digest -}}
    {{- fail "publication.kindIdentity cannot be combined with a supplied federation or digest" -}}
  {{- end -}}
  {{- $record := lookup "v1" "ConfigMap" "prt-kaname" "iori-kind-identity" | default dict -}}
  {{- $data := $record.data | default dict -}}
  {{- if not (and $record.immutable (empty $record.binaryData) (eq (len $data) 3)
             (dig "metadata" "uid" "" $record) (not (dig "metadata" "deletionTimestamp" "" $record))
             (eq (dig "metadata" "labels" "app.kubernetes.io/managed-by" "" $record) "Helm")
             (eq (dig "metadata" "annotations" "meta.helm.sh/release-name" "" $record) "iori-kind-identity")
             (eq (dig "metadata" "annotations" "meta.helm.sh/release-namespace" "" $record) "prt-kaname")
             (regexMatch `^[A-Za-z0-9_-]{43}$` (get $data "signer.kid"))) -}}
    {{- fail "install iori-kind-identity in prt-kaname before the initial Kaname publication" -}}
  {{- end -}}
  {{- $doc = get $data "initial-federation.json" -}}
  {{- $digest = get $data "initial-federation.sha256" -}}
  {{- if or (empty $doc) (gt (len $doc) 16384) (ne ($doc | sha256sum) $digest) -}}
    {{- fail "Kind federation digest does not match the installation record" -}}
  {{- end -}}
  {{- $fed := mustFromJson $doc -}}
  {{- $now := now | unixEpoch | int64 -}}
  {{- if not (and (kindIs "map" $fed) (eq (len $fed) 10)
                  (eq $fed.issuer "https://kubernetes.default.svc.cluster.local")
                  (eq $fed.keyAlgorithm "RS256")
                  (regexMatch `^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n?$` ($fed.publicKeyPem | default ""))
                  (eq $fed.module "iori-controller-installation") (eq $fed.accountId "acc1a18042d81fb438d6")
                  (eq $fed.serviceAccountName "kacho-iori-controller")
                  (eq $fed.subject "system:serviceaccount:prt-iori:iori-controller")
                  (eq $fed.audience "https://iori-api-private.prt-iori.svc.cluster.local:9443")
                  (regexMatch `^soc[0-9a-hjkmnp-tv-z]{17}$` ($fed.clientId | default ""))
                  (gt (int64 $fed.expiresAt) $now) (le (int64 $fed.expiresAt) (add $now 172800))) -}}
    {{- fail "Kind federation must bind the current issuer, controller, private API and allowed lifetime" -}}
  {{- end -}}
{{- end -}}
{{- dict "document" $doc "sha256" $digest | mustToJson -}}
{{- end -}}
