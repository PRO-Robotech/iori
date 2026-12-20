{{- define "iori.singleReleaseKindDatabase" -}}
{{- if and (eq .Release.Name "iori") (eq .Release.Namespace "prt-iori")
    .Values.api.enabled .Values.api.database.kindGenesis .Values.proxy.enabled
    (.Values.walOwner | default dict).enabled (eq (include "iori.walOwnerWorkload" .) "iori-proxy") -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.databaseClientsSelectors" -}}
{{- $clients := list (dict "app.kubernetes.io/name" "iori-api" "app.kubernetes.io/instance" "iori-api") -}}
{{- with (include "iori.workloadJournalPeerLabels" .) -}}
  {{- $clients = append $clients (. | fromJson) -}}
{{- end -}}
{{- if .Values.vaultRoute.enabled -}}
  {{- $clients = append $clients (include "iori.vaultRoutePeerLabels" . | fromJson) -}}
{{- end -}}
{{- $proxy := .Values.proxy | default dict -}}
{{- if ($proxy.fence | default dict).enabled -}}
  {{- $clients = append $clients (include "iori.workloadFenceReadbackLabels" . | fromJson) -}}
{{- end -}}
{{- if ($proxy.workloadGuard | default dict).enabled -}}
  {{- $clients = append $clients (include "iori.workloadGuardLabels" . | fromJson) -}}
{{- end -}}
{{- $callers := (.Values.walOwner | default dict).allowedCallers | default dict -}}
{{- range (include "iori.vaultProjectionCallerPeers" (dict "root" . "callers" $callers) | fromJsonArray) -}}
  {{- $clients = append $clients .podSelector.matchLabels -}}
{{- end -}}
{{- if and (include "iori.vaultProjectionProofInProxy" .) (not (hasKey $callers "projectionProof")) -}}
  {{- $clients = append $clients (include "iori.vaultProjectionPeerLabels" (dict "root" . "mode" "proof") | fromJson) -}}
{{- end -}}
{{- if and (include "iori.kindUnifiedWALInstallation" .) (.Values.openBaoBindingLease | default dict).enabled -}}
  {{- /* The signer must remain isolated from PostgreSQL until WAL admission. */ -}}
  {{- $clients = append $clients (dict "app.kubernetes.io/name" "iori-openbao-binding-lease" "app.kubernetes.io/instance" .Release.Name) -}}
{{- end -}}
{{- $clients | toJson -}}
{{- end -}}

{{- define "iori.workloadJournalPeerLabels" -}}
{{- $controller := .Values.assignmentController | default dict -}}
{{- if and $controller.enabled ($controller.workloadJournal | default dict).enabled -}}
  {{- dict "app.kubernetes.io/name" "iori-controller" "app.kubernetes.io/instance" "iori-controller" | toJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.databaseClientsContainer" -}}
- name: {{ ternary "open-database-clients" "wait-database-clients" .open }}
  image: {{ required "walOwner.image is required for the database fence" .root.Values.walOwner.image | quote }}
  imagePullPolicy: IfNotPresent
  args: [database-clients, --config, /var/run/iori/database-clients/config.json{{ if .open }}, --open{{ end }}]
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: ["ALL"]}
  resources:
    requests: {cpu: 20m, memory: 24Mi}
    limits: {cpu: 250m, memory: 80Mi}
  volumeMounts:
    - {name: database-clients, mountPath: /var/run/iori/database-clients, readOnly: true}
{{- end -}}

{{- define "iori.databaseClientsVolume" -}}
{{- $root := . -}}
{{- if hasKey . "root" -}}
  {{- $root = .root -}}
{{- end -}}
- name: database-clients
  projected:
    defaultMode: 288
    sources:
      - configMap:
          name: iori-postgres-clients
          items: [{key: config.json, path: config.json}]
      - configMap:
          name: iori-wal-genesis-intake
          {{- if and (hasKey . "root") (include "iori.kindUnifiedWALInstallation" $root) }}
          optional: true
          {{- end }}
          items: [{key: intake.json, path: intake.json}]
      - configMap:
          name: kube-root-ca.crt
          items: [{key: ca.crt, path: ca.crt}]
      - serviceAccountToken:
          path: token
          expirationSeconds: 600
{{- end -}}
