{{- define "iori.singleReleaseKindDatabase" -}}
{{- if and (eq .Release.Name "iori") (eq .Release.Namespace "prt-iori")
    .Values.api.enabled .Values.api.database.kindGenesis .Values.proxy.enabled
    (.Values.walOwner | default dict).enabled (eq (include "iori.walOwnerWorkload" .) "iori-proxy") -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.databaseClientsSelectors" -}}
{{- $clients := list (dict "app.kubernetes.io/name" "iori-api" "app.kubernetes.io/instance" "iori-api") -}}
{{- if .Values.vaultRoute.enabled -}}
  {{- $clients = append $clients (dict "app.kubernetes.io/name" "iori-vault-route" "app.kubernetes.io/instance" "iori-vault-route") -}}
{{- end -}}
{{- $callers := (.Values.walOwner | default dict).allowedCallers | default dict -}}
{{- range (include "iori.vaultProjectionCallerPeers" (dict "root" . "callers" $callers) | fromJsonArray) -}}
  {{- $clients = append $clients .podSelector.matchLabels -}}
{{- end -}}
{{- $clients | toJson -}}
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
- name: database-clients
  projected:
    defaultMode: 288
    sources:
      - configMap:
          name: iori-postgres-clients
          items: [{key: config.json, path: config.json}]
      - configMap:
          name: iori-wal-genesis-intake
          items: [{key: intake.json, path: intake.json}]
      - configMap:
          name: kube-root-ca.crt
          items: [{key: ca.crt, path: ca.crt}]
      - serviceAccountToken:
          path: token
          expirationSeconds: 600
{{- end -}}
