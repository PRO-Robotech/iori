{{- $systems := list "iori" "kaname" -}}
apiVersion: operator.victoriametrics.com/v1beta1
kind: VMAgent
metadata:
  name: {{ .Release.Name }}
  namespace: {{ .Release.Namespace }}
spec:
  replicaCount: 1
  serviceAccountName: iori-observability-vmagent
  # v0.76.0 creates an explicit short-lived Kubernetes token projection.
  disableAutomountServiceAccountToken: true
  disableSelfServiceScrape: true
  useStrictSecurity: true
  selectAllByDefault: false
  enableKubernetesAPISelectors: true
  ignoreNamespaceSelectors: false
  {{- if .Values.kubeletWorkloadUsage.enabled }}
  nodeScrapeSelector:
    matchLabels:
      iori.pro-robotech.io/scrape: kubelet-workload-usage
  {{- end }}
  podScrapeSelector:
    matchExpressions:
      - key: iori.pro-robotech.io/scrape
        operator: In
        values: [cnpg-system, cnpg-tenant]
  {{- if .node }}
  nodeSelector:
    kubernetes.io/hostname: {{ .node.name | quote }}
  {{- end }}
  podMetadata:
    {{- if .node }}
    annotations:
      iori.pro-robotech.io/kubelet-node-uid: {{ .node.uid | quote }}
    {{- end }}
    labels:
      app.kubernetes.io/part-of: iori-observability
  image:
    repository: docker.io/victoriametrics/vmagent
    tag: sha256:81e54ab4b5b7a08ec5bf3056e2e4cf110374e7d7b96824e322f36314c90e30f5
  configReloaderImage: docker.io/victoriametrics/operator@sha256:1fd37115a62e85ef42100e7d4f2022fc656e0354eeaf36b9c5c81ad1d4b184a2
  remoteWrite:
    - url: {{ ternary "https" "http" .Values.managedObservations }}://vmsingle-{{ .Release.Name }}.{{ .Release.Namespace }}.svc:8428/api/v1/write
      {{- if .Values.managedObservations }}
      tlsConfig:
        caFile: /etc/iori/victoria/ca.crt
      {{- end }}
      maxDiskUsage: 512MiB
  resources:
    requests: {cpu: 30m, memory: 64Mi}
    limits: {memory: 256Mi}
  configReloaderResources:
    requests: {cpu: 10m, memory: 24Mi}
    limits: {memory: 96Mi}
  volumes:
    {{- if .Values.managedObservations }}
    - name: victoria-ca
      configMap:
        name: trust-backend-servers
        items: [{key: ca.crt, path: ca.crt}]
    {{- end }}
    {{- if .node }}
    # This single public PEM contains the leaf and its local issuer.
    - name: kubelet-serving-public
      hostPath: {path: /var/lib/kubelet/pki/kubelet.crt, type: File}
    {{- end }}
    {{- range $app := $systems }}
    - name: {{ $app }}-server-ca
      configMap:
        name: trust-{{ $app }}-postgres-anchor
        items: [{key: ca.crt, path: ca.crt}]
    {{- end }}
  volumeMounts:
    {{- if .Values.managedObservations }}
    - {name: victoria-ca, mountPath: /etc/iori/victoria, readOnly: true}
    {{- end }}
    {{- if .node }}
    - name: kubelet-serving-public
      mountPath: /etc/iori/kubelet.crt
      readOnly: true
    {{- end }}
    {{- range $app := $systems }}
    - name: {{ $app }}-server-ca
      readOnly: true
      mountPath: /etc/iori/cnpg/{{ $app }}
    {{- end }}
{{ range $app := $systems -}}
---
apiVersion: operator.victoriametrics.com/v1beta1
kind: VMPodScrape
metadata:
  name: {{ $app }}-postgres
  namespace: {{ $.Release.Namespace }}
  labels:
    iori.pro-robotech.io/scrape: cnpg-system
spec:
  namespaceSelector:
    matchNames: [prt-{{ $app }}]
  selector:
    matchLabels:
      cnpg.io/cluster: {{ $app }}-postgres
      cnpg.io/podRole: instance
  podMetricsEndpoints:
    - port: metrics
      path: /metrics
      scheme: https
      follow_redirects: false
      honorLabels: false
      honorTimestamps: false
      interval: 30s
      scrapeTimeout: 10s
      sampleLimit: 20000
      max_scrape_size: 4MiB
      tlsConfig:
        caFile: /etc/iori/cnpg/{{ $app }}/ca.crt
        serverName: {{ $app }}-postgres-rw.prt-{{ $app }}.svc
      relabelConfigs:
        - {action: keep, sourceLabels: [__meta_kubernetes_pod_container_name, __meta_kubernetes_pod_container_port_number], regex: "postgres;9187"}
        - {targetLabel: cluster_id, replacement: {{ $.Values.clusterId | quote }}}
        - {targetLabel: cnpg_cluster, replacement: {{ $app }}-postgres}
        - {sourceLabels: [__meta_kubernetes_pod_uid], targetLabel: pod_uid}
        - {sourceLabels: [__meta_kubernetes_pod_label_cnpg_io_instanceRole], targetLabel: cnpg_role}
      metricRelabelConfigs:
        - {action: keep, sourceLabels: [__name__], regex: "cnpg_.+"}
{{ end -}}
