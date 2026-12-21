{{- $parts := list `[0-9a-f]{8}` `[0-9a-f]{4}` `[0-9a-f]{4}` `[0-9a-f]{4}` `[0-9a-f]{12}` -}}
{{- $uid := join "-" $parts -}}
{{- $sliceUID := join "_" $parts -}}
{{- $slices := list -}}
{{- range $base := list "kubepods" "kubelet-kubepods" -}}
  {{- $parent := printf `/%s\.slice` $base -}}
  {{- if eq $base "kubelet-kubepods" -}}
    {{- $parent = printf `/kubelet\.slice%s` $parent -}}
  {{- end -}}
  {{- $slices = append $slices (printf `%s/%s-pod%s\.slice` $parent $base $sliceUID) -}}
  {{- range $qos := list "burstable" "besteffort" -}}
    {{- $slice := printf "%s-%s" $base $qos -}}
    {{- $slices = append $slices (printf `%s/%s\.slice/%s-pod%s\.slice` $parent $slice $slice $sliceUID) -}}
  {{- end -}}
{{- end -}}
{{- $roots := printf `%s|/kubepods/(burstable/|besteffort/)?pod%s` (join "|" $slices) $uid -}}
{{- $sandbox := printf `(?:%s)/cri-containerd-[0-9a-f]{64}\.scope` (join "|" $slices) -}}
{{- $device := `(/dev/)?[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}` -}}
apiVersion: operator.victoriametrics.com/v1beta1
kind: VMNodeScrape
metadata:
  name: iori-kubelet-workload-usage
  namespace: {{ .Release.Namespace }}
  labels:
    iori.pro-robotech.io/scrape: kubelet-workload-usage
spec:
  scheme: https
  path: /metrics/cadvisor
  follow_redirects: false
  honorLabels: false
  honorTimestamps: false
  interval: 10s
  scrapeTimeout: 4s
  # Three core rows and three eth0 sandbox rows per Pod with two block I/O rows per device.
  # At the Kind kubelet default of 110 Pods, the existing limit allows 15 devices per Pod.
  sampleLimit: 4000
  max_scrape_size: 16MiB
  bearerTokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token
  tlsConfig:
    {{- if .node }}
    caFile: /etc/iori/kubelet.crt
    serverName: {{ .node.name | quote }}
    {{- else }}
    caFile: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
    {{- end }}
  relabelConfigs:
    {{- if .node }}
    - {action: keep, sourceLabels: [__meta_kubernetes_node_name], regex: {{ regexQuoteMeta .node.name | quote }}}
    - {action: keep, sourceLabels: [__meta_kubernetes_node_address_InternalIP], regex: {{ regexQuoteMeta .node.ip | quote }}}
    {{- end }}
    # Kubernetes discovery supplies the InternalIP. Kind uses the exact DNS SAN above.
    - {action: keep, sourceLabels: [__meta_kubernetes_node_address_InternalIP], regex: '(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+'}
    - {sourceLabels: [__meta_kubernetes_node_address_InternalIP], regex: '((?:[0-9]{1,3}\.){3}[0-9]{1,3})', targetLabel: __address__, replacement: '${1}:10250'}
    - {sourceLabels: [__meta_kubernetes_node_address_InternalIP], regex: '([0-9a-fA-F:]*:[0-9a-fA-F:]+)', targetLabel: __address__, replacement: '[${1}]:10250'}
    - {sourceLabels: [__meta_kubernetes_node_name], targetLabel: node_name}
    - {sourceLabels: [__address__], targetLabel: kubelet_endpoint}
    - {targetLabel: cluster_id, replacement: {{ .Values.clusterId | quote }}}
  metricRelabelConfigs:
    # The Pod root is the CPU, memory and block I/O aggregate. The infra container
    # owns the sandbox network counters. Collect only the default Kind CNI interface.
    - action: keep
      if:
        - {{ printf `{__name__="container_cpu_usage_seconds_total",cpu="total",container="",id=~%s}` (quote $roots) | quote }}
        - {{ printf `{__name__=~"container_(memory_working_set_bytes|start_time_seconds)",container="",id=~%s}` (quote $roots) | quote }}
        - {{ printf `{__name__=~"container_fs_(reads|writes)_bytes_total",container="",id=~%s,device=~%s}` (quote $roots) (quote $device) | quote }}
        - {{ printf `{__name__=~"container_network_(receive|transmit)_bytes_total",container="POD",id=~%s,interface="eth0"}` (quote $sandbox) | quote }}
        - {{ printf `{__name__="container_start_time_seconds",container="POD",id=~%s}` (quote $sandbox) | quote }}
    - sourceLabels: [id]
      regex: '.*pod([0-9a-f]{8})[-_]([0-9a-f]{4})[-_]([0-9a-f]{4})[-_]([0-9a-f]{4})[-_]([0-9a-f]{12})(?:\.slice)?(?:/cri-containerd-[0-9a-f]{64}\.scope)?'
      targetLabel: pod_uid
      replacement: '${1}-${2}-${3}-${4}-${5}'
    # Keep the established three metric families on the existing six-label contract.
    - {action: labeldrop, if: '{__name__!~"container_fs_(reads|writes)_bytes_total"}', regex: device}
    - {action: labeldrop, if: '{__name__!~"container_network_(receive|transmit)_bytes_total"}', regex: interface}
    - if: '{__name__="container_start_time_seconds",container="POD"}'
      targetLabel: __name__
      replacement: iori_cadvisor_pod_network_sandbox_start_time_seconds
    - {sourceLabels: [__name__], regex: 'container_(.+)', targetLabel: __name__, replacement: 'iori_cadvisor_pod_${1}'}
    - {action: labelkeep, regex: '__name__|cluster_id|node_name|kubelet_endpoint|pod_uid|id|device|interface'}
