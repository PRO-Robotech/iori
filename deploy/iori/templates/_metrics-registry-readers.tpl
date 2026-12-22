{{/* Kubelet swaps this whole directory when the controller publishes a revision.
The readers never need a Kubernetes token or access to the primary registry. */}}
{{- define "iori.metricsRegistryMount" -}}
{{- dict "name" "metrics-registry" "mountPath" "/etc/iori/observations" "readOnly" true | mustToJson -}}
{{- end -}}

{{- define "iori.metricsRegistryVolume" -}}
{{- $items := list (dict "key" "registry.json" "path" "registry.json") -}}
{{- dict "name" "metrics-registry" "configMap" (dict "name" "iori-metrics-registry" "defaultMode" 288 "items" $items) | mustToJson -}}
{{- end -}}
