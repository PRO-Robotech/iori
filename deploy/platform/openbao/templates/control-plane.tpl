{{- define "iori.platform.openbao.controlPlaneBackend" -}}
{{/* Match the single ready Kubernetes control-plane backend in the Kind identity chart. */}}
{{- $slice := lookup "discovery.k8s.io/v1" "EndpointSlice" "default" "kubernetes" | default dict -}}
{{- $sliceMeta := get $slice "metadata" | default dict -}}
{{- $backends := list -}}
{{- $apiPort := 6443 -}}
{{- $httpsPort := false -}}
{{- range $slice.ports -}}
  {{- if and (eq .name "https") (eq .protocol "TCP") (eq (int .port) $apiPort) -}}
    {{- $httpsPort = true -}}
  {{- end -}}
{{- end -}}
{{- if and (eq $slice.apiVersion "discovery.k8s.io/v1") (eq $slice.kind "EndpointSlice") (eq $slice.addressType "IPv4")
          (eq $sliceMeta.name "kubernetes") (eq $sliceMeta.namespace "default") (empty $sliceMeta.deletionTimestamp)
          (eq (dig "labels" "kubernetes.io/service-name" "" $sliceMeta) "kubernetes") $httpsPort -}}
  {{- range $slice.endpoints -}}
    {{- if and (dig "conditions" "ready" false .) (not (dig "conditions" "terminating" false .)) -}}
      {{- $backends = concat $backends .addresses -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $apiIP := first $backends | default "" -}}
{{- $octet := `(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])` -}}
{{- if not (and (eq (len $backends) 1) (regexMatch (printf `^(%s\.){3}%s$` $octet $octet) $apiIP)
          (not (regexMatch `^(0\.|127\.|169\.254\.|22[4-9]\.|23[0-9]\.|24[0-9]\.|25[0-5]\.)` $apiIP))
          (not (has $apiIP (list "10.96.0.1" "10.244.0.1")))) -}}
  {{- fail (printf "%s requires exactly one Ready IPv4 backend in the default/kubernetes HTTPS EndpointSlice" .) -}}
{{- end -}}
{{- dict "address" $apiIP "port" $apiPort "origin" (printf "https://%s:%d" $apiIP $apiPort) | mustToJson -}}
{{- end -}}
