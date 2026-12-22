{{- define "iori.kindMetricsProjectionEnabled" -}}
{{- $controller := .Values.assignmentController | default dict -}}
{{- if and (.Values.kindApplication | default dict).enabled $controller.enabled $controller.managedHTTPS -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.kindMetricsRegistry" -}}
{{- $name := "iori-metrics-registry" -}}
{{- $namespace := "prt-iori" -}}
{{- $emptyRegistry := `{"version":1,"tenants":{},"routes":{},"revoked":{}}` -}}
{{- /* Read the destination first. The controller commits the source pin before publishing the projection. */ -}}
{{- $current := lookup "v1" "ConfigMap" $namespace $name | default dict -}}
{{- $source := include "iori.observationRegistry" . | mustFromJson -}}
{{- $sourceUID := $source.metadata.uid -}}
{{- $registry := get $source.data "registry.json" | mustFromJson -}}
{{- if not (and (kindIs "map" $registry) (not (hasKey $registry "metric_projection"))) -}}
  {{- fail "Iori metrics registry requires the primary observation registry" -}}
{{- end -}}
{{- $pinned := hasKey $registry "metric_destination_uid" -}}
{{- if $current -}}
  {{- $meta := $current.metadata | default dict -}}
  {{- $annotations := $meta.annotations | default dict -}}
  {{- $uid := $meta.uid | default "" -}}
  {{- if not (and (eq $current.apiVersion "v1") (eq $current.kind "ConfigMap")
                (eq $meta.namespace $namespace) (eq $meta.name $name)
                (regexMatch `^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$` $uid)
                (ne $uid "00000000-0000-0000-0000-000000000000") (ne $uid $sourceUID)
                $meta.resourceVersion (not $meta.deletionTimestamp) (empty $meta.ownerReferences)
                (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")
                (eq (get $annotations "meta.helm.sh/release-name") .Release.Name)
                (eq (get $annotations "meta.helm.sh/release-namespace") $namespace)
                (eq (get $annotations "helm.sh/resource-policy") "keep")
                (not $current.immutable) (empty $current.binaryData)
                (kindIs "map" $current.data) (eq (len $current.data) 1) (get $current.data "registry.json")) -}}
    {{- fail "cannot reuse an unowned, immutable or incomplete Iori metrics registry" -}}
  {{- end -}}
  {{- if and $pinned (not (deepEqual (get $registry "metric_destination_uid") $uid)) -}}
    {{- fail "the primary observation registry pins a different Iori metrics registry UID" -}}
  {{- end -}}
  {{- $snapshot := get $current.data "registry.json" | mustFromJson -}}
  {{- $placement := dict "source_uid" $sourceUID "destination_uid" $uid -}}
  {{- if not (or (deepEqual $snapshot (mustFromJson $emptyRegistry))
                 (and $pinned (kindIs "map" $snapshot) (deepEqual (get $snapshot "metric_projection") $placement))) -}}
    {{- fail "the retained Iori metrics registry does not belong to the primary observation registry" -}}
  {{- end -}}
{{- else if $pinned -}}
  {{- fail "the primary observation registry pins a missing Iori metrics registry" -}}
{{- end -}}
{{- $resources := include "iori.metricsRegistryResources" (dict "name" $name "namespace" $namespace "bootstrap" (empty $current)
                                                               "registry" $emptyRegistry) | trim -}}
{{- dict "sourceUID" $sourceUID "resources" $resources | mustToJson -}}
{{- end -}}

{{- define "iori.metricsRegistryResources" -}}
{{- if .bootstrap }}
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
  annotations:
    helm.sh/resource-policy: keep
data:
  registry.json: |
    {{ .registry }}
---
{{- end }}
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: {{ .name }}-writer, namespace: {{ .namespace }}}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: [{{ .name }}]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: {{ .name }}-writer, namespace: {{ .namespace }}}
subjects:
  - {kind: ServiceAccount, name: iori-controller, namespace: {{ .namespace }}}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: {{ .name }}-writer}
{{- end -}}
