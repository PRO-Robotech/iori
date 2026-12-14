{{- define "iori.observability.name" -}}
{{- if gt (len .Release.Name) 40 -}}
{{- fail "observability release name must be at most 40 characters" -}}
{{- end -}}
{{- .Release.Name -}}
{{- end -}}

{{- define "iori.observability.backendLabels" -}}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/part-of: iori-observability
app.kubernetes.io/component: {{ .Component }}
{{- end -}}

{{- define "iori.observability.bindings" -}}
{{- $routes := dict -}}
{{- $tenants := dict -}}
{{- $applicationTenants := dict -}}
{{- $applicationScopes := dict -}}
{{- $accounts := dict -}}
{{- $accountNumbers := dict -}}
{{- $bindings := dict -}}
{{- $workloads := dict -}}
{{- $pods := dict -}}
{{- range concat .Values.routeBindings (.Values.workloadBindings | default (list)) -}}
  {{- $scope := join "/" (list .accountId .projectId .applicationId) -}}
  {{- $app := join "/" (list .accountId .applicationId) -}}
  {{- $accountNumber := toString (int64 .logsTenant.accountId) -}}
  {{- $tenant := printf "%s_%s" $accountNumber (toString (int64 .logsTenant.projectId)) -}}
  {{- if and (hasKey $applicationScopes $app) (ne (get $applicationScopes $app) $scope) -}}
    {{- fail (printf "Iori application %s has inconsistent Project ownership" $app) -}}
  {{- end -}}
  {{- if and (hasKey $tenants $tenant) (ne (get $tenants $tenant) $scope) -}}
    {{- fail (printf "VictoriaLogs tenant %s is bound to distinct applications" $tenant) -}}
  {{- end -}}
  {{- if and (hasKey $applicationTenants $scope) (ne (get $applicationTenants $scope) $tenant) -}}
    {{- fail (printf "application %s is bound to distinct VictoriaLogs tenants" $scope) -}}
  {{- end -}}
  {{- if or (and (hasKey $accounts .accountId) (ne (get $accounts .accountId) $accountNumber)) (and (hasKey $accountNumbers $accountNumber) (ne (get $accountNumbers $accountNumber) .accountId)) -}}
    {{- fail (printf "VictoriaLogs AccountID %s has an inconsistent Account binding" $accountNumber) -}}
  {{- end -}}
  {{- $_ := set $applicationScopes $app $scope -}}
  {{- $_ := set $tenants $tenant $scope -}}
  {{- $_ := set $applicationTenants $scope $tenant -}}
  {{- $_ := set $accounts .accountId $accountNumber -}}
  {{- $_ := set $accountNumbers $accountNumber .accountId -}}
  {{- $labels := dict "cluster_id" $.Values.clusterId "account_id" .accountId "project_id" .projectId "application_id" .applicationId "environment_id" .environmentId "tenant" $tenant -}}
  {{- if hasKey . "routeName" -}}
    {{- $route := join "/" (list .accountId .routeName) -}}
    {{- if hasKey $routes $route -}}
      {{- fail (printf "duplicate HTTPRoute binding %s" $route) -}}
    {{- end -}}
    {{- $_ := set $routes $route true -}}
    {{- $id := sha256sum (join "/" (list $.Values.clusterId .accountId .projectId .applicationId .environmentId .gatewayName .routeName (toString (int64 .routeRevision)) $tenant)) -}}
    {{- $_ := set $labels "gateway_name" .gatewayName -}}
    {{- $_ := set $labels "route_name" .routeName -}}
    {{- $_ := set $bindings $id $labels -}}
  {{- else -}}
    {{- if and (eq .source "iori_app") (ne .podNamespace .accountId) -}}
      {{- fail (printf "application log Pod namespace %s must match Account %s" .podNamespace .accountId) -}}
    {{- end -}}
    {{- $origin := join "/" (list .podNamespace .podUid .containerName) -}}
    {{- $pod := join "/" (list .podNamespace .podName $scope .environmentId) -}}
    {{- if hasKey $workloads $origin -}}
      {{- fail (printf "duplicate workload log binding %s" $origin) -}}
    {{- end -}}
    {{- if and (hasKey $pods .podUid) (ne (get $pods .podUid) $pod) -}}
      {{- fail (printf "workload Pod UID %s is bound to distinct Pods or scopes" .podUid) -}}
    {{- end -}}
    {{- $_ := set $pods .podUid $pod -}}
    {{- $_ := set $labels "pod_name" .podName -}}
    {{- $_ := set $labels "source" .source -}}
    {{- if eq .source "iori_database" -}}
      {{- $_ := set $labels "database_id" .databaseId -}}
    {{- end -}}
    {{- $_ := set $workloads $origin $labels -}}
  {{- end -}}
{{- end -}}
{{- dict "bindings" $bindings "workloads" $workloads "tenants" $tenants | toJson -}}
{{- end -}}
