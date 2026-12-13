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
{{- range .Values.routeBindings -}}
  {{- $route := join "/" (list .accountId .routeName) -}}
  {{- $scope := join "/" (list .accountId .projectId .applicationId) -}}
  {{- $app := join "/" (list .accountId .applicationId) -}}
  {{- $accountNumber := toString (int64 .logsTenant.accountId) -}}
  {{- $tenant := printf "%s_%s" $accountNumber (toString (int64 .logsTenant.projectId)) -}}
  {{- if hasKey $routes $route -}}
    {{- fail (printf "duplicate HTTPRoute binding %s" $route) -}}
  {{- end -}}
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
  {{- $_ := set $routes $route true -}}
  {{- $_ := set $applicationScopes $app $scope -}}
  {{- $_ := set $tenants $tenant $scope -}}
  {{- $_ := set $applicationTenants $scope $tenant -}}
  {{- $_ := set $accounts .accountId $accountNumber -}}
  {{- $_ := set $accountNumbers $accountNumber .accountId -}}
  {{- $id := sha256sum (join "/" (list $.Values.clusterId .accountId .projectId .applicationId .environmentId .gatewayName .routeName (toString (int64 .routeRevision)) $tenant)) -}}
  {{- $_ := set $bindings $id (dict "cluster_id" $.Values.clusterId "account_id" .accountId "project_id" .projectId "application_id" .applicationId "environment_id" .environmentId "gateway_name" .gatewayName "route_name" .routeName "tenant" $tenant) -}}
{{- end -}}
{{- dict "bindings" $bindings "tenants" $tenants | toJson -}}
{{- end -}}
