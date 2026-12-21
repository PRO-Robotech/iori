{{- define "iori.apiFixedSlotKubernetesReadback" -}}
{{- $config := get .root.Values.api.materialFiles "config.json" | mustFromJson -}}
{{- $platform := get $config "platform" | default dict -}}
{{- $evidence := get $platform "evidence" | default dict -}}
{{- $slots := get $evidence "kubernetesReadback" -}}
{{- $namespaces := dict -}}
{{- if and (hasKey $evidence "kubernetesReadback") (ne $slots nil) -}}
  {{- if not (kindIs "slice" $slots) -}}
    {{- fail "platform.evidence.kubernetesReadback must be an array of pinned Deployment slots" -}}
  {{- end -}}
  {{- $clusters := dict -}}
  {{- $dnsLabel := `[a-z0-9]([-a-z0-9]*[a-z0-9])?` -}}
  {{- $dnsName := printf "^%s(\\.%s)*$" $dnsLabel $dnsLabel -}}
  {{- range $entry := $slots -}}
    {{- if not (and (kindIs "map" $entry) (kindIs "map" (get $entry "slot"))) -}}
      {{- fail "platform.evidence.kubernetesReadback requires a pinned Deployment slot in every entry" -}}
    {{- end -}}
    {{- $slot := $entry.slot -}}
    {{- $cluster := get $slot "clusterId" -}}
    {{- $ns := get $slot "accountId" -}}
    {{- $sa := get $slot "applicationId" -}}
    {{- $deployment := get $slot "deploymentName" -}}
    {{- if not (and (kindIs "string" $cluster) (regexMatch `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` $cluster)
                    (kindIs "string" $ns) (le (len $ns) 63) (regexMatch (printf "^%s$" $dnsLabel) $ns)
                    (kindIs "string" $sa) (le (len $sa) 253) (regexMatch $dnsName $sa)
                    (kindIs "string" $deployment) (le (len $deployment) 253) (regexMatch $dnsName $deployment)) -}}
      {{- fail "platform.evidence.kubernetesReadback requires valid clusterId, accountId, applicationId and deploymentName" -}}
    {{- end -}}
    {{- $_ := set $clusters $cluster true -}}
    {{- $scope := get $namespaces $ns | default (dict "serviceAccounts" (dict) "deployments" (dict)) -}}
    {{- $_ := set $scope.serviceAccounts $sa true -}}
    {{- $_ := set $scope.deployments $deployment true -}}
    {{- $_ := set $namespaces $ns $scope -}}
  {{- end -}}
  {{- if $slots -}}
    {{- if ne (len $clusters) 1 -}}
      {{- fail "platform.evidence.kubernetesReadback requires all slots to use a single installed Kubernetes clusterId" -}}
    {{- end -}}
    {{- $cluster := keys $clusters | first -}}
    {{- if and (or .workloadObservations .cnpgWriterFence) (ne $cluster "iori-kind") -}}
      {{- fail "platform.evidence.kubernetesReadback requires clusterId iori-kind with workload observations or the CNPG writer fence" -}}
    {{- end -}}
    {{- $runtime := get $config "runtime" | default dict -}}
    {{- $enrollment := get $runtime "workloadEnrollment" | default dict -}}
    {{- $victoria := get $runtime "victoria" | default dict -}}
    {{- $initial := get $evidence "initialWorkloadReadback" | default dict -}}
    {{- $proxy := .root.Values.proxy -}}
    {{- $fenceCluster := "" -}}
    {{- if and $proxy.enabled $proxy.fence.enabled -}}
      {{- $fenceCluster = $proxy.fence.clusterId -}}
    {{- end -}}
    {{- range list (get $enrollment "clusterId") (get $victoria "clusterId") (get $initial "clusterId") $fenceCluster -}}
      {{- if and . (ne . $cluster) -}}
        {{- fail "platform.evidence.kubernetesReadback clusterId must match the installed cluster profiles" -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $namespaces | mustToJson -}}
{{- end -}}

{{- define "iori.apiFixedSlotKubernetesRBAC" -}}
{{- $name := .name -}}
{{- $namespace := .root.Release.Namespace -}}
{{- $subject := dict "kind" "ServiceAccount" "name" .serviceAccount "namespace" $namespace -}}
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {{ $name }}
rules:
  - {apiGroups: [""], resources: [namespaces], resourceNames: {{ keys .namespaces | sortAlpha | toJson }}, verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: {{ $name }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: {{ $name }}}
subjects: [{{ $subject | toJson }}]
{{- range $ns, $scope := .namespaces }}
{{- $role := printf "%s-%s" $name $ns }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: {{ $role }}
  namespace: {{ $ns | quote }}
rules:
  - {apiGroups: [""], resources: [serviceaccounts], resourceNames: {{ keys $scope.serviceAccounts | sortAlpha | toJson }}, verbs: [get]}
  - {apiGroups: [apps], resources: [deployments], resourceNames: {{ keys $scope.deployments | sortAlpha | toJson }}, verbs: [get]}
  - {apiGroups: [""], resources: [pods], verbs: [list]}
  - {apiGroups: [apps], resources: [replicasets], verbs: [list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: {{ $role }}
  namespace: {{ $ns | quote }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: {{ $role }}}
subjects: [{{ $subject | toJson }}]
{{- end }}
{{- end -}}
