{{- define "iori.platform.openbao.kindKubelet" -}}
{{- if not (kindIs "bool" .root.Values.kindKubeletServing) -}}
  {{- fail "kindKubeletServing must be a boolean" -}}
{{- end -}}
{{- if .root.Values.kindKubeletServing -}}
  {{- $nodes := lookup "v1" "Node" "" "" | default dict -}}
  {{- if not (and (eq .root.Release.Namespace "prt-openbao") (eq .root.Release.Name "openbao")
             (eq $nodes.apiVersion "v1") (eq $nodes.kind "NodeList") (eq (len ($nodes.items | default list)) 1)) -}}
    {{- fail "kindKubeletServing requires the single installed Kind control-plane Node" -}}
  {{- end -}}
  {{- $node := first $nodes.items -}}
  {{- $m := $node.metadata | default dict -}}
  {{- $name := $m.name | default "" -}}
  {{- $labels := $m.labels | default dict -}}
  {{- $status := $node.status | default dict -}}
  {{- $want := list (dict "type" "InternalIP" "address" .backend.address) (dict "type" "Hostname" "address" $name) -}}
  {{- if not (and (eq $node.kind "Node") (eq $node.apiVersion "v1") (empty $m.deletionTimestamp)
        (regexMatch `^[a-z0-9]([a-z0-9-]{0,47}[a-z0-9])?-control-plane$` $name)
        (regexMatch `^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$` ($m.uid | default ""))
        (hasKey $labels "node-role.kubernetes.io/control-plane") (eq (get $labels "kubernetes.io/hostname") $name)
        (eq (int (dig "daemonEndpoints" "kubeletEndpoint" "Port" 0 $status)) 10250)
        (or (deepEqual $status.addresses $want) (deepEqual $status.addresses (reverse $want)))) -}}
    {{- fail "kindKubeletServing requires the pinned Kind node identity, hostname and control-plane IP" -}}
  {{- end -}}
  {{- dict "name" $name "uid" $m.uid "address" .backend.address | mustToJson -}}
{{- else -}}{}
{{- end -}}
{{- end -}}

{{- define "iori.platform.openbao.kindKubeletRBAC" -}}
{{- $name := "iori-kind-kubelet-serving" -}}
{{- $signer := "kubernetes.io/kubelet-serving" -}}
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: {{ $name }}}
rules:
  - apiGroups: [""]
    resources: [nodes]
    resourceNames: [{{ .name | quote }}]
    verbs: [get]
  - apiGroups: [certificates.k8s.io]
    resources: [certificatesigningrequests]
    verbs: [get, list]
  - apiGroups: [certificates.k8s.io]
    resources: [certificatesigningrequests/approval]
    verbs: [patch]
  - apiGroups: [certificates.k8s.io]
    resources: [signers]
    resourceNames: [{{ $signer | quote }}]
    verbs: [approve]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: {{ $name }}}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: {{ $name }}}
subjects:
  - {kind: ServiceAccount, name: openbao-platform-controller, namespace: prt-openbao}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: {{ $name }}.iori.pro-robotech.io}
spec:
  failurePolicy: Fail
  paramKind: {apiVersion: v1, kind: Node}
  matchConstraints:
    matchPolicy: Exact
    resourceRules:
      - apiGroups: [certificates.k8s.io]
        apiVersions: [v1]
        operations: [UPDATE]
        resources: [certificatesigningrequests/approval]
        scope: Cluster
  matchConditions:
    - name: only-platform-approvals
      expression: request.userInfo.username == 'system:serviceaccount:prt-openbao:openbao-platform-controller'
  validations:
    - expression: >-
        params != null && params.metadata.name == '{{ .name }}' && params.metadata.uid == '{{ .uid }}' &&
        !has(params.metadata.deletionTimestamp) &&
        params.status.addresses.size() == 2 &&
        params.status.addresses.exists(a, a.type == 'Hostname' && a.address == '{{ .name }}') &&
        params.status.addresses.exists(a, a.type == 'InternalIP' && a.address == '{{ .address }}')
      message: The installed Kind node identity must still match the installation.
    - expression: >-
        oldObject.spec.signerName == '{{ $signer }}' &&
        oldObject.spec.username == 'system:node:{{ .name }}' &&
        oldObject.spec.groups.size() == 2 && 'system:nodes' in oldObject.spec.groups &&
        'system:authenticated' in oldObject.spec.groups &&
        oldObject.spec.usages == ['digital signature', 'server auth'] &&
        !has(oldObject.spec.expirationSeconds) &&
        object.spec == oldObject.spec && object.metadata.uid == oldObject.metadata.uid &&
        (!has(oldObject.status) || ((!has(oldObject.status.conditions) || oldObject.status.conditions.size() == 0) &&
        !has(oldObject.status.certificate))) &&
        object.status.conditions.size() == 1 && object.status.conditions[0].type == 'Approved' &&
        object.status.conditions[0].status == 'True' && object.status.conditions[0].reason == 'IoriPinnedKindNode'
      message: Only a pending kubelet serving request from the installed control plane may be approved.
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: {{ $name }}.iori.pro-robotech.io}
spec:
  policyName: {{ $name }}.iori.pro-robotech.io
  paramRef: {name: {{ .name | quote }}, parameterNotFoundAction: Deny}
  validationActions: [Deny]
{{- end -}}
