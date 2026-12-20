{{- define "iori.nativeJobPodConditions" -}}
{{- $account := "request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')" -}}
{{- $creator := "request.userInfo.username == 'system:serviceaccount:kube-system:job-controller'" -}}
{{- $owner := "(has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(ref, has(ref.controller) && ref.controller && ref.apiVersion == 'batch/v1' && ref.kind == 'Job'))" -}}
{{- $previous := "(request.operation == 'UPDATE' && has(oldObject.metadata.ownerReferences) && oldObject.metadata.ownerReferences.exists(ref, has(ref.controller) && ref.controller && ref.apiVersion == 'batch/v1' && ref.kind == 'Job'))" -}}
{{- $labels := "(has(%[1]s.metadata.labels) && ('batch.kubernetes.io/controller-uid' in %[1]s.metadata.labels || 'controller-uid' in %[1]s.metadata.labels))" -}}
- name: account-namespace
  expression: {{ $account | quote }}
- name: protected-job-pod
  expression: {{ if .mutate }}{{ printf "%s || %s" $creator $owner | quote }}{{ else }}{{ printf "%s || %s || %s || %s || (request.operation == 'UPDATE' && %s)" $creator $owner $previous (printf $labels "object") (printf $labels "oldObject") | quote }}{{ end }}
{{- end -}}

{{- define "iori.nativeJobWriterResources" -}}
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: iori-native-job-writer
rules:
  - {apiGroups: [batch], resources: [jobs], verbs: [create, get]}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: iori-native-job-writer
spec:
  failurePolicy: Fail
  matchConstraints:
    matchPolicy: Exact
    resourceRules:
      - {operations: [CREATE, UPDATE, DELETE], apiGroups: [rbac.authorization.k8s.io], apiVersions: [v1], resources: [rolebindings], scope: Namespaced}
  matchConditions:
    - name: controller-or-reserved-role-binding
      expression: >-
        (request.operation == 'CREATE' && request.userInfo.username == 'system:serviceaccount:prt-iori:iori-controller') ||
        (object != null && (object.metadata.name == 'iori-native-job-writer' || object.roleRef.name == 'iori-native-job-writer')) ||
        (oldObject != null && (oldObject.metadata.name == 'iori-native-job-writer' || oldObject.roleRef.name == 'iori-native-job-writer'))
  variables:
    - name: binding
      expression: "request.operation == 'DELETE' ? oldObject : object"
    - name: metadata
      expression: dyn(variables.binding.metadata)
    - name: exactBinding
      expression: >-
        namespaceObject != null && request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$') &&
        namespaceObject.metadata.name == request.namespace &&
        variables.binding.metadata.name == 'iori-native-job-writer' && variables.metadata['namespace'] == request.namespace &&
        (!has(variables.metadata.generateName) || variables.metadata.generateName == '') &&
        (!has(variables.metadata.labels) || size(variables.metadata.labels) == 0) &&
        (!has(variables.metadata.ownerReferences) || size(variables.metadata.ownerReferences) == 0) &&
        (!has(variables.metadata.finalizers) || size(variables.metadata.finalizers) == 0) &&
        has(variables.metadata.annotations) && size(variables.metadata.annotations) == 1 &&
        'iori.pro-robotech.io/job-namespace-uid' in variables.metadata.annotations &&
        variables.metadata.annotations['iori.pro-robotech.io/job-namespace-uid'] == dyn(namespaceObject.metadata).uid &&
        variables.binding.roleRef.apiGroup == 'rbac.authorization.k8s.io' && variables.binding.roleRef.kind == 'ClusterRole' &&
        variables.binding.roleRef.name == 'iori-native-job-writer' &&
        has(variables.binding.subjects) && size(variables.binding.subjects) == 1 &&
        variables.binding.subjects[0].kind == 'ServiceAccount' && variables.binding.subjects[0].name == 'iori-controller' &&
        'namespace' in dyn(variables.binding.subjects[0]) && dyn(variables.binding.subjects[0])['namespace'] == 'prt-iori' &&
        (!has(variables.binding.subjects[0].apiGroup) || variables.binding.subjects[0].apiGroup == '')
  validations:
    - expression: >-
        variables.exactBinding &&
        ((request.operation == 'CREATE' && request.userInfo.username == 'system:serviceaccount:prt-iori:iori-controller' &&
          namespaceObject.status.phase == 'Active' && !has(namespaceObject.metadata.deletionTimestamp)) ||
         (request.operation == 'DELETE' && namespaceObject.status.phase == 'Terminating'))
      message: The native Job writer binding requires its installed controller and verified account namespace.
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: iori-native-job-writer
spec:
  policyName: iori-native-job-writer
  validationActions: [Deny]
{{- end -}}

{{- define "iori.nativeJobValidatingHooks" -}}
- name: native-job.iori.pro-robotech.io
  admissionReviewVersions: [v1]
  sideEffects: NoneOnDryRun
  failurePolicy: Fail
  matchPolicy: Exact
  timeoutSeconds: 5
  clientConfig:
    service: {name: {{ .service | quote }}, namespace: {{ .namespace | quote }}, path: /validate/native-job, port: 443}
  matchConditions:
    - name: account-job-or-namespace
      expression: "(request.resource.group == 'batch' && request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')) || (request.resource.group == '' && request.name.matches('^acc[0-9a-hjkmnp-tv-z]{17}$'))"
  rules:
    - {operations: [CREATE, UPDATE, DELETE], apiGroups: [batch], apiVersions: [v1], resources: [jobs, jobs/status], scope: Namespaced}
    - {operations: [UPDATE, DELETE], apiGroups: [""], apiVersions: [v1], resources: [namespaces, namespaces/status, namespaces/finalize], scope: Cluster}
- name: native-job-pod.iori.pro-robotech.io
  admissionReviewVersions: [v1]
  sideEffects: NoneOnDryRun
  failurePolicy: Fail
  matchPolicy: Exact
  timeoutSeconds: 5
  clientConfig:
    service: {name: {{ .service | quote }}, namespace: {{ .namespace | quote }}, path: /validate/native-job-pod, port: 443}
  matchConditions:
    {{- include "iori.nativeJobPodConditions" (dict "mutate" false) | nindent 4 }}
  rules:
    - {operations: [CREATE, UPDATE], apiGroups: [""], apiVersions: [v1], resources: [pods], scope: Namespaced}
    - {operations: [UPDATE], apiGroups: [""], apiVersions: [v1], resources: [pods/ephemeralcontainers], scope: Namespaced}
{{- end -}}

{{- define "iori.nativeJobMutatingHook" -}}
- name: native-job-pod.iori.pro-robotech.io
  admissionReviewVersions: [v1]
  sideEffects: None
  reinvocationPolicy: Never
  failurePolicy: Fail
  matchPolicy: Exact
  timeoutSeconds: 5
  clientConfig:
    service: {name: {{ .service | quote }}, namespace: {{ .namespace | quote }}, path: /mutate/native-job-pod, port: 443}
  matchConditions:
    {{- include "iori.nativeJobPodConditions" (dict "mutate" true) | nindent 4 }}
  rules:
    - {operations: [CREATE], apiGroups: [""], apiVersions: [v1], resources: [pods], scope: Namespaced}
{{- end -}}
