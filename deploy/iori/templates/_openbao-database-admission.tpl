{{- define "iori.databaseOpenBaoV2KubernetesWriter" -}}
{{- /* OpenBao installs these policies before Iori grants any D5 Kubernetes write.
       The exact specs matter, including which actors and operations are matched. */ -}}
{{- $api := "admissionregistration.k8s.io/v1" -}}
{{- $policyDigests := dict
  "iori-database-data-certificate" "c08bbef779af46d9ce218eb708b4652ec80853044ab186e64d4a2780ca8fdf17"
  "iori-database-data-certificate-request" "1cb03e55ce1b87d06745a307b5720f73255d67adc9a6713936136408bbfb3200"
  "iori-database-data-issuer" "ddec76f68468680294af124984d7485eed9c692c7e79c17f3561a017170b962b"
  "iori-database-data-service-account" "2dec2e8c661256770ea3a85d0f1f071cf8f8f3aaf78e6f7579ebf3d83431f202"
  "iori-database-data-tls-secret" "0484660ea2cbd8098b49c6da993d0ea18995813e9d121cfafdf099c1473589a0"
  "openbao-database-no-legacy-token.iori.pro-robotech.io" "6bd5c7a48684252d6b534e791eab8bce5a924ea715b43a2762c13293dc622bbf"
  "openbao-database-rolebindings.iori.pro-robotech.io" "beeea9771075a2ac4e9d0a57210589c42317bbd02f87318d5bf31d70862a4618"
  "openbao-database-roles.iori.pro-robotech.io" "e779ddb425f6ebcda9eacc7177dc083e7e311d21ba5f069ceaf7c88b7775c741"
  "openbao-database-signer-pod.iori.pro-robotech.io" "e9a16e341a87f253982edeb8a8ebff875db1e4fb3d28a34e252d167ed1c24b8d"
  "openbao-database-token.iori.pro-robotech.io" "ae60d9ade39c893e996b67709a93eabb11d92debe6883b472459b40c67d79123" -}}
{{- range $name, $digest := $policyDigests -}}
  {{- $policy := lookup $api "ValidatingAdmissionPolicy" "" $name | default dict -}}
  {{- $binding := lookup $api "ValidatingAdmissionPolicyBinding" "" $name | default dict -}}
  {{- include "iori.databaseOpenBaoV2GuardIdentity" (dict "object" $policy "kind" "ValidatingAdmissionPolicy" "name" $name) -}}
  {{- include "iori.databaseOpenBaoV2GuardIdentity" (dict "object" $binding "kind" "ValidatingAdmissionPolicyBinding" "name" $name) -}}
  {{- $status := get $policy "status" | default dict -}}
  {{- $generation := int (dig "metadata" "generation" 0 $policy) -}}
  {{- $spec := mustDeepCopy (get $policy "spec" | default dict) -}}
  {{- $constraints := get $spec "matchConstraints" | default dict -}}
  {{- /* The API defaults empty selectors onto the match constraints. */ -}}
  {{- range $selector := list "namespaceSelector" "objectSelector" -}}
    {{- if and (hasKey $constraints $selector) (eq (get $constraints $selector | mustToJson) "{}") -}}
      {{- $_ := unset $constraints $selector -}}
    {{- end -}}
  {{- end -}}
  {{- $expectedBinding := dict "policyName" $name "validationActions" (list "Deny") -}}
  {{- if not (and (gt $generation 0) (eq $generation (int (get $status "observedGeneration")))
                  (kindIs "map" (get $status "typeChecking"))
                  (empty (dig "typeChecking" "expressionWarnings" (list) $status))
                  (eq ($spec | mustToJson | sha256sum) $digest)
                  (eq (get $binding "spec" | mustToJson) ($expectedBinding | mustToJson))) -}}
    {{- fail (printf "databaseOrderRuntime requires the active, exact OpenBao admission guard %s" $name) -}}
  {{- end -}}
{{- end }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: iori-database-v2-enrollment-token
  namespace: prt-openbao
rules:
  - apiGroups: [""]
    resources: [serviceaccounts/token]
    resourceNames: [openbao-platform-controller]
    verbs: [create]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: iori-database-v2-enrollment-token
  namespace: prt-openbao
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: iori-database-v2-enrollment-token}
subjects:
  - {kind: ServiceAccount, namespace: prt-openbao, name: openbao-platform-controller}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: iori-database-v2-certificate-writer
  namespace: prt-iori
rules:
  - apiGroups: [""]
    resources: [serviceaccounts]
    verbs: [get, create]
  - apiGroups: [cert-manager.io]
    resources: [certificates, issuers]
    verbs: [get, create]
  - apiGroups: [cert-manager.io]
    resources: [certificaterequests]
    verbs: [get]
  # Order-derived names are checked by the already installed Fail/Deny
  # policies. Only iori-api and cert-manager obtain their respective exact grants.
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [roles]
    verbs: [get, create, bind, escalate]
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [rolebindings]
    verbs: [get, create]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: iori-database-v2-certificate-writer
  namespace: prt-iori
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: iori-database-v2-certificate-writer}
subjects:
  - {kind: ServiceAccount, namespace: prt-openbao, name: openbao-platform-controller}
{{- end -}}

{{- define "iori.databaseOpenBaoV2GuardIdentity" -}}
{{- $metadata := get .object "metadata" | default dict -}}
{{- $annotations := get $metadata "annotations" | default dict -}}
{{- if not (and (eq .object.apiVersion "admissionregistration.k8s.io/v1") (eq .object.kind .kind)
                (eq $metadata.name .name) (empty $metadata.namespace) $metadata.uid $metadata.resourceVersion
                (empty $metadata.deletionTimestamp) (empty $metadata.ownerReferences)
                (eq (dig "labels" "app.kubernetes.io/managed-by" "" $metadata) "Helm")
                (eq (get $annotations "meta.helm.sh/release-name") "openbao")
                (eq (get $annotations "meta.helm.sh/release-namespace") "prt-openbao")
                (eq (get $annotations "helm.sh/resource-policy") "keep")) -}}
  {{- fail (printf "databaseOrderRuntime requires OpenBao Helm %s %s" .kind .name) -}}
{{- end -}}
{{- end -}}
