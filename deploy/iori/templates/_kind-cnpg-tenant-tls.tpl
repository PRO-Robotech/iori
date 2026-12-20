{{- define "iori.cnpgTenantTLSGuard" -}}
{{- $enrolled := .Values.databaseOrder.nativeEnrollment.kubernetes -}}
{{- $signer := $enrolled.serverCA.tlsSecretWriter -}}
{{- $issuer := $enrolled.serverCA.issuerName -}}
{{- $writer := "system:serviceaccount:prt-iori:iori-controller" -}}
{{- $pattern := "^iori-[a-f0-9]{24}-pg-server-tls$" -}}
{{- $certManager := printf "request.userInfo.username == '%s' && request.userInfo.uid == '%s'" $signer.username $signer.uid -}}
{{- $active := printf "namespaceObject != null && dyn(namespaceObject.metadata).uid == '%s' && namespaceObject.status.phase == 'Active' && !has(namespaceObject.metadata.deletionTimestamp)" $enrolled.namespaceUid -}}
{{- if .Values.databaseOrder.nativeEnrollment.migration }}
{{ include "iori.cnpgTenantTLSGuardV3" . }}
{{- else }}
{{- range $kind := list "certificates" "certificaterequests" "secrets" }}
{{- $secret := eq $kind "secrets" -}}
{{- $name := printf "iori-cnpg-tenant-%s" $kind }}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: {{ $name }}}
spec:
  failurePolicy: Fail
  matchConstraints:
    matchPolicy: Exact
    resourceRules:
      - apiGroups: [{{ ternary "" "cert-manager.io" $secret | quote }}]
        apiVersions: [v1]
        resources: [{{ $kind }}]
        operations: [CREATE, UPDATE]
        scope: Namespaced
  matchConditions:
    - name: infrastructure
      expression: "request.namespace == 'prt-cnpg'"
    - name: reserved
      expression: >-
        {{- if eq $kind "certificates" }}
        request.userInfo.username == '{{ $writer }}' ||
        object.metadata.name.matches('{{ $pattern }}') ||
        object.spec.secretName.matches('{{ $pattern }}') ||
        object.spec.issuerRef.name == '{{ $issuer }}' ||
        (oldObject != null && (oldObject.spec.secretName.matches('{{ $pattern }}') ||
          oldObject.spec.issuerRef.name == '{{ $issuer }}'))
        {{- else if $secret }}
        has(object.metadata.name) && object.metadata.name.matches('{{ $pattern }}')
        {{- else }}
        object.spec.issuerRef.name == '{{ $issuer }}' ||
        (oldObject != null && oldObject.spec.issuerRef.name == '{{ $issuer }}')
        {{- end }}
  validations:
    - expression: {{ $active | quote }}
      message: The enrolled CNPG namespace is no longer active.
    {{- if eq $kind "certificates" }}
    - expression: >-
        request.operation == 'CREATE' && request.userInfo.username == '{{ $writer }}' &&
        object.metadata.name.matches('{{ $pattern }}') &&
        (!has(object.metadata.generateName) || object.metadata.generateName == '') &&
        (!has(object.metadata.annotations) || size(object.metadata.annotations) == 0) &&
        (!has(object.metadata.ownerReferences) || size(object.metadata.ownerReferences) == 0) &&
        (!has(object.metadata.finalizers) || size(object.metadata.finalizers) == 0) &&
        has(object.metadata.labels) && object.metadata.labels == {'app.kubernetes.io/managed-by': 'iori-controller'} &&
        size(dyn(object.spec)) == 8 &&
        object.spec.secretName == object.metadata.name &&
        size(dyn(object.spec.secretTemplate)) == 1 && object.spec.secretTemplate.labels == {'cnpg.io/reload': 'true'} &&
        dyn(object.spec.issuerRef) == {'name': '{{ $issuer }}', 'group': 'cert-manager.io', 'kind': 'Issuer'} &&
        object.spec.dnsNames == [object.metadata.name.replace('-server-tls', '-rw.prt-cnpg.svc')] &&
        size(dyn(object.spec.privateKey)) == 4 && object.spec.privateKey.algorithm == 'ECDSA' &&
        object.spec.privateKey.size == 256 && object.spec.privateKey.encoding == 'PKCS8' && object.spec.privateKey.rotationPolicy == 'Always' &&
        object.spec.duration == '24h' && object.spec.renewBefore == '8h' &&
        object.spec.usages == ['digital signature', 'server auth']
      message: Only Iori can request the exact CNPG writer certificate for an order.
    {{- else if $secret }}
    - expression: >-
        {{ $certManager }} &&
        object.type == 'kubernetes.io/tls' &&
        has(object.metadata.annotations) &&
        object.metadata.annotations['cert-manager.io/certificate-name'] == object.metadata.name &&
        object.metadata.annotations['cert-manager.io/issuer-name'] == '{{ $issuer }}' &&
        object.metadata.annotations['cert-manager.io/issuer-kind'] == 'Issuer' &&
        object.metadata.annotations['cert-manager.io/issuer-group'] == 'cert-manager.io' &&
        has(object.metadata.labels) && object.metadata.labels['cnpg.io/reload'] == 'true' &&
        has(object.data) && 'tls.crt' in object.data && 'tls.key' in object.data &&
        (size(object.data) == 2 || (size(object.data) == 3 && 'ca.crt' in object.data))
      message: Only the enrolled cert-manager can publish or rotate this CNPG server key pair.
    {{- else }}
    - expression: >-
        {{ $certManager }} &&
        object.spec.issuerRef.name == '{{ $issuer }}' &&
        object.spec.issuerRef.group == 'cert-manager.io' && object.spec.issuerRef.kind == 'Issuer' &&
        has(object.metadata.annotations) &&
        object.metadata.annotations['cert-manager.io/certificate-name'].matches('{{ $pattern }}') &&
        has(object.metadata.ownerReferences) && size(object.metadata.ownerReferences) == 1 &&
        object.metadata.ownerReferences[0].kind == 'Certificate' &&
        object.metadata.ownerReferences[0].apiVersion == 'cert-manager.io/v1' &&
        object.metadata.ownerReferences[0].name == object.metadata.annotations['cert-manager.io/certificate-name']
      message: Only cert-manager can use the CNPG Issuer for its owning Certificate.
    {{- end }}
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: {{ $name }}}
spec:
  policyName: {{ $name }}
  validationActions: [Deny]
{{- end }}
{{- end }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: iori-cnpg-tenant-tls-reader}
rules:
  - apiGroups: [admissionregistration.k8s.io]
    resources: [validatingadmissionpolicies, validatingadmissionpolicybindings]
    resourceNames: [openbao-consumer-cas, iori-cnpg-tenant-certificates, iori-cnpg-tenant-certificaterequests, iori-cnpg-tenant-secrets]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: iori-cnpg-tenant-tls-reader}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: iori-cnpg-tenant-tls-reader}
subjects: [{kind: ServiceAccount, namespace: prt-cnpg, name: iori-cnpg-qualification-capture}]
{{- end -}}
