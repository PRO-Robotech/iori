{{- define "iori.cnpgTenantTLSGuardV3" -}}
{{- $enrolled := .Values.databaseOrder.nativeEnrollment.kubernetes -}}
{{- $signer := $enrolled.serverCA.tlsSecretWriter -}}
{{- $writer := "system:serviceaccount:prt-iori:iori-controller" -}}
{{- $server := $enrolled.serverCA.issuerName -}}
{{- $replication := "bao-iori-cnpg-replication-client" -}}
{{- $broker := "bao-iori-cnpg-migration-broker-client" -}}
{{- $pattern := "^iori-[a-f0-9]{24}-pg-(server|replication|migration-broker)-tls$" -}}
{{- $issuers := list $server $replication $broker | toJson -}}
{{- $certManager := printf "request.userInfo.username == '%s' && request.userInfo.uid == '%s'" $signer.username $signer.uid -}}
{{- $active := printf "namespaceObject != null && dyn(namespaceObject.metadata).uid == '%s' && namespaceObject.status.phase == 'Active' && !has(namespaceObject.metadata.deletionTimestamp)" $enrolled.namespaceUid -}}
{{- range $kind := list "certificates" "certificaterequests" "secrets" }}
{{- $secret := eq $kind "secrets" -}}
{{- $certificate := eq $kind "certificates" -}}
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
        {{- if $certificate }}
        request.userInfo.username == '{{ $writer }}' ||
        object.metadata.name.matches('{{ $pattern }}') ||
        object.spec.secretName.matches('{{ $pattern }}') ||
        object.spec.issuerRef.name in {{ $issuers }} ||
        (oldObject != null && (oldObject.spec.secretName.matches('{{ $pattern }}') ||
          oldObject.spec.issuerRef.name in {{ $issuers }}))
        {{- else if $secret }}
        has(object.metadata.name) && object.metadata.name.matches('{{ $pattern }}')
        {{- else }}
        object.spec.issuerRef.name in {{ $issuers }} ||
        (oldObject != null && oldObject.spec.issuerRef.name in {{ $issuers }}) ||
        (has(object.metadata.annotations) && 'cert-manager.io/certificate-name' in object.metadata.annotations &&
          object.metadata.annotations['cert-manager.io/certificate-name'].matches('{{ $pattern }}'))
        {{- end }}
  variables:
    - name: certificateName
      expression: {{ ternary "object.metadata.name" "object.metadata.annotations['cert-manager.io/certificate-name']" (or $secret $certificate) | quote }}
    - name: serving
      expression: "variables.certificateName.endsWith('-server-tls')"
    - name: issuer
      expression: >-
        variables.serving ? '{{ $server }}' :
        (variables.certificateName.endsWith('-replication-tls') ? '{{ $replication }}' : '{{ $broker }}')
  validations:
    - expression: {{ $active | quote }}
      message: The enrolled CNPG namespace is no longer active.
    {{- if $certificate }}
    - expression: >-
        request.operation == 'CREATE' && request.userInfo.username == '{{ $writer }}' &&
        variables.certificateName.matches('{{ $pattern }}') &&
        (!has(object.metadata.generateName) || object.metadata.generateName == '') &&
        (!has(object.metadata.annotations) || size(object.metadata.annotations) == 0) &&
        (!has(object.metadata.ownerReferences) || size(object.metadata.ownerReferences) == 0) &&
        (!has(object.metadata.finalizers) || size(object.metadata.finalizers) == 0) &&
        has(object.metadata.labels) && object.metadata.labels == {'app.kubernetes.io/managed-by': 'iori-controller'} &&
        size(dyn(object.spec)) == 8 &&
        object.spec.secretName == variables.certificateName &&
        size(dyn(object.spec.secretTemplate)) == 1 && object.spec.secretTemplate.labels == {'cnpg.io/reload': 'true'} &&
        dyn(object.spec.issuerRef) == {'name': variables.issuer, 'group': 'cert-manager.io', 'kind': 'Issuer'} &&
        size(dyn(object.spec.privateKey)) == 4 && object.spec.privateKey.algorithm == 'ECDSA' &&
        object.spec.privateKey.size == 256 && object.spec.privateKey.encoding == 'PKCS8' && object.spec.privateKey.rotationPolicy == 'Always' &&
        object.spec.duration == '24h' && object.spec.renewBefore == '8h' &&
        (variables.serving ?
          object.spec.dnsNames == [variables.certificateName.replace('-server-tls', '-rw.prt-cnpg.svc')] &&
          object.spec.usages == ['digital signature', 'server auth'] :
          object.spec.commonName == variables.certificateName.replace('-tls', '') &&
          object.spec.usages == ['digital signature', 'client auth'])
      message: Only Iori can request the exact CNPG order certificate.
    {{- else if $secret }}
    - expression: >-
        {{ $certManager }} &&
        object.type == 'kubernetes.io/tls' &&
        has(object.metadata.annotations) &&
        object.metadata.annotations['cert-manager.io/certificate-name'] == variables.certificateName &&
        object.metadata.annotations['cert-manager.io/issuer-name'] == variables.issuer &&
        object.metadata.annotations['cert-manager.io/issuer-kind'] == 'Issuer' &&
        object.metadata.annotations['cert-manager.io/issuer-group'] == 'cert-manager.io' &&
        has(object.metadata.labels) && object.metadata.labels['cnpg.io/reload'] == 'true' &&
        has(object.data) && 'tls.crt' in object.data && 'tls.key' in object.data &&
        (size(object.data) == 2 || (size(object.data) == 3 && 'ca.crt' in object.data))
      message: Only the enrolled cert-manager can publish or rotate this CNPG order key pair.
    {{- else }}
    - expression: >-
        {{ $certManager }} &&
        variables.certificateName.matches('{{ $pattern }}') &&
        object.spec.issuerRef.name == variables.issuer &&
        object.spec.issuerRef.group == 'cert-manager.io' && object.spec.issuerRef.kind == 'Issuer' &&
        has(object.metadata.ownerReferences) && size(object.metadata.ownerReferences) == 1 &&
        object.metadata.ownerReferences[0].kind == 'Certificate' &&
        object.metadata.ownerReferences[0].apiVersion == 'cert-manager.io/v1' &&
        object.metadata.ownerReferences[0].name == variables.certificateName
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
{{- end -}}
