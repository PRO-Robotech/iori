{{- define "iori.platform.openbao.managedHTTPS.ownerName" -}}
iori-managed-https-issuer-owner
{{- end -}}

{{- define "iori.platform.openbao.managedHTTPS.ownerUser" -}}
system:serviceaccount:prt-openbao:{{ include "iori.platform.openbao.managedHTTPS.ownerName" . }}
{{- end -}}

{{- define "iori.platform.openbao.managedHTTPS.certManagerUser" -}}
system:serviceaccount:prt-cert-manager:{{ .Values.certManagerServiceAccount }}
{{- end -}}

{{- define "iori.platform.openbao.managedHTTPS.binding" -}}
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: {{ . }}
spec:
  policyName: {{ . }}
  validationActions: [Deny]
{{- end -}}

{{- define "iori.platform.openbao.managedHTTPS.reservedName" -}}
{{- $prefix := .prefix | toJson -}}
({{ .object }} != null && ((has({{ .object }}.metadata.name) && {{ .object }}.metadata.name.startsWith({{ $prefix }})) || (has({{ .object }}.metadata.generateName) && {{ .object }}.metadata.generateName.startsWith({{ $prefix }}))))
{{- end -}}

{{- define "iori.platform.openbao.managedHTTPS.reservedRoleRef" -}}
({{ . }} != null && ({{ . }}.roleRef.kind == 'Role' && {{ . }}.roleRef.name.startsWith('iori-web-') || (has({{ . }}.subjects) && {{ . }}.subjects.exists(subject, subject.kind == 'ServiceAccount' && subject.name.startsWith('iori-web-')))))
{{- end -}}

{{- define "iori.platform.openbao.managedHTTPS.routeIssuerRef" -}}
({{ . }} != null && has({{ . }}.spec) && has({{ . }}.spec.issuerRef) && has({{ . }}.spec.issuerRef.name) && {{ . }}.spec.issuerRef.name.startsWith('bao-iori-web-'))
{{- end -}}
