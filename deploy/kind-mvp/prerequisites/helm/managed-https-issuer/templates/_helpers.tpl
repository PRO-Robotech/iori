{{- define "managed-https-issuer.ownerName" -}}
iori-managed-https-issuer-owner
{{- end -}}

{{- define "managed-https-issuer.ownerUser" -}}
system:serviceaccount:prt-openbao:{{ include "managed-https-issuer.ownerName" . }}
{{- end -}}

{{- define "managed-https-issuer.certManagerUser" -}}
system:serviceaccount:prt-cert-manager:{{ .Values.certManagerServiceAccount }}
{{- end -}}

{{- define "managed-https-issuer.binding" -}}
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: {{ . }}
spec:
  policyName: {{ . }}
  validationActions: [Deny]
{{- end -}}

{{- define "managed-https-issuer.reservedName" -}}
{{- $prefix := .prefix | toJson -}}
({{ .object }} != null && ((has({{ .object }}.metadata.name) && {{ .object }}.metadata.name.startsWith({{ $prefix }})) || (has({{ .object }}.metadata.generateName) && {{ .object }}.metadata.generateName.startsWith({{ $prefix }}))))
{{- end -}}

{{- define "managed-https-issuer.reservedRoleRef" -}}
({{ . }} != null && ({{ . }}.roleRef.kind == 'Role' && {{ . }}.roleRef.name.startsWith('iori-web-') || (has({{ . }}.subjects) && {{ . }}.subjects.exists(subject, subject.kind == 'ServiceAccount' && subject.name.startsWith('iori-web-')))))
{{- end -}}

{{- define "managed-https-issuer.routeIssuerRef" -}}
({{ . }} != null && has({{ . }}.spec) && has({{ . }}.spec.issuerRef) && has({{ . }}.spec.issuerRef.name) && {{ . }}.spec.issuerRef.name.startsWith('bao-iori-web-'))
{{- end -}}
