{{- define "iori.kyvernoAdmissionRBAC.commonLabels" -}}
app.kubernetes.io/instance: iori-kyverno
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: iori-kyverno
app.kubernetes.io/version: "3.10.0"
helm.sh/chart: kyverno-3.10.0
{{- end }}

{{- define "iori.kyvernoAdmissionRBAC.labels" -}}
app.kubernetes.io/component: admission-controller
app.kubernetes.io/name: kyverno-admission-controller
{{ include "iori.kyvernoAdmissionRBAC.commonLabels" . }}
{{- end }}

{{- define "iori.kyvernoAdmissionRBAC.subjects" -}}
- kind: ServiceAccount
  name: kyverno-admission-controller
  namespace: {{ .Release.Namespace | quote }}
{{- end }}
