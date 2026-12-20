{{- define "iori.cnpgQualificationCaptureWAL" -}}
{{- $orders := .Values.databaseOrder | default dict -}}
{{- if hasKey $orders "qualificationCapture" -}}
  {{- $capture := get $orders "qualificationCapture" -}}
  {{- if not (and (include "iori.kindUnifiedWALInstallation" .) (include "iori.databaseOrderQualificationInstalled" .)
                    (.Values.walOwner | default dict).enabled (kindIs "map" $capture)) -}}
    {{- fail "databaseOrder.qualificationCapture requires the unified Kind PostgreSQL qualification and WAL installation" -}}
  {{- end -}}
  {{- $pin := get $capture "walClientSpkiSha256" -}}
  {{- if not (and (eq (len $capture) 1) (kindIs "string" $pin) (regexMatch `^[0-9a-f]{64}$` $pin) (ne $pin (repeat 64 "0"))) -}}
    {{- fail "databaseOrder.qualificationCapture requires its enrolled walClientSpkiSha256" -}}
  {{- end -}}
  {{- dict "uri" "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-wal" "spkiSha256" $pin | toJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.cnpgQualificationCapturePeer" -}}
{{- dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" "prt-cnpg"))
         "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "iori-cnpg-qualification-capture"
                                                  "app.kubernetes.io/instance" "cnpg")) | toJson -}}
{{- end -}}
