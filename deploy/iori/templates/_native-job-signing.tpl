{{- define "iori.nativeJobControllerKey" -}}
{{- dict "native-jobs/job-owner-seed/v1" "job-owner.seed" | mustToJson -}}
{{- end -}}

{{- define "iori.nativeJobProof" -}}
{{- dict "issuer" "iori-job-owner" "keyId" "v1" "publicKey" "@iori-public:job-owner.ed25519"
         "scopes" (list (dict "kind" "jobs" "targetId" "native-jobs" "mechanism" "fenced_at_owner")) | mustToJson -}}
{{- end -}}

{{- define "iori.nativeJobPublicPinsVolume" -}}
{{- $base := include "iori.projectedPinVolume" .root | fromYamlArray | first -}}
{{- $sources := list (dict "configMap" $base.configMap) -}}
{{- if .databaseStatus -}}
  {{- $database := include "iori.databaseOrderStatusPublicPinsVolume" .root | fromYamlArray | first -}}
  {{- $sources = $database.projected.sources -}}
{{- end -}}
{{- $sources = append $sources (dict "configMap" (dict "name" "iori-native-job-public" "items"
                  (list (dict "key" "job-owner.ed25519" "path" "job-owner.ed25519")))) -}}
{{- if .databaseMigration -}}
  {{- $proxy := "iori-proxy-server.spki.sha256" -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" "iori-d5-certificates-public" "items"
                          (list (dict "key" $proxy "path" $proxy)))) -}}
{{- end -}}
- name: {{ $base.name }}
  projected:
    sources: {{ $sources | toYaml | nindent 6 }}
{{- end -}}

{{- define "iori.nativeJobPublicRecord" -}}
{{- $data := include "iori.databaseOpenBaoV2PublicRecord" (dict "name" "openbao-native-job-public" "fields"
                   (dict "job-owner.ed25519" "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$")) | mustFromJson -}}
{{- if eq (get $data "job-owner.ed25519") (repeat 43 "A") -}}
  {{- fail "OpenBao native Job signing key is empty" -}}
{{- end -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: iori-native-job-public
  namespace: {{ .Release.Namespace | quote }}
immutable: true
data: {{ $data | toYaml | nindent 2 }}
{{- end -}}
