{{- define "iori.openbaoProjectionSubjectScope" -}}
{{- if not (and (kindIs "string" .installationId) (regexMatch `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` .installationId)
                (kindIs "string" .profileDigest) (regexMatch `^sha256:[a-f0-9]{64}$` .profileDigest)) -}}
  {{- fail "native projection requires the Iori installationId and profileDigest" -}}
{{- end -}}
{{- end -}}

{{- define "iori.openbaoProjectionSubject" -}}
{{- $subject := .subject -}}
{{- $id := `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` -}}
{{- if not (and (eq (len $subject) 2) (kindIs "string" $subject.subjectId)
                (regexMatch `^(user|service_account):[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` $subject.subjectId)
                (kindIs "string" $subject.jwtSub) (regexMatch $id $subject.jwtSub)
                (hasSuffix (printf ":%s" $subject.jwtSub) $subject.subjectId)) -}}
  {{- fail "native projection subjects require a canonical subjectId and its exact unqualified jwtSub" -}}
{{- end -}}
{{- include "iori.openbaoProjectionSubjectScope" . -}}
{{- /* Match internal/vaultprojection.PolicyName. */ -}}
{{- $policy := printf "iori-prj-v1-%s" (printf "%s\x00%s\x00%s" .installationId .profileDigest $subject.subjectId | sha256sum) -}}
{{- $name := printf "iori-projection-subject-%s" (sha256sum $subject.subjectId) -}}
{{- dict "entityName" $name "policy" $policy "jwtSub" $subject.jwtSub | mustToJson -}}
{{- end -}}

{{- define "iori.openbaoProjectionSubjectInitialize" -}}
{{- $entry := .entry -}}
{{- $name := $entry.entityName | replace "-" "_" -}}
request {{ printf "%s_policy" $name | quote }} {
  operation = "update"
  path = {{ printf "sys/policies/acl/%s" $entry.policy | quote }}
  data = {
    policy = "{\"path\":{}}"
    cas = -1
    cas_required = true
  }
}
request {{ printf "%s_entity" $name | quote }} {
  operation = "update"
  path = {{ printf "identity/entity/name/%s" $entry.entityName | quote }}
  data = {
    policies = [{{ $entry.policy | quote }}]
    disabled = false
    metadata = {
      iori_subject_id = {{ .subjectId | quote }}
    }
  }
}
request {{ printf "%s_alias" $name | quote }} {
  operation = "update"
  path = "identity/entity-alias"
  data = {
    name = {{ $entry.jwtSub | quote }}
    canonical_id = {
      eval_source = "response"
      eval_type = "string"
      initialize_name = "iori_projection_certificates"
      response_name = {{ printf "%s_entity" $name | quote }}
      field_selector = ["data", "id"]
    }
    mount_accessor = {
      eval_source = "response"
      eval_type = "string"
      initialize_name = "iori_projection_certificates"
      response_name = "projection_subject_jwt_mount"
      field_selector = ["data", "accessor"]
    }
  }
}
{{- end -}}
