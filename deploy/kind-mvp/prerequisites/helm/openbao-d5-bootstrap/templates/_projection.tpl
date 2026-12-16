{{- define "iori.openbaoProjectionProfiles" -}}
{{- $uuid := `^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$` -}}
{{- if not (and (kindIs "bool" .closedBootstrap) (kindIs "slice" .subjects) (kindIs "slice" .groupIds)
                (kindIs "map" .certificates) (eq (len .certificates) 4)) -}}
  {{- fail "projectionCertificateAuth requires an explicit boolean mode, four public certificates and exact subjects and groupIds arrays" -}}
{{- end -}}
{{- if and .humanIdentityLookup (not .closedBootstrap) -}}
  {{- fail "projectionCertificateAuth.humanIdentityLookup requires closedBootstrap" -}}
{{- end -}}
{{- if .closedBootstrap -}}
  {{- if or .subjects .groupIds -}}
    {{- fail "projectionCertificateAuth.closedBootstrap requires empty subjects and groupIds" -}}
  {{- end -}}
  {{- include "iori.openbaoProjectionSubjectScope" . -}}
{{- else if not .subjects -}}
  {{- fail "empty projection subjects require projectionCertificateAuth.closedBootstrap" -}}
{{- end -}}
{{- $read := dict "capabilities" (list "read") -}}
{{- $workloadPolicy := "sys/policies/acl/iori-workload-v1-soc*" -}}
{{- $policyWrite := dict "capabilities" (list "read" "create" "update") -}}
{{- $metadata := dict $workloadPolicy $read -}}
{{- $writer := dict $workloadPolicy $policyWrite -}}
{{- if .humanIdentityLookup -}}
  {{- $humanPolicy := printf "sys/policies/acl/iori-human-v1-%s-usr*" (.installationId | sha256sum) -}}
  {{- $_ := set $metadata $humanPolicy $read -}}
  {{- $_ := set $writer $humanPolicy $policyWrite -}}
{{- end -}}
{{- $seen := dict -}}
{{- $native := dict -}}
{{- $seenSub := dict -}}
{{- range $subject := .subjects -}}
  {{- if not (kindIs "map" $subject) -}}
    {{- fail "projection subjects must be mappings" -}}
  {{- end -}}
  {{- $policy := "" -}}
  {{- if hasKey $subject "subjectId" -}}
    {{- $entry := include "iori.openbaoProjectionSubject" (dict "subject" $subject "installationId" $.installationId
        "profileDigest" $.profileDigest) | fromJson -}}
    {{- if hasKey $seenSub $entry.jwtSub -}}
      {{- fail "projection JWT subjects must be distinct within the iori-kind mount" -}}
    {{- end -}}
    {{- $_ := set $seenSub $entry.jwtSub true -}}
    {{- $_ := set $native $subject.subjectId $entry -}}
    {{- $policy = $entry.policy -}}
  {{- else -}}
    {{- if not (and (eq (len $subject) 3) (kindIs "string" $subject.policy)
                    (regexMatch `^iori-prj-v1-[0-9a-f]{64}$` $subject.policy)) -}}
      {{- fail "each preallocated projection subject requires a managed policy, entityId and aliasId" -}}
    {{- end -}}
    {{- range $id := list $subject.entityId $subject.aliasId -}}
      {{- if not (and (kindIs "string" $id) (regexMatch $uuid $id) (ne $id "00000000-0000-0000-0000-000000000000")
                      (not (hasKey $seen $id))) -}}
        {{- fail "projection entity and alias IDs must be distinct, nonzero UUIDs" -}}
      {{- end -}}
      {{- $_ := set $seen $id true -}}
    {{- end -}}
    {{- $_ := set $metadata (printf "identity/entity/id/%s" $subject.entityId) $read -}}
    {{- $_ := set $metadata (printf "identity/entity-alias/id/%s" $subject.aliasId) $read -}}
    {{- $policy = $subject.policy -}}
  {{- end -}}
  {{- $policy = printf "sys/policies/acl/%s" $policy -}}
  {{- if hasKey $metadata $policy -}}
    {{- fail "projection managed policies must be distinct" -}}
  {{- end -}}
  {{- $_ := set $metadata $policy $read -}}
  {{- $_ := set $writer $policy $policyWrite -}}
{{- end -}}
{{- range $group := .groupIds -}}
  {{- if not (and (kindIs "string" $group) (regexMatch $uuid $group) (ne $group "00000000-0000-0000-0000-000000000000")
                  (not (hasKey $seen $group))) -}}
    {{- fail "projection group IDs must be distinct, nonzero UUIDs" -}}
  {{- end -}}
  {{- $_ := set $seen $group true -}}
  {{- $_ := set $metadata (printf "identity/group/id/%s" $group) $read -}}
{{- end -}}
{{- $writer = mergeOverwrite (deepCopy $metadata) $writer -}}
{{- $profileRead := dict "sys/mounts/auth/iori-kind" $read "auth/iori-kind/config" $read "auth/iori-kind/role/kaname" $read
                         "sys/mounts/auth/iori-workload" $read "auth/iori-workload/config" $read "auth/iori-workload/role/kaname" $read -}}
{{- $mount := "iori-projection-cert" -}}
{{- $workloads := dict -}}
{{- $verifierPaths := merge (dict (printf "sys/mounts/auth/%s" $mount) $read) (deepCopy $profileRead) -}}
{{- if $native -}}
  {{- range $entry := $native -}}
    {{- $_ := set $verifierPaths (printf "identity/entity/name/%s" $entry.entityName) $read -}}
    {{- $_ := set $verifierPaths (printf "sys/policies/acl/%s" $entry.policy) $read -}}
  {{- end -}}
{{- end -}}
{{- $seenCertificates := dict -}}
{{- range $workload, $metadataPaths := dict "proof" $metadata "reconcile" $writer -}}
  {{- $pair := dict -}}
  {{- range $purpose, $paths := dict "metadata" $metadataPaths "profileRead" $profileRead -}}
    {{- $isMetadata := eq $purpose "metadata" -}}
    {{- $suffix := ternary "metadata" "profile" $isMetadata -}}
    {{- $name := printf "iori-projection-%s-%s" $workload $suffix -}}
    {{- $key := printf "%s%s" $workload (ternary "Metadata" "ProfileRead" $isMetadata) -}}
    {{- $input := get $.certificates $key -}}
    {{- if not (and (kindIs "string" $input) (regexMatch `^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----$` (trim (toString $input)))) -}}
      {{- fail (printf "projectionCertificateAuth.certificates.%s must supply a single public PEM certificate" $key) -}}
    {{- end -}}
    {{- $certificate := trim $input -}}
    {{- $digest := sha256sum $certificate -}}
    {{- if hasKey $seenCertificates $digest -}}
      {{- fail "projection roles require separate public certificates" -}}
    {{- end -}}
    {{- $_ := set $seenCertificates $digest true -}}
    {{- $_ := set $pair $purpose (dict "role" $name "policy" $name "commonName" $name
        "certificate" $certificate "paths" $paths) -}}
    {{- $_ := set $verifierPaths (printf "auth/%s/certs/%s" $mount $name) $read -}}
    {{- $_ := set $verifierPaths (printf "identity/entity/name/%s" $name) $read -}}
    {{- $_ := set $verifierPaths (printf "sys/policies/acl/%s" $name) $read -}}
  {{- end -}}
  {{- $_ := set $workloads $workload $pair -}}
{{- end -}}
{{- $verifierName := "iori-projection-install-readback" -}}
{{- $issued := include "iori.openbaoD5Certificate" (dict "namespace" "prt-iori" "role" $verifierName
                "issuer" "openbao-projection-client-ca" "keys" (list "tls.crt" "tls.key")) | mustFromJson -}}
{{- $verifierCert := $issued.files -}}
{{- $_ := buildCustomCert (b64enc (get $verifierCert "tls.crt")) (b64enc (get $verifierCert "tls.key")) -}}
{{- $expiration := dateInZone "2006-01-02T15:04:05Z" (dateModify "1h" now) "UTC" -}}
{{- range $path := keys $verifierPaths -}}
  {{- $_ := set $verifierPaths $path (dict "capabilities" (list "read") "expiration" $expiration) -}}
{{- end -}}
{{- if .humanRoleActivation -}}
  {{- $_ := set $verifierPaths "auth/iori-kind/role/kaname" (dict "capabilities" (list "create" "read") "expiration" $expiration) -}}
{{- end -}}
{{- $_ := set $verifierPaths "auth/token/revoke-self" (dict "capabilities" (list "update") "expiration" $expiration) -}}
{{- $verifier := dict "role" $verifierName "policy" $verifierName "commonName" $verifierName
      "certificate" (get $verifierCert "tls.crt") "key" (get $verifierCert "tls.key") "paths" $verifierPaths "expiration" $expiration -}}
{{- dict "authMount" $mount "workloads" $workloads "verifier" $verifier "subjects" $native
      "installationId" .installationId "profileDigest" .profileDigest "closedBootstrap" .closedBootstrap
      "humanIdentityLookup" .humanIdentityLookup "humanRoleActivation" .humanRoleActivation | mustToJson -}}
{{- end -}}

{{- define "iori.openbaoProjectionPublicProfiles" -}}
{{- $expected := dict "version" 1 "authMount" .authMount "workloads" .workloads "verifier" (omit .verifier "key" "paths" "expiration") -}}
{{- if or .subjects .closedBootstrap -}}
  {{- $_ := merge $expected (pick . "subjects" "installationId" "profileDigest") -}}
{{- end -}}
{{- if .closedBootstrap -}}
  {{- $_ := set $expected "closedBootstrap" true -}}
{{- end -}}
{{- if .humanIdentityLookup -}}
  {{- $_ := set $expected "humanIdentityLookup" true -}}
{{- end -}}
{{- if .humanRoleActivation -}}
  {{- $_ := set $expected "humanRoleActivation" true -}}
{{- end -}}
{{- $expected | mustToJson -}}
{{- end -}}

{{- define "iori.openbaoProjectionInitialize" -}}
{{- $mount := .authMount -}}
initialize "iori_projection_certificates" {
  {{- if or .subjects .humanIdentityLookup }}
  request "projection_subject_jwt_mount" {
    operation = "read"
    path = "sys/mounts/auth/iori-kind"
  }
  {{- end }}
  {{- range $subjectID, $entry := .subjects }}
  {{- include "iori.openbaoProjectionSubjectInitialize" (dict "subjectId" $subjectID "entry" $entry) | nindent 2 }}
  {{- end }}
  request "projection_cert_mount" {
    operation = "update"
    path = {{ printf "sys/auth/%s" $mount | quote }}
    data = {
      type = "cert"
      local = false
      description = "Iori projection owner certificate identities"
      config = {
        case_sensitive_alias = true
        token_type = "service"
        default_lease_ttl = "30s"
        max_lease_ttl = "30s"
      }
    }
  }
  request "projection_cert_accessor" {
    operation = "read"
    path = {{ printf "sys/mounts/auth/%s" $mount | quote }}
  }
  {{- range $workload, $pair := .workloads }}
  {{- range $purpose, $profile := $pair }}
  {{- $subjects := ternary $.subjects dict (eq $purpose "metadata") }}
  {{- $humanLookup := and $.humanIdentityLookup (eq $purpose "profileRead") }}
  {{- include "iori.openbaoProjectionRole" (dict "mount" $mount "profile" $profile "subjects" $subjects "humanIdentityLookup" $humanLookup) | nindent 2 }}
  request {{ printf "%s_entity" $profile.role | quote }} {
    operation = "update"
    path = {{ printf "identity/entity/name/%s" $profile.role | quote }}
    data = {
      policies = []
      disabled = false
      metadata = {
        iori_workload = {{ $workload | quote }}
        iori_purpose = {{ $purpose | quote }}
      }
    }
  }
  request {{ printf "%s_alias" $profile.role | quote }} {
    operation = "update"
    path = "identity/entity-alias"
    data = {
      name = {{ $profile.commonName | quote }}
      canonical_id = {
        eval_source = "response"
        eval_type = "string"
        initialize_name = "iori_projection_certificates"
        response_name = {{ printf "%s_entity" $profile.role | quote }}
        field_selector = ["data", "id"]
      }
      mount_accessor = {
        eval_source = "response"
        eval_type = "string"
        initialize_name = "iori_projection_certificates"
        response_name = "projection_cert_accessor"
        field_selector = ["data", "accessor"]
      }
    }
  }
  {{- end }}
  {{- end }}
  {{- include "iori.openbaoProjectionRole" (dict "mount" $mount "profile" .verifier "subjects" .subjects) | nindent 2 }}
}
{{- end -}}

{{- define "iori.openbaoProjectionRole" -}}
{{- $profile := .profile -}}
request {{ printf "%s_policy" $profile.role | quote }} {
  operation = "update"
  path = {{ printf "sys/policies/acl/%s" $profile.policy | quote }}
  data = {
    {{- if or .subjects .humanIdentityLookup }}
    {{- $paths := $profile.paths }}
    {{- if .humanIdentityLookup }}
      {{- $accessor := `{{ .responses.iori_projection_certificates.projection_subject_jwt_mount.data.accessor }}` }}
      {{- $paths = include "iori.openbaoProjectionLookupPaths" (dict "paths" $paths "accessor" $accessor) | mustFromJson }}
    {{- else }}
      {{- $paths = deepCopy $paths }}
    {{- end }}
    {{- $read := dict "capabilities" (list "read") }}
    {{- if $profile.expiration }}
      {{- $_ := set $read "expiration" $profile.expiration }}
    {{- end }}
    {{- /* These UUIDs exist only when OpenBao executes the initializer. */}}
    {{- range $entry := .subjects }}
      {{- $name := $entry.entityName | replace "-" "_" }}
      {{- $_ := set $paths (printf "identity/entity/id/{{ .responses.iori_projection_certificates.%s_entity.data.id }}" $name) $read }}
      {{- $_ := set $paths (printf "identity/entity-alias/id/{{ .responses.iori_projection_certificates.%s_alias.data.id }}" $name) $read }}
    {{- end }}
    policy = {
      eval_source = "template"
      eval_type = "string"
      template = {{ dict "path" $paths | mustToJson | quote }}
    }
    {{- else }}
    policy = {{ dict "path" $profile.paths | mustToJson | quote }}
    {{- end }}
  }
}
request {{ printf "%s_role" $profile.role | quote }} {
  operation = "update"
  path = {{ printf "auth/%s/certs/%s" .mount $profile.role | quote }}
  data = {
    {{- range $field, $value := include "iori.openbaoProjectionCertData" $profile | mustFromJson }}
    {{ $field }} = {{ $value | mustToJson }}
    {{- end }}
  }
}
{{- end -}}

{{- define "iori.openbaoProjectionLookupPaths" -}}
{{- $paths := deepCopy .paths -}}
{{- $_ := set $paths "identity/lookup/entity" (dict "capabilities" (list "update")
      "required_parameters" (list "alias_mount_accessor" "alias_name")
      "allowed_parameters" (dict "alias_mount_accessor" (list .accessor) "alias_name" (list "usr*"))) -}}
{{- $paths | mustToJson -}}
{{- end -}}

{{- define "iori.openbaoProjectionCertData" -}}
{{- dict "certificate" .certificate "allowed_common_names" (list .commonName) "token_policies" (list .policy)
      "token_type" "service" "token_num_uses" 0 "token_no_default_policy" true "token_ttl" 30 "token_max_ttl" 30
      "token_explicit_max_ttl" 30 "token_period" 0 | mustToJson -}}
{{- end -}}

{{- define "iori.openbaoProjectionWriteRequests" -}}
{{- $profile := .profile -}}
{{- $paths := $profile.paths -}}
{{- if .humanIdentityLookup -}}
  {{- $paths = include "iori.openbaoProjectionLookupPaths" (dict "paths" $paths "accessor" `{{iori:auth-accessor:iori-kind}}`) | mustFromJson -}}
{{- end -}}
{{- list (dict "path" (printf "sys/policies/acl/%s" $profile.policy) "data" (dict "policy" (dict "path" $paths | mustToJson)))
      (dict "path" (printf "auth/%s/certs/%s" .mount $profile.role) "data" (include "iori.openbaoProjectionCertData" $profile | mustFromJson)) | mustToJson -}}
{{- end -}}

{{- define "iori.openbaoProjectionRequests" -}}
{{- $mount := .authMount -}}
{{- $requests := list (dict "path" (printf "sys/auth/%s" $mount) "data" (dict "type" "cert" "local" false
      "description" "Iori projection owner certificate identities" "config" (dict "case_sensitive_alias" true
        "token_type" "service" "default_lease_ttl" "30s" "max_lease_ttl" "30s"))) -}}
{{- range $workload, $pair := .workloads -}}
  {{- range $purpose, $profile := $pair -}}
    {{- $lookup := and $.humanIdentityLookup (eq $purpose "profileRead") -}}
    {{- $requests = concat $requests (include "iori.openbaoProjectionWriteRequests" (dict "mount" $mount "profile" $profile
      "humanIdentityLookup" $lookup) | mustFromJson) -}}
    {{- $requests = append $requests (dict "path" (printf "identity/entity/name/%s" $profile.role)
      "data" (dict "policies" (list) "disabled" false "metadata" (dict "iori_workload" $workload "iori_purpose" $purpose))) -}}
    {{- $requests = append $requests (dict "path" "identity/entity-alias" "data" (dict "name" $profile.commonName
      "canonical_id" (printf "{{iori:entity-id:%s}}" $profile.role) "mount_accessor" `{{iori:auth-accessor:iori-projection-cert}}`)) -}}
  {{- end -}}
{{- end -}}
{{- concat $requests (include "iori.openbaoProjectionWriteRequests" (dict "mount" $mount "profile" .verifier) | mustFromJson) | mustToJson -}}
{{- end -}}
