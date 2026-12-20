{{- define "iori.openBaoKeysMount" -}}
/var/run/iori/openbao-keys
{{- end -}}

{{- define "iori.kindOpenBaoImage" -}}
172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b
{{- end -}}

{{- define "iori.openBaoAgentImage" -}}
{{- $database := (.Values.api | default dict).database | default dict -}}
{{- if or (.Values.kindApplication | default dict).enabled $database.kindGenesis -}}
  {{- include "iori.kindOpenBaoImage" . -}}
{{- else -}}
ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b
{{- end -}}
{{- end -}}

{{- define "iori.openBaoAgentCA" -}}
{{- if include "iori.useProjectedPins" . -}}
  {{- include "iori.trust.pem" "openbao-server.ca.crt" -}}
{{- else -}}
{{- $ca := lookup "v1" "ConfigMap" "prt-openbao" "openbao-ca" | default dict -}}
{{- $meta := $ca.metadata | default dict -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- $labels := $meta.labels | default dict -}}
{{- if not (and $ca.immutable (eq $meta.name "openbao-ca") (eq $meta.namespace "prt-openbao")
                (not $meta.deletionTimestamp) (empty $meta.ownerReferences) (empty $ca.binaryData)
                (eq (get $annotations "meta.helm.sh/release-name") "openbao")
                (eq (get $annotations "meta.helm.sh/release-namespace") "prt-openbao")
                (eq (get $labels "app.kubernetes.io/managed-by") "Helm")) -}}
  {{- fail "ConfigMap prt-openbao/openbao-ca must be immutable and owned by Helm release openbao" -}}
{{- end -}}
{{- $data := $ca.data | default dict -}}
{{- $pem := get $data "ca.crt" -}}
{{- if not (and (eq (len $data) 1) (kindIs "string" $pem)
                (regexMatch `^(-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*)+$` (trim $pem))) -}}
  {{- fail "ConfigMap prt-openbao/openbao-ca must contain only public PEM ca.crt" -}}
{{- end -}}
{{- $pem -}}
{{- end -}}
{{- end -}}

{{- define "iori.openBaoAgentHCL" -}}
{{- $volume := .volume | default "openbao" -}}
{{- $mount := .mount | default (include "iori.openBaoKeysMount" .) -}}
log_level = "warn"
exit_after_auth = true

vault {
  address = "https://openbao.prt-openbao.svc.cluster.local:8200"
  ca_cert = "/etc/iori-{{ $volume }}-agent/ca.crt"
}

auto_auth {
  method "kubernetes" {
    mount_path = "auth/k8s-kind"
    config = {
      role = {{ .role | quote }}
      token_path = "/etc/iori-{{ $volume }}-identity/token"
    }
  }
}

template_config {
  exit_on_retry_failure = true
}
{{ range $path, $file := .keys }}
{{- $key := printf "platform-secrets/data/prt-iori/%s" $path }}
{{- $decode := `{{ $raw := base64Decode .Data.data.value }}{{ if or (ne (len $raw) 32) (ne (base64Encode $raw) .Data.data.value) }}{{ sprig_fail "expected canonical base64 for a 32-byte platform key" }}{{ end }}{{ $raw }}` }}
{{- if eq $path "native-jobs/job-owner-seed/v1" }}
  {{- $decode = print `{{ if or (ne (printf "%v" .Data.metadata.version) "1") .Data.metadata.destroyed .Data.metadata.deletion_time }}{{ sprig_fail "invalid native Job signing material version" }}{{ end }}` $decode }}
{{- end }}
template {
  destination = {{ printf "%s/%s" $mount $file | quote }}
  contents = {{ printf "{{ with secret %q }}%s{{ end }}" $key $decode | quote }}
  create_dest_dirs = false
  error_on_missing_key = true
  perms = "0400"
  backup = false
}
{{- end }}
{{- $oauth := .oauth | default dict }}
{{- if $oauth }}
{{- range $purpose := $oauth.modes }}
{{- $profile := get $oauth $purpose }}
{{- $key := printf "platform-secrets/data/prt-iori/cli-oauth/%s/v1/credentials" $purpose }}
{{- $validate := `{{ $data := .Data.data }}{{ if or (ne (printf "%v" .Data.metadata.version) "1") .Data.metadata.destroyed .Data.metadata.deletion_time (not (sprig_regexMatch "^oic-[0-9abcdefghjkmnpqrstvwxyz]{17}$" $data.client_id)) (not (sprig_regexMatch "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" $data.client_secret)) }}{{ sprig_fail "invalid OpenBao OAuth credentials" }}{{ end }}` }}
{{- range $file, $field := dict "client-id" "client_id" "oauth-client-secret" "client_secret" }}
template {
  destination = {{ printf "%s/%s" $profile.mount $file | quote }}
  contents = {{ printf "{{ with secret %q }}%s{{ $data.%s }}{{ end }}" $key $validate $field | quote }}
  create_dest_dirs = false
  error_on_missing_key = true
  perms = "0400"
  backup = false
}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/* Return the public Agent configuration and the matching Pod wiring. Both
     readers consume raw keys through trustedfile, which accepts owner-only
     files on the root-owned sticky tmpfs created for a memory emptyDir. */}}
{{- define "iori.openBaoAgent" -}}
{{- $namespace := .root.Release.Namespace -}}
{{- if ne $namespace "prt-iori" -}}
  {{- fail "OpenBao Iori key readers require namespace prt-iori" -}}
{{- end -}}
{{- $mount := .mount | default (include "iori.openBaoKeysMount" .) -}}
{{- $volume := .volume | default "openbao" -}}
{{- $hcl := include "iori.openBaoAgentHCL" . -}}
{{- $ca := include "iori.openBaoAgentCA" .root -}}
{{- $platform := (.root.Values.kindApplication | default dict).enabled | default false -}}
{{- $data := dict "agent.hcl" $hcl -}}
{{- if not $platform -}}
  {{- $_ := set $data "ca.crt" $ca -}}
{{- end -}}
{{- $name := printf "%s-agent-%s" .role (toJson $data | sha256sum | trunc 12) -}}
{{- $configMap := dict "apiVersion" "v1" "kind" "ConfigMap" "metadata" (dict "name" $name "namespace" $namespace)
                       "immutable" true "data" $data -}}
{{- $container := include "iori.openBaoAgentContainer" (dict "root" .root "mount" $mount "volume" $volume "oauth" (.oauth | default dict)) | fromYaml -}}
{{- $volumes := include "iori.openBaoAgentVolumes" (dict "name" $name "role" .role "volume" $volume "oauth" (.oauth | default dict) "platform" $platform) | fromYamlArray -}}
{{- dict "configMap" $configMap "container" $container "volumes" $volumes
        "mount" (dict "name" (printf "%s-keys" $volume) "mountPath" $mount "readOnly" true) | toJson -}}
{{- end -}}

{{- define "iori.openBaoAgentContainer" -}}
{{- $volume := .volume | default "openbao" -}}
name: {{ $volume }}-agent
image: {{ include "iori.openBaoAgentImage" .root | quote }}
imagePullPolicy: IfNotPresent
command: [/usr/bin/bao]
args: [agent, -config=/etc/iori-{{ $volume }}-agent/agent.hcl]
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: [ALL]}
resources:
  requests: {cpu: 25m, memory: 32Mi}
  limits: {cpu: 250m, memory: 128Mi}
volumeMounts:
  - {name: {{ $volume }}-agent, mountPath: /etc/iori-{{ $volume }}-agent, readOnly: true}
  - {name: {{ $volume }}-identity, mountPath: /etc/iori-{{ $volume }}-identity, readOnly: true}
  - {name: {{ $volume }}-keys, mountPath: {{ .mount | quote }}}
  {{- if .oauth }}
  {{- range $purpose := .oauth.modes }}
  {{- $profile := get $.oauth $purpose }}
  - {name: {{ $profile.name }}, mountPath: {{ $profile.mount | quote }}}
  {{- end }}
  {{- end }}
{{- end -}}

{{- define "iori.openBaoAgentVolumes" -}}
{{- $volume := .volume | default "openbao" -}}
- name: {{ $volume }}-agent
  {{- if .platform }}
  projected:
    sources:
      - configMap:
          name: {{ .name | quote }}
          items: [{key: agent.hcl, path: agent.hcl}]
      {{- include "iori.caIssuerSources" (dict "ca.crt" "openbao-server") | fromJsonArray | toYaml | nindent 6 }}
  {{- else }}
  configMap:
    name: {{ .name | quote }}
    items:
      - {key: agent.hcl, path: agent.hcl}
      - {key: ca.crt, path: ca.crt}
  {{- end }}
- name: {{ $volume }}-identity
  projected:
    defaultMode: 288
    sources:
      - serviceAccountToken:
          audience: {{ printf "iori://kind/%s" .role | quote }}
          expirationSeconds: 600
          path: token
      # The initializer publishes phase only after every KV entry is verified.
      - configMap:
          name: bao-agent-keys-state
          items: [{key: phase, path: phase}]
- name: {{ $volume }}-keys
  emptyDir: {medium: Memory, sizeLimit: 1Mi}
{{- if .oauth }}
{{- range $purpose := .oauth.modes }}
{{- $profile := get $.oauth $purpose }}
- name: {{ $profile.name }}
  emptyDir: {medium: Memory, sizeLimit: 1Mi}
{{- end }}
{{- end }}
{{- end -}}
