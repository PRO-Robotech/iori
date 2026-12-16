{{- define "iori.openBaoKeysMount" -}}
/var/run/iori/openbao-keys
{{- end -}}

{{- define "iori.openBaoAgentCA" -}}
{{- $ca := lookup "v1" "ConfigMap" "prt-openbao" "openbao-ca" | default dict -}}
{{- $meta := $ca.metadata | default dict -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- $labels := $meta.labels | default dict -}}
{{- if not (and $ca.immutable (eq $meta.name "openbao-ca") (eq $meta.namespace "prt-openbao")
                (not $meta.deletionTimestamp) (empty $meta.ownerReferences) (empty $ca.binaryData)
                (eq (get $annotations "meta.helm.sh/release-name") "openbao-materials")
                (eq (get $annotations "meta.helm.sh/release-namespace") "prt-openbao")
                (eq (get $labels "app.kubernetes.io/managed-by") "Helm")) -}}
  {{- fail "ConfigMap prt-openbao/openbao-ca must be immutable and owned by Helm release openbao-materials" -}}
{{- end -}}
{{- $data := $ca.data | default dict -}}
{{- $pem := get $data "ca.crt" -}}
{{- if not (and (eq (len $data) 1) (kindIs "string" $pem)
                (regexMatch `^(-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*)+$` (trim $pem))) -}}
  {{- fail "ConfigMap prt-openbao/openbao-ca must contain only public PEM ca.crt" -}}
{{- end -}}
{{- $pem -}}
{{- end -}}

{{- define "iori.openBaoAgentHCL" -}}
log_level = "warn"
exit_after_auth = true

vault {
  address = "https://openbao.prt-openbao.svc.cluster.local:8200"
  ca_cert = "/etc/iori-openbao-agent/ca.crt"
}

auto_auth {
  method "kubernetes" {
    mount_path = "auth/k8s-kind"
    config = {
      role = {{ .role | quote }}
      token_path = "/etc/iori-openbao-identity/token"
    }
  }
}

template_config {
  exit_on_retry_failure = true
}
{{ range $path, $file := .keys }}
{{- $key := printf "platform-secrets/data/prt-iori/%s" $path }}
{{- $decode := `{{ $raw := base64Decode .Data.data.value }}{{ if or (ne (len $raw) 32) (ne (base64Encode $raw) .Data.data.value) }}{{ sprig_fail "expected canonical base64 for a 32-byte platform key" }}{{ end }}{{ $raw }}` }}
template {
  destination = {{ printf "%s/%s" (include "iori.openBaoKeysMount" .) $file | quote }}
  contents = {{ printf "{{ with secret %q }}%s{{ end }}" $key $decode | quote }}
  create_dest_dirs = false
  error_on_missing_key = true
  perms = "0400"
  backup = false
}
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
{{- $mount := include "iori.openBaoKeysMount" . -}}
{{- $hcl := include "iori.openBaoAgentHCL" . -}}
{{- $data := dict "agent.hcl" $hcl "ca.crt" (include "iori.openBaoAgentCA" .root) -}}
{{- $name := printf "%s-agent-%s" .role (toJson $data | sha256sum | trunc 12) -}}
{{- $configMap := dict "apiVersion" "v1" "kind" "ConfigMap" "metadata" (dict "name" $name "namespace" $namespace)
                       "immutable" true "data" $data -}}
{{- $container := include "iori.openBaoAgentContainer" $mount | fromYaml -}}
{{- $volumes := include "iori.openBaoAgentVolumes" (dict "name" $name "role" .role) | fromYamlArray -}}
{{- dict "configMap" $configMap "container" $container "volumes" $volumes
        "mount" (dict "name" "openbao-keys" "mountPath" $mount "readOnly" true) | toJson -}}
{{- end -}}

{{- define "iori.openBaoAgentContainer" -}}
name: openbao-agent
image: ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b
imagePullPolicy: IfNotPresent
command: [/usr/bin/bao]
args: [agent, -config=/etc/iori-openbao-agent/agent.hcl]
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: [ALL]}
resources:
  requests: {cpu: 25m, memory: 32Mi}
  limits: {cpu: 250m, memory: 128Mi}
volumeMounts:
  - {name: openbao-agent, mountPath: /etc/iori-openbao-agent, readOnly: true}
  - {name: openbao-identity, mountPath: /etc/iori-openbao-identity, readOnly: true}
  - {name: openbao-keys, mountPath: {{ . | quote }}}
{{- end -}}

{{- define "iori.openBaoAgentVolumes" -}}
- name: openbao-agent
  configMap:
    name: {{ .name | quote }}
    items:
      - {key: agent.hcl, path: agent.hcl}
      - {key: ca.crt, path: ca.crt}
- name: openbao-identity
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
- name: openbao-keys
  emptyDir: {medium: Memory, sizeLimit: 1Mi}
{{- end -}}
