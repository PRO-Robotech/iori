{{- define "kaname-installation.publicConfigMap" -}}
{{- $namespace := index . 0 -}}
{{- $name := index . 1 -}}
{{- $release := index . 2 -}}
{{- $record := lookup "v1" "ConfigMap" $namespace $name | default dict -}}
{{- $meta := $record.metadata | default dict -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- $labels := $meta.labels | default dict -}}
{{- if not (and $record.immutable (eq $meta.name $name) (eq $meta.namespace $namespace)
                (not $meta.deletionTimestamp) (empty $meta.ownerReferences) (empty $record.binaryData)
                (eq (get $annotations "meta.helm.sh/release-name") $release)
                (eq (get $annotations "meta.helm.sh/release-namespace") $namespace)
                (eq (get $labels "app.kubernetes.io/managed-by") "Helm")) -}}
  {{- fail (printf "ConfigMap %s/%s must be immutable and owned by Helm release %s" $namespace $name $release) -}}
{{- end -}}
{{- $record.data | default dict | mustToJson -}}
{{- end -}}

{{- define "kaname-installation.kindBaoInitContainers" -}}
- name: openbao-agent
  image: 172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b
  imagePullPolicy: IfNotPresent
  command: [/usr/bin/bao]
  args: [agent, -config=/etc/iori/bao-agent/agent.hcl]
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
  resources:
    requests: {cpu: 25m, memory: 32Mi}
    limits: {cpu: 250m, memory: 128Mi}
  volumeMounts:
    - {name: bao-agent-config, mountPath: /etc/iori/bao-agent, readOnly: true}
    - {name: bao-agent-auth, mountPath: /var/run/iori/bao-agent-auth, readOnly: true}
    - {name: bao-keys, mountPath: /var/run/kaname/bao-keys}
- name: install-kaname-hook
  image: {{ .adapterImage | quote }}
  imagePullPolicy: IfNotPresent
  args: [install-kaname-hook]
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
  resources:
    requests: {cpu: 25m, memory: 32Mi}
    limits: {cpu: 250m, memory: 128Mi}
  volumeMounts:
    - {name: iori-hook, mountPath: /var/run/iori/hook}
- name: openbao-private-agent
  image: 172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b
  imagePullPolicy: IfNotPresent
  restartPolicy: Always
  command: [/usr/bin/bao]
  args: [agent, -config=/etc/iori/bao-private-agent/agent.hcl]
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
  resources:
    requests: {cpu: 25m, memory: 32Mi}
    limits: {cpu: 250m, memory: 128Mi}
  volumeMounts:
    - {name: bao-private-agent-config, mountPath: /etc/iori/bao-private-agent, readOnly: true}
    - {name: bao-private-agent-auth, mountPath: /var/run/iori/bao-private-agent-auth, readOnly: true}
    - {name: bao-private, mountPath: /var/run/kaname/bao-private}
{{- end -}}

{{- define "kaname-installation.kindBaoVolumes" -}}
- name: bao-agent-config
  configMap:
    name: kaname-bao-agent-config
- name: bao-agent-auth
  projected:
    defaultMode: 0440
    sources:
      - serviceAccountToken: {audience: "iori://kind/kaname-reader", path: token, expirationSeconds: 600}
      # Keep the reader blocked until the complete key set has been verified.
      - configMap:
          name: bao-agent-keys-state
          items: [{key: phase, path: phase}]
- name: bao-keys
  emptyDir: {medium: Memory, sizeLimit: 1Mi}
- name: bao-private-agent-config
  projected:
    sources:
      - configMap:
          name: kaname-bao-private-agent-config
          items: [{key: agent.hcl, path: agent.hcl}]
      - configMap:
          name: kaname-bao-agent-config
          items: [{key: ca.crt, path: ca.crt}]
- name: bao-private-agent-auth
  projected:
    defaultMode: 0440
    sources:
      - serviceAccountToken: {audience: "iori://kind/kaname-signing", path: token, expirationSeconds: 600}
- name: bao-private
  emptyDir: {medium: Memory, sizeLimit: 1Mi}
- name: iori-hook
  emptyDir: {sizeLimit: 128Mi}
- name: tls-login-edge-ca
  configMap:
    name: bao-certificates-trust
    items:
      - {key: kaname-login-edge.ca.crt, path: ca.crt}
{{- end -}}

{{- define "kaname-installation.kindTLSVolumeSource" -}}
projected:
  defaultMode: 0440
  sources:
    - secret:
        name: {{ .secretName | quote }}
        items:
          - {key: tls.crt, path: tls.crt}
          - {key: tls.key, path: tls.key}
    - configMap:
        name: bao-certificates-trust
        items:
          - {key: {{ .caKey }}, path: ca.crt}
{{- end -}}
