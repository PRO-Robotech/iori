{{- define "iori.vaultProjectionLabels" -}}
{{- dict "app.kubernetes.io/name" "iori-vault-projection-owner" "app.kubernetes.io/instance" (printf "iori-vault-projection-%s" .) "app.kubernetes.io/component" (printf "vault-projection-%s" .) | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionCertificateRole" -}}
{{- $role := .role -}}
{{- $name := printf "iori-projection-%s-%s" .mode .purpose -}}
{{- $pem := get .files (printf "%s.crt" .purpose) -}}
{{- $key := get .files (printf "%s.key" .purpose) -}}
{{- if not (and (kindIs "map" $role) (eq $role.role $name) (eq $role.policy $name)
                 (kindIs "string" $role.certificate)
                 (kindIs "string" $key) (not (empty (trim $key)))
                 (kindIs "string" $pem) (hasPrefix "-----BEGIN CERTIFICATE-----" (trim $pem))
                 (eq (trim $role.certificate) (trim $pem))) -}}
  {{- fail (printf "vaultProjection.%s requires the installed OpenBao cert role and matching %s certificate and key" .mode .purpose) -}}
{{- end -}}
{{- dict "role" $name "policy" $name
       "certificateFile" (printf "%s/%s.crt" .mount .purpose) "keyFile" (printf "%s/%s.key" .mount .purpose) | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionExtraEgress" -}}
{{- $origins := dict -}}
{{- $owners := list .config.runtimeBindingAuthority .config.databaseBindingAuthority -}}
{{- range .config.workloads -}}
  {{- $owners = append $owners .planOwner -}}
  {{- with .deployment -}}
    {{- $owners = concat $owners (list .controller.connection .profileOwner .fenceOwner) -}}
  {{- end -}}
  {{- with .job -}}
    {{- $owners = append $owners .activeOwner -}}
  {{- end -}}
{{- end -}}
{{- with .config.proof -}}
  {{- with .scopedObservation -}}
    {{- $owners = concat $owners (list .coordinator .plan .profile .effect) -}}
  {{- end -}}
  {{- with .projectionMetadata -}}
    {{- $owners = concat $owners (list .coordinator .plan) -}}
  {{- end -}}
{{- end -}}
{{- range $owners -}}
  {{- if and . .origin (ne .origin $.apiOrigin) -}}
    {{- $_ := set $origins .origin true -}}
  {{- end -}}
{{- end -}}
{{- $rules := list -}}
{{- if not (kindIs "slice" .peers) -}}
  {{- fail "vaultProjection.additionalEgressPeers must be a list" -}}
{{- end -}}
{{- range .peers -}}
  {{- if not (and (kindIs "map" .) (kindIs "string" .origin) (hasKey $origins .origin)
                  (kindIs "string" .namespace) (regexMatch `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$` .namespace)
                  (kindIs "map" .podLabels) .podLabels) -}}
    {{- fail "vaultProjection additional peers require a configured D6 origin, exact namespace and nonempty podLabels" -}}
  {{- end -}}
  {{- $hostPattern := printf `^https://[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.%s\.svc\.cluster\.local(:[1-9][0-9]{0,4})?$` .namespace -}}
  {{- $port := regexFind `:[0-9]+$` .origin | trimPrefix ":" | default "443" | int -}}
  {{- if or (not (regexMatch $hostPattern .origin)) (gt $port 65535) -}}
    {{- fail "vaultProjection additional peer origins must be in their exact Kubernetes Service namespace and use one TCP port" -}}
  {{- end -}}
  {{- range .podLabels -}}
    {{- if not (and (kindIs "string" .) (not (empty .))) -}}
      {{- fail "vaultProjection additional peers require nonempty literal pod labels" -}}
    {{- end -}}
  {{- end -}}
  {{- $peer := dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" .namespace)) "podSelector" (dict "matchLabels" .podLabels) -}}
  {{- $rules = append $rules (dict "to" (list $peer) "ports" (list (dict "protocol" "TCP" "port" $port))) -}}
  {{- $_ := unset $origins .origin -}}
{{- end -}}
{{- if $origins -}}
  {{- fail "vaultProjection requires one exact additionalEgressPeer for each configured D6 origin outside the projection API" -}}
{{- end -}}
{{- $rules | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionPod" -}}
serviceAccountName: {{ .name }}
automountServiceAccountToken: false
enableServiceLinks: false
restartPolicy: Always
nodeSelector: {kubernetes.io/os: linux, kubernetes.io/arch: amd64}
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  seccompProfile: {type: RuntimeDefault}
{{- with .projection.imagePullSecrets }}
imagePullSecrets: {{ toYaml . | nindent 2 }}
{{- end }}
{{- if eq .mode "reconcile" }}
initContainers:
  - name: openbao-readback
    image: docker.io/library/python:3.13-alpine@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d
    imagePullPolicy: IfNotPresent
    command: ["python3", "-IB", "/etc/iori-run/publish.py"]
    env:
      - {name: IORI_PROJECTION_KUBE_IP, value: {{ .projection.readback.apiServerIP | quote }}}
      - {name: IORI_PROJECTION_RELEASE, value: {{ .release | quote }}}
      - {name: IORI_PROJECTION_INPUT_DIGEST, value: {{ .readback.digest | quote }}}
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: [ALL]}
    resources:
      requests: {cpu: 20m, memory: 24Mi}
      limits: {cpu: 200m, memory: 96Mi}
    volumeMounts:
      - {name: verifier-scripts, mountPath: /etc/iori-run, readOnly: true}
      - {name: verifier-trust, mountPath: /etc/iori-trust, readOnly: true}
      - {name: verifier-identity, mountPath: /etc/iori-verifier, readOnly: true}
      - {name: verifier-kubernetes, mountPath: /etc/iori-kube, readOnly: true}
      - {name: openbao-readback, mountPath: /run/iori/openbao-readback, readOnly: true}
{{- end }}
containers:
  - name: iori-vault-projection-owner
    image: {{ .projection.image | quote }}
    imagePullPolicy: IfNotPresent
    args: [--mode, {{ .mode | quote }}, --config, {{ printf "%s/config.json" .mount | quote }}{{ if eq .mode "reconcile" }}, --interval, "30s"{{ end }}]
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: [ALL]}
    resources: {{ toYaml .resources | nindent 6 }}
    {{- if eq .mode "proof" }}
    ports:
      - {name: https, containerPort: 8443, protocol: TCP}
    startupProbe:
      tcpSocket: {port: https}
      periodSeconds: 2
      failureThreshold: 30
    readinessProbe:
      tcpSocket: {port: https}
      periodSeconds: 5
    {{- end }}
    volumeMounts:
      - {name: material, mountPath: {{ .mount | quote }}, readOnly: true}
      - {name: openbao-readback, mountPath: /run/iori/openbao-readback, readOnly: true}
volumes:
  - name: material
    projected:
      defaultMode: 0440
      sources:
        - secret:
            name: {{ .material }}
        - secret:
            name: {{ printf "%s-connection" .name }}
            items: [{key: dsn, path: projection.dsn}]
        - secret:
            name: {{ printf "%s-ca" .cluster }}
            items: [{key: ca.crt, path: postgres-ca.crt}]
  - name: openbao-readback
    configMap:
      name: openbao-iori-projection-cert-profile
      defaultMode: 0440
      optional: {{ eq .mode "reconcile" }}
      items: [{key: profile.json, path: profile.json}]
{{- if eq .mode "reconcile" }}
  - name: verifier-scripts
    configMap:
      name: iori-vault-projection-readback-scripts
      defaultMode: 0440
  - name: verifier-trust
    configMap:
      name: iori-vault-projection-readback-trust
      defaultMode: 0440
  - name: verifier-identity
    secret:
      secretName: iori-vault-projection-readback-tls
      defaultMode: 0440
  - name: verifier-kubernetes
    projected:
      defaultMode: 0440
      sources:
        - serviceAccountToken: {path: token, expirationSeconds: 600}
        - configMap:
            name: kube-root-ca.crt
            items: [{key: ca.crt, path: ca.crt}]
{{- end }}
{{- end -}}
