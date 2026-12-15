{{- define "iori.vaultProjectionLabels" -}}
{{- dict "app.kubernetes.io/name" "iori-vault-projection-owner" "app.kubernetes.io/instance" (printf "iori-vault-projection-%s" .) "app.kubernetes.io/component" (printf "vault-projection-%s" .) | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionSubjects" -}}
{{- $readback := .readback -}}
{{- if not (and (eq $readback.installationId .installation) (kindIs "string" $readback.profileDigest)
                 (regexMatch `^sha256:[a-f0-9]{64}$` $readback.profileDigest) (kindIs "string" $readback.jwtMountAccessor)
                 (regexMatch `^auth_jwt_[A-Za-z0-9_-]+$` $readback.jwtMountAccessor)
                 (kindIs "map" $readback.subjects) $readback.subjects) -}}
  {{- fail "vaultProjection requires the verified subject inventory for its exact OpenBao JWT profile and Iori installation" -}}
{{- end -}}
{{- $entities := dict -}}
{{- $ids := dict -}}
{{- $aliases := dict -}}
{{- $uuid := `^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$` -}}
{{- range $subject, $binding := $readback.subjects -}}
  {{- if not (and (kindIs "map" $binding) (eq (len $binding) 4)
                   (regexMatch `^(user|service_account):[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` $subject)
                   (kindIs "string" $binding.jwtSub) (eq $binding.jwtSub (last (splitList ":" $subject)))
                   (not (hasKey $aliases $binding.jwtSub))) -}}
    {{- fail "vaultProjection subject readback requires one exact JWT alias per registered subject" -}}
  {{- end -}}
  {{- /* Match internal/vaultprojection.PolicyName. */ -}}
  {{- $policy := printf "iori-prj-v1-%s" (printf "%s\x00%s\x00%s" $readback.installationId $readback.profileDigest $subject | sha256sum) -}}
  {{- if not (and (kindIs "string" $binding.policy) (eq $binding.policy $policy)) -}}
    {{- fail "vaultProjection subject readback names a different managed policy" -}}
  {{- end -}}
  {{- range $id := list $binding.entityId $binding.aliasId -}}
    {{- if not (and (kindIs "string" $id) (regexMatch $uuid $id) (ne $id "00000000-0000-0000-0000-000000000000")
                     (not (hasKey $ids $id))) -}}
      {{- fail "vaultProjection subject readback requires distinct nonzero entity and alias UUIDs" -}}
    {{- end -}}
    {{- $_ := set $ids $id true -}}
  {{- end -}}
  {{- $_ := set $aliases $binding.jwtSub true -}}
  {{- $_ := set $entities $subject $binding.entityId -}}
{{- end -}}
{{- dict "entities" $entities "identityIDs" $ids | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionCertificateRole" -}}
{{- $role := .role -}}
{{- $name := printf "iori-projection-%s-%s" .mode .purpose -}}
{{- $pem := get .files (printf "%s.crt" .purpose) -}}
{{- $key := get .files (printf "%s.key" .purpose) -}}
{{- if not (and (kindIs "map" $role) (eq $role.role $name) (eq $role.policy $name)
                 (kindIs "string" $role.entityId) (regexMatch `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` $role.entityId)
                 (ne $role.entityId "00000000-0000-0000-0000-000000000000")
                 (kindIs "string" $key) (not (empty (trim $key)))
                 (kindIs "string" $pem) (hasPrefix "-----BEGIN CERTIFICATE-----" (trim $pem))
                 (eq $role.certificatePemSha256 (sha256sum (trim $pem)))) -}}
  {{- fail (printf "vaultProjection.%s requires the installed OpenBao cert role and matching %s certificate and key" .mode .purpose) -}}
{{- end -}}
{{- dict "role" $name "policy" $name "entityId" $role.entityId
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
restartPolicy: {{ ternary "Always" "Never" (eq .mode "proof") }}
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
containers:
  - name: iori-vault-projection-owner
    image: {{ .projection.image | quote }}
    imagePullPolicy: IfNotPresent
    args: [--mode, {{ .mode | quote }}, --config, {{ printf "%s/config.json" .mount | quote }}]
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
{{- end -}}
