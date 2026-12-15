{{- define "iori.privateAdapterMaterial" -}}
{{- $files := merge (dict "config.json" (.config | toJson)) .files -}}
{{- $secretDigest := $files | toJson | sha256sum -}}
{{- if .binaryFiles -}}
  {{- $secretDigest = list $files .binaryFiles | toJson | sha256sum -}}
{{- end -}}
{{- $secret := printf "%s-material-%s" .name ($secretDigest | trunc 16) -}}
{{- dict "name" $secret "files" $files "binaryFiles" .binaryFiles | toJson -}}
{{- end -}}

{{- define "iori.privateAdapterSecret" -}}
apiVersion: v1
kind: Secret
metadata:
  name: {{ .material.name }}
  namespace: {{ .namespace | quote }}
type: Opaque
immutable: true
data:
  {{- range $key, $value := .material.files }}
  {{ $key }}: {{ $value | b64enc | quote }}
  {{- end }}
  {{- range $key, $value := .material.binaryFiles }}
  {{ $key }}: {{ $value | quote }}
  {{- end }}
{{- end -}}

{{- define "iori.privateAdapterSources" -}}
{{- $sources := prepend (.profile.projectedSources | default list) (dict "secret" (dict "name" .material.name)) -}}
{{- if .profile.kubernetesToken -}}
  {{- $sources = append $sources (dict "serviceAccountToken" (dict "expirationSeconds" 600 "path" "kube-token")) -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" "kube-root-ca.crt" "items" (list (dict "key" "ca.crt" "path" "kube-ca.crt")))) -}}
{{- end -}}
{{- $sources | toJson -}}
{{- end -}}

{{- define "iori.privateAdapter" -}}
{{- $labels := dict "app.kubernetes.io/name" .name "app.kubernetes.io/instance" .name -}}
{{- $material := include "iori.privateAdapterMaterial" . | fromJson -}}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {{ .name }}
  namespace: {{ .namespace | quote }}
automountServiceAccountToken: false
---
{{ include "iori.privateAdapterSecret" (dict "material" $material "namespace" .namespace) }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ .name }}
  namespace: {{ .namespace | quote }}
spec:
  podSelector:
    matchLabels: {{ $labels | toYaml | nindent 6 }}
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: iori-api
              app.kubernetes.io/instance: iori-api
      ports:
        - {protocol: TCP, port: 8443}
  egress:
    {{- .egress | toYaml | nindent 4 }}
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: kube-system}
          podSelector:
            matchLabels: {k8s-app: kube-dns}
      ports:
        - {protocol: UDP, port: 53}
        - {protocol: TCP, port: 53}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .name }}
  namespace: {{ .namespace | quote }}
  labels: {{ $labels | toYaml | nindent 4 }}
spec:
  replicas: 1
  selector:
    matchLabels: {{ $labels | toYaml | nindent 6 }}
  template:
    metadata:
      labels: {{ $labels | toYaml | nindent 8 }}
        app.kubernetes.io/version: {{ .revision | quote }}
    spec:
      serviceAccountName: {{ .name }}
      automountServiceAccountToken: false
      enableServiceLinks: false
      nodeSelector:
        kubernetes.io/os: linux
        kubernetes.io/arch: amd64
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      {{- with .imagePullSecrets }}
      imagePullSecrets: {{ toYaml . | nindent 8 }}
      {{- end }}
      containers:
        - name: {{ .name }}
          image: {{ .image | quote }}
          imagePullPolicy: IfNotPresent
          args: [{{ .mode | quote }}, --config, {{ printf "%s/config.json" .mount | quote }}]
          ports:
            - {name: https, containerPort: 8443, protocol: TCP}
          startupProbe:
            tcpSocket: {port: https}
            periodSeconds: 2
            failureThreshold: 30
          readinessProbe:
            tcpSocket: {port: https}
            periodSeconds: 5
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            requests: {cpu: 30m, memory: 32Mi}
            limits: {cpu: 250m, memory: 128Mi}
          volumeMounts:
            - {name: material, mountPath: {{ .mount | quote }}, readOnly: true}
      volumes:
        - name: material
          projected:
            defaultMode: 0440
            sources:
              {{- include "iori.privateAdapterSources" (dict "profile" . "material" $material) | fromJsonArray | toYaml | nindent 14 }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ .name }}
  namespace: {{ .namespace | quote }}
spec:
  type: ClusterIP
  selector: {{ $labels | toYaml | nindent 4 }}
  ports:
    - {name: https, port: 443, targetPort: https, protocol: TCP}
{{- end -}}

{{- define "iori.proxy" -}}
{{- $namespace := .Release.Namespace -}}
{{- if ne $namespace "prt-iori" -}}
{{- fail "proxy requires the Iori namespace prt-iori" -}}
{{- end -}}
{{- $name := "iori-proxy" -}}
{{- $labels := dict "app.kubernetes.io/name" $name "app.kubernetes.io/instance" $name -}}
{{- $profiles := list -}}
{{- if (.Values.registryOwner | default dict).enabled -}}
  {{- $profiles = append $profiles (include "iori.registryOwnerProfile" . | fromJson) -}}
{{- end -}}
{{- $route := dict -}}
{{- if (.Values.routeReference | default dict).enabled -}}
  {{- $route = include "iori.routeReferenceProfile" . | fromJson -}}
  {{- $profiles = append $profiles $route -}}
{{- end -}}
{{- $vaultRoute := dict -}}
{{- $vaultRouteLabels := dict -}}
{{- if include "iori.vaultRouteInProxy" . -}}
  {{- $vaultRoute = include "iori.vaultRouteProfile" . | fromJson -}}
  {{- $vaultRouteLabels = include "iori.vaultRoutePeerLabels" . | fromJson -}}
  {{- $profiles = append $profiles $vaultRoute -}}
{{- end -}}
{{- $proof := dict -}}
{{- $proofLabels := dict -}}
{{- if include "iori.vaultProjectionProofInProxy" . -}}
  {{- $vault := include "iori.vaultProjectionProfiles" . | fromJson -}}
  {{- $proof = $vault.profiles.proof -}}
  {{- $proofLabels = include "iori.vaultProjectionPeerLabels" (dict "root" . "mode" "proof") | fromJson -}}
  {{- $_ := set $proof "image" .Values.proxy.image -}}
  {{- $profiles = append $profiles $proof -}}
{{- end -}}
{{- $wal := dict -}}
{{- if (.Values.walOwner | default dict).enabled -}}
  {{- if ne (include "iori.walOwnerWorkload" .) $name -}}
    {{- fail "proxy WAL requires walAdmission.ownerWorkload=iori-proxy" -}}
  {{- end -}}
  {{- $wal = include "iori.kindWALOwnerProfile" . | fromJson -}}
{{- else if eq (include "iori.walOwnerWorkload" .) $name -}}
  {{- fail "the proxy must initialize WAL before starting with the WAL service account" -}}
{{- end -}}
{{- if and (empty $profiles) (empty $wal) -}}
  {{- fail "proxy requires at least one enabled registryOwner or routeReference, or its WAL owner profile" -}}
{{- end -}}
{{- $image := "" -}}
{{- $revision := "" -}}
{{- if $wal -}}
  {{- $image = required "proxy.image must pin the Iori adapter for a proxy with WAL" .Values.proxy.image -}}
  {{- if not (regexMatch `^[^@[:space:]]+@sha256:[a-f0-9]{64}$` $image) -}}
    {{- fail "proxy.image must be pinned by SHA-256 digest" -}}
  {{- end -}}
  {{- $revision = $wal.revision -}}
  {{- $runtime := deepCopy $wal -}}
  {{- $_ := set $runtime "image" $image -}}
  {{- $_ := set $runtime "projectedSources" (include "iori.walReadSources" $wal | fromJsonArray) -}}
  {{- $profiles = append $profiles $runtime -}}
{{- else -}}
  {{- $image = (first $profiles).image -}}
  {{- $revision = (first $profiles).revision -}}
{{- end -}}
{{- $nativeNames := list $name -}}
{{- range $profiles -}}
  {{- $nativeNames = append $nativeNames .name -}}
{{- end -}}
{{- range .Values.components -}}
  {{- if and (has .kind (list "ServiceAccount" "Deployment" "Service" "NetworkPolicy")) (has .metadata.name $nativeNames) -}}
    {{- fail "native proxy and prepackaged proxy provider resources cannot be enabled together" -}}
  {{- end -}}
{{- end -}}
{{- $portNumbers := dict "registry" 8443 "route-reference" 9443 "postgres-wal" (include "iori.walOwnerPort" $name | int)
                        "vault-projection-proof" (include "iori.vaultProjectionProofPort" . | int) "openbao-user" 13443 -}}
{{- $portNames := list -}}
{{- $ports := list -}}
{{- $mounts := list (dict "name" "proxy-config" "mountPath" "/var/run/iori/proxy" "readOnly" true) -}}
{{- $volumes := list -}}
{{- $listeners := list -}}
{{- $pullSecrets := list -}}
{{- $egress := list -}}
{{- $ingressPorts := list -}}
{{- range $profile := $profiles -}}
  {{- if or (ne $profile.image $image) (ne $profile.revision $revision) -}}
    {{- fail "proxy providers must use the same pinned adapter image and source revision" -}}
  {{- end -}}
  {{- $mode := $profile.mode -}}
  {{- $port := get $portNumbers $mode | int -}}
  {{- $portName := $mode -}}
  {{- $selector := $labels -}}
  {{- $listen := $profile.config.listen -}}
  {{- if eq $mode "vault-projection-proof" -}}
    {{- $portName = "vault-proof" -}}
    {{- $selector = $proofLabels -}}
    {{- $listen = $profile.config.proof.listen -}}
  {{- else if eq $mode "openbao-user" -}}
    {{- $portName = "vault-route" -}}
    {{- $selector = $vaultRouteLabels -}}
  {{- end -}}
  {{- range $label, $vaultProfile := dict "Vault projection proof" $proof "Vault route" $vaultRoute -}}
    {{- if and $vaultProfile (ne $mode $vaultProfile.mode) -}}
      {{- range list "tls.crt" "tls.key" -}}
        {{- if eq (get $vaultProfile.files . | trim) (get $profile.files . | trim) -}}
          {{- fail (printf "the proxy %s listener requires its own TLS certificate and private key" $label) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := set $listen "address" (printf ":%d" $port) -}}
  {{- $material := include "iori.privateAdapterMaterial" $profile | fromJson -}}
  {{- $sources := include "iori.privateAdapterSources" (dict "profile" $profile "material" $material) | fromJsonArray -}}
  {{- $volumes = append $volumes (dict "name" $mode "projected" (dict "defaultMode" 288 "sources" $sources)) -}}
  {{- $mounts = append $mounts (dict "name" $mode "mountPath" $profile.mount "readOnly" true) -}}
  {{- $listeners = append $listeners (dict "name" $mode "mode" $mode "configFile" (printf "%s/config.json" $profile.mount)) -}}
  {{- $ports = append $ports (dict "name" $portName "containerPort" $port "protocol" "TCP") -}}
  {{- $portNames = append $portNames $portName -}}
  {{- $pullSecrets = concat $pullSecrets ($profile.imagePullSecrets | default list) -}}
  {{- $egress = concat $egress $profile.egress -}}
  {{- if not (has $mode (list "postgres-wal" "vault-projection-proof")) -}}
    {{- $ingressPorts = append $ingressPorts (dict "protocol" "TCP" "port" $portName) -}}
  {{- end }}
---
{{ include "iori.privateAdapterSecret" (dict "material" $material "namespace" $namespace) }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ $profile.name }}
  namespace: {{ $namespace | quote }}
spec:
  type: ClusterIP
  selector: {{ $selector | toYaml | nindent 4 }}
  ports:
    - {name: https, port: 443, targetPort: {{ $portName }}, protocol: TCP}
{{- end -}}
{{- if $proof -}}
  {{- /* The ACL init publishes this key independently. Genesis must be able to start while it is absent. */ -}}
  {{- $readback := dict "name" "openbao-iori-projection-cert-profile" "optional" true "defaultMode" 288
                        "items" (list (dict "key" "profile.json" "path" "profile.json")) -}}
  {{- $volumes = append $volumes (dict "name" "openbao-readback" "configMap" $readback) -}}
  {{- $mounts = append $mounts (dict "name" "openbao-readback" "mountPath" "/run/iori/openbao-readback" "readOnly" true) -}}
{{- end -}}
{{- $config := dict "version" 1 "listeners" $listeners | toJson -}}
{{- $configName := printf "%s-config-%s" $name ($config | sha256sum | trunc 16) -}}
{{- $volumes = append $volumes (dict "name" "proxy-config" "configMap" (dict "name" $configName)) -}}
{{- if $wal -}}
  {{- $genesis := $wal.genesis | toJson -}}
  {{- $genesisName := printf "iori-wal-genesis-config-%s" ($genesis | sha256sum | trunc 16) -}}
  {{- $genesisSource := dict "configMap" (dict "name" $genesisName) -}}
  {{- $genesisVolume := include "iori.walGenesisVolume" (dict "profile" $wal "configuration" $genesisSource) | fromJson -}}
  {{- $volumes = append $volumes $genesisVolume }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ $genesisName }}
  namespace: {{ $namespace | quote }}
immutable: true
data:
  config.json: {{ $genesis | quote }}
---
{{ include "iori.walInventoryRBAC" $wal }}
{{- end -}}
{{- $readyPort := last $portNames }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ $configName }}
  namespace: {{ $namespace | quote }}
immutable: true
data:
  config.json: {{ $config | quote }}
{{- if not $wal }}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {{ $name }}
  namespace: {{ $namespace | quote }}
automountServiceAccountToken: false
{{- end }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ $name }}
  namespace: {{ $namespace | quote }}
spec:
  podSelector:
    matchLabels: {{ $labels | toYaml | nindent 6 }}
  policyTypes: [Ingress, Egress]
  ingress:
    {{- if $ingressPorts }}
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: iori-api
              app.kubernetes.io/instance: iori-api
      ports: {{ $ingressPorts | toYaml | nindent 8 }}
    {{- end }}
    {{- if $wal }}
    - from: {{ $wal.ingressPeers | toYaml | nindent 8 }}
      ports: [{protocol: TCP, port: postgres-wal}]
    {{- end }}
    {{- if $proof }}
    - from: {{ $proof.ingressPeers | toYaml | nindent 8 }}
      ports: [{protocol: TCP, port: vault-proof}]
    {{- end }}
  egress:
    {{- $egress | uniq | toYaml | nindent 4 }}
    {{- if and $ingressPorts (not $proof) }}
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: kube-system}
          podSelector:
            matchLabels: {k8s-app: kube-dns}
      ports:
        - {protocol: UDP, port: 53}
        - {protocol: TCP, port: 53}
    {{- end }}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ $name }}
  namespace: {{ $namespace | quote }}
  labels: {{ $labels | toYaml | nindent 4 }}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector:
    matchLabels: {{ $labels | toYaml | nindent 6 }}
  template:
    metadata:
      labels: {{ merge (deepCopy $labels) $proofLabels $vaultRouteLabels | toYaml | nindent 8 }}
        app.kubernetes.io/version: {{ $revision | quote }}
    spec:
      serviceAccountName: {{ $name }}
      automountServiceAccountToken: false
      enableServiceLinks: false
      nodeSelector:
        kubernetes.io/os: linux
        kubernetes.io/arch: amd64
        {{- if $wal }}
        kubernetes.io/hostname: {{ $wal.node | quote }}
        {{- end }}
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      {{- with $pullSecrets }}
      imagePullSecrets: {{ . | uniq | toYaml | nindent 8 }}
      {{- end }}
      {{- if $wal }}
      initContainers:
        {{- include "iori.walGenesisContainer" $wal | nindent 8 }}
        {{- if include "iori.singleReleaseKindDatabase" . }}
        {{- include "iori.databaseClientsContainer" (dict "root" . "open" true) | nindent 8 }}
        {{- end }}
      {{- end }}
      containers:
        - name: {{ $name }}
          image: {{ $image | quote }}
          imagePullPolicy: IfNotPresent
          args: [proxy, --config, /var/run/iori/proxy/config.json]
          ports: {{ $ports | toYaml | nindent 12 }}
          startupProbe:
            tcpSocket: {port: {{ $readyPort }}}
            periodSeconds: 2
            failureThreshold: 30
          readinessProbe:
            tcpSocket: {port: {{ $readyPort }}}
            periodSeconds: 5
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            requests: {cpu: 60m, memory: 64Mi}
            limits: {cpu: 500m, memory: 256Mi}
          volumeMounts: {{ $mounts | toYaml | nindent 12 }}
      volumes:
        {{- if include "iori.singleReleaseKindDatabase" . }}
        {{- include "iori.databaseClientsVolume" . | nindent 8 }}
        {{- end }}
        {{- $volumes | toYaml | nindent 8 }}
{{- if $route }}
---
{{ include "iori.routeReferenceRBAC" (dict "profile" $route "serviceAccount" $name) }}
{{- end -}}
{{- end -}}
