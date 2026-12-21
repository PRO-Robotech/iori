{{- define "iori.nativeZotRegistry" -}}
{{- if ne .namespace "prt-iori" -}}
{{- fail "the installed Zot reader identities require the prt-iori namespace" -}}
{{- end -}}
{{- $files := dict -}}
{{- $sources := list -}}
{{- if include "iori.useProjectedPins" .root -}}
  {{- $_ := include "iori.trust.pem" "zot-server.ca.crt" -}}
  {{- $sources = include "iori.caIssuerSources" (dict "zot-ca.crt" "zot-server") | fromJsonArray -}}
{{- else -}}
{{- $ca := lookup "v1" "ConfigMap" "prt-zot" "zot-ca" -}}
{{- if not (and $ca (eq $ca.apiVersion "v1") (eq $ca.kind "ConfigMap") (kindIs "bool" $ca.immutable) $ca.immutable
                 (eq $ca.metadata.name "zot-ca") (eq $ca.metadata.namespace "prt-zot") (not $ca.metadata.deletionTimestamp)
                 (eq (get ($ca.metadata.labels | default dict) "app.kubernetes.io/managed-by") "Helm")
                 (eq (get ($ca.metadata.annotations | default dict) "meta.helm.sh/release-name") (ternary "zot" "zot-ca" (not (empty (include "iori.kindUnifiedWALInstallation" .root)))))
                 (eq (get ($ca.metadata.annotations | default dict) "meta.helm.sh/release-namespace") "prt-zot")) -}}
{{- fail "install the immutable Helm-managed Zot CA prt-zot/zot-ca before enabling the Iori registry readers" -}}
{{- end -}}
{{- $trust := get ($ca.data | default dict) "ca.crt" -}}
{{- if not (and (eq (len ($ca.data | default dict)) 1) (not $ca.binaryData) (kindIs "string" $trust) (not (empty (trim $trust)))) -}}
{{- fail "the Zot CA must contain only ca.crt" -}}
{{- end -}}
{{- $_ := set $files "zot-ca.crt" $trust -}}
{{- end -}}
{{- $origin := "https://zot.prt-zot.svc.cluster.local:5000" -}}
{{- $path := "zot-registry-token" -}}
{{- dict "config" (dict "origin" $origin "caFile" (printf "%s/zot-ca.crt" .mount) "bearerTokenFile" (printf "%s/%s" .mount $path))
       "files" $files "projectedSources" (append $sources (dict "serviceAccountToken"
           (dict "audience" (printf "%s/registry-read" $origin) "expirationSeconds" 600 "path" $path))) | toJson -}}
{{- end -}}

{{- define "iori.checkNativeZotMaterialPath" -}}
{{- if or (kindIs "map" .value) (kindIs "slice" .value) -}}
  {{- range .value -}}
    {{- include "iori.checkNativeZotMaterialPath" (dict "value" . "tokenFile" $.tokenFile) -}}
  {{- end -}}
{{- else if and (kindIs "string" .value) (eq (clean .value) .tokenFile) -}}
  {{- fail "the Zot projected bearer token requires a separate material path" -}}
{{- end -}}
{{- end -}}

{{- define "iori.privateAdapterMaterial" -}}
{{- $kind := .materialKind | default "Secret" -}}
{{- if eq $kind "ConfigMap" -}}
  {{- include "iori.baoAdapterPublicMaterial" . -}}
{{- else if ne $kind "Secret" -}}
  {{- fail (printf "adapter %s requires Secret or ConfigMap material" .name) -}}
{{- end -}}
{{- $files := merge (dict "config.json" (.config | toJson)) (.files | default dict) -}}
{{- $digest := $files | toJson | sha256sum -}}
{{- if .binaryFiles -}}
  {{- $digest = list $files .binaryFiles | toJson | sha256sum -}}
{{- end -}}
{{- $name := printf "%s-material-%s" .name ($digest | trunc 16) -}}
{{- dict "name" $name "kind" $kind "files" $files "binaryFiles" .binaryFiles | toJson -}}
{{- end -}}

{{- define "iori.privateAdapterMaterialResource" -}}
apiVersion: v1
kind: {{ .material.kind }}
metadata:
  name: {{ .material.name }}
  namespace: {{ .namespace | quote }}
{{- if eq .material.kind "Secret" }}
type: Opaque
{{- end }}
immutable: true
data:
  {{- range $key, $value := .material.files }}
  {{ $key | quote }}: {{ ternary $value ($value | b64enc) (eq $.material.kind "ConfigMap") | quote }}
  {{- end }}
  {{- range $key, $value := .material.binaryFiles }}
  {{ $key }}: {{ $value | quote }}
  {{- end }}
{{- end -}}

{{- define "iori.privateAdapterSources" -}}
{{- $material := dict "secret" (dict "name" .material.name) -}}
{{- if eq .material.kind "ConfigMap" -}}
  {{- $items := list -}}
  {{- range $file := keys .material.files | sortAlpha -}}
    {{- $items = append $items (dict "key" $file "path" $file) -}}
  {{- end -}}
  {{- $material = dict "configMap" (dict "name" .material.name "items" $items) -}}
{{- end -}}
{{- $sources := prepend (.profile.projectedSources | default list) $material -}}
{{- if .profile.kubernetesToken -}}
  {{- $sources = append $sources (dict "serviceAccountToken" (dict "expirationSeconds" 600 "path" "kube-token")) -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" "kube-root-ca.crt" "items" (list (dict "key" "ca.crt" "path" "kube-ca.crt")))) -}}
{{- end -}}
{{- if eq .material.kind "ConfigMap" -}}
  {{- include "iori.baoAdapterProjection" (dict "profile" .profile "sources" $sources) -}}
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
{{ include "iori.privateAdapterMaterialResource" (dict "material" $material "namespace" .namespace) }}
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

{{- define "iori.workloadFenceReadbackLabels" -}}
{{- $labels := include "iori.walOwnerLabels" "iori-proxy" | fromJson -}}
{{- $_ := set $labels "iori.pro-robotech.io/workload-fence-readback" "true" -}}
{{- $labels | toJson -}}
{{- end -}}

{{- define "iori.workloadFenceReadbackPort" -}}
14443
{{- end -}}

{{- define "iori.workloadFenceReadbackOrigin" -}}
https://iori-workload-fence-readback.prt-iori.svc.cluster.local
{{- end -}}

{{- define "iori.workloadFenceReadbackProfile" -}}
{{- $walProfile := .wal -}}
{{- with .root -}}
{{- $fence := .Values.proxy.fence -}}
{{- $openBao := dig "baoCertificates" "enabled" false (.Values.api | default dict) -}}
{{- $name := "iori-workload-fence-readback" -}}
{{- $namespace := .Release.Namespace -}}
{{- $walOwner := .Values.walOwner | default dict -}}
{{- $observationNode := include "iori.workloadFenceObservationNode" . -}}
{{- if not (and $walOwner.enabled (eq (include "iori.walOwnerWorkload" .) "iori-proxy")
               (hasKey ($walOwner.allowedCallers | default dict) "proxy")) -}}
  {{- fail "proxy.fence requires the local WAL owner and the pinned internal proxy caller" -}}
{{- end -}}
{{- if not (or $observationNode (and $walProfile $walProfile.config.localController)) -}}
  {{- fail "proxy.fence requires API workload observations or the local WAL controller" -}}
{{- end -}}
{{- if ne .Values.postgresql.name "iori-postgres" -}}
  {{- fail "proxy.fence requires the standard iori-postgres cluster" -}}
{{- end -}}
{{- range $key, $value := dict "targetId" $fence.targetId "controllerId" $fence.controllerId "clusterId" $fence.clusterId -}}
  {{- if not (and (kindIs "string" $value) (regexMatch `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` $value)) -}}
    {{- fail (printf "proxy.fence.%s requires a canonical ID" $key) -}}
  {{- end -}}
{{- end -}}
{{- if not (regexMatch `^acc[0-9a-hjkmnp-tv-z]{17}$` $fence.systemAccountId) -}}
  {{- fail "proxy.fence.systemAccountId requires the installation controller's exact Account namespace" -}}
{{- end -}}
{{- $revision := required "proxy.fence.sourceRevision is required" $fence.sourceRevision -}}
{{- if not (regexMatch `^[a-f0-9]{40}$` $revision) -}}
  {{- fail "proxy.fence.sourceRevision requires the full Git revision of the pinned image" -}}
{{- end -}}
{{- $peerPattern := `^spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+$` -}}
{{- $walPeerURI := required "proxy.fence.walPeerUri is required" $fence.walPeerUri -}}
{{- if or (not (regexMatch $peerPattern $walPeerURI)) (regexMatch `/\.{1,2}(/|$)` $walPeerURI) -}}
  {{- fail "proxy.fence.walPeerUri requires the exact canonical WAL server SPIFFE URI" -}}
{{- end -}}
{{- if not (and (kindIs "map" $fence.readers) $fence.readers) -}}
  {{- fail "proxy.fence.readers requires one or more exact reader roles" -}}
{{- end -}}
{{- $allowed := dict
    "aclController" (dict "app.kubernetes.io/name" "iori-acl-controller" "app.kubernetes.io/instance" "iori-acl-controller"
                          "app.kubernetes.io/component" "vault-projection-reconcile")
    "proxy" (include "iori.walOwnerLabels" "iori-proxy" | fromJson)
    "api" (include "iori.walOwnerLabels" "iori-api" | fromJson) -}}
{{- $readerURIs := list -}}
{{- $ingressPeers := list -}}
{{- range $role, $uri := $fence.readers -}}
  {{- if not (hasKey $allowed $role) -}}
    {{- fail "proxy.fence.readers permits only aclController, proxy or api" -}}
  {{- end -}}
  {{- if not (and (kindIs "string" $uri) (regexMatch $peerPattern $uri) (not (regexMatch `/\.{1,2}(/|$)` $uri))
                  (le (len $uri) 2048) (not (has $uri $readerURIs))) -}}
    {{- fail (printf "proxy.fence.readers.%s requires its own distinct canonical SPIFFE URI" $role) -}}
  {{- end -}}
  {{- $readerURIs = append $readerURIs $uri -}}
  {{- $ingressPeers = append $ingressPeers (dict "podSelector" (dict "matchLabels" (get $allowed $role))) -}}
{{- end -}}
{{- $files := $fence.materialFiles | default dict -}}
{{- $mount := "/var/run/iori/workload-fence-readback" -}}
{{- $sources := list -}}
{{- $materialKind := "Secret" -}}
{{- if $openBao -}}
  {{- if $files -}}{{- fail "OpenBao proxy.fence rejects inline materialFiles" -}}{{- end -}}
  {{- $database := include "iori.baoAdapterDatabase" (dict "root" . "role" "workload-fence-reader" "mount" $mount) | fromJson -}}
  {{- $files = dict "fence.dsn" $database.dsn -}}
  {{- $leaves := dict "tls" "iori-proxy-server" "wal-client" "iori-proxy-internal-client" -}}
  {{- if $observationNode -}}
    {{- $_ := set $leaves "api-client" "iori-proxy-to-api-client" -}}
  {{- end -}}
  {{- $sources = concat $database.sources (include "iori.baoProxyTLS" (dict "root" .
      "leaves" $leaves
      "authorities" (dict "client-ca.crt" "proxy-client" "wal-ca.crt" "backend-servers")) | fromJsonArray) -}}
  {{- $materialKind = "ConfigMap" -}}
{{- else -}}
  {{- $materialKeys := list "tls.crt" "tls.key" "client-ca.crt" "wal-client.crt" "wal-client.key" "wal-ca.crt" -}}
  {{- if not (and (kindIs "map" $files) (eq (len $files) (len $materialKeys))) -}}
    {{- fail "proxy.fence.materialFiles requires the six dedicated listener and WAL client files" -}}
  {{- end -}}
  {{- range $key := $materialKeys -}}
    {{- $value := get $files $key -}}
    {{- if not (and (kindIs "string" $value) (not (empty (trim $value)))) -}}
      {{- fail (printf "proxy.fence.materialFiles requires nonempty text in %s" $key) -}}
    {{- end -}}
  {{- end -}}
  {{- if eq (index $files "tls.key" | trim) (index $files "wal-client.key" | trim) -}}
    {{- fail "proxy.fence requires distinct listener and WAL client keys" -}}
  {{- end -}}
  {{- $sources = include "iori.adapterPostgresProjection" (dict "root" . "connection" "fence" "mount" $mount) | fromJsonArray -}}
{{- end -}}
{{- $listen := dict "certificateFile" (printf "%s/tls.crt" $mount) "keyFile" (printf "%s/tls.key" $mount)
                    "clientCAFile" (printf "%s/client-ca.crt" $mount) -}}
{{- $db := dict "dsnFile" (printf "%s/fence.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount) -}}
{{- $walTLS := dict "certificateFile" (printf "%s/wal-client.crt" $mount) "keyFile" (printf "%s/wal-client.key" $mount)
                    "caFile" (printf "%s/wal-ca.crt" $mount) -}}
{{- $wal := dict "profile" "kind-single-node" "timeout" "3s"
                 "owner" (dict "origin" "https://iori-wal-owner.prt-iori.svc.cluster.local:443" "peerUri" $walPeerURI "tls" $walTLS) -}}
{{- $install := dict "clusterId" $fence.clusterId "systemAccountId" $fence.systemAccountId "readerUris" $readerURIs -}}
{{- $cfg := dict "version" 1 "installationId" .Values.installationId "targetId" $fence.targetId "timeout" "3s"
                  "listener" (dict "listen" $listen)
                  "fence" (dict "controllerId" $fence.controllerId "install" $install "database" $db "wal" $wal) -}}
{{- $postgresPeer := dict "podSelector" (dict "matchLabels" (dict "cnpg.io/cluster" .Values.postgresql.name)) -}}
{{- $walPeer := dict "podSelector" (dict "matchLabels" (include "iori.workloadFenceReadbackLabels" . | fromJson)) -}}
{{- $egress := list
  (dict "to" (list $postgresPeer) "ports" (list (dict "protocol" "TCP" "port" 5432)))
  (dict "to" (list $walPeer) "ports" (list (dict "protocol" "TCP" "port" (include "iori.walOwnerPort" "iori-proxy" | int)))) -}}
{{- if $observationNode -}}
  {{- $apiTLS := dict "caFile" (printf "%s/wal-ca.crt" $mount) "certificateFile" (printf "%s/api-client.crt" $mount)
                       "keyFile" (printf "%s/api-client.key" $mount) -}}
  {{- $owner := dict "origin" "https://iori-api-projection.prt-iori.svc.cluster.local:11443"
                     "peerUri" "spiffe://iori-kind.local/owners/iori-api" "tls" $apiTLS -}}
  {{- $_ := set $cfg "controllerObservations" (dict "nodeName" $observationNode "owner" $owner) -}}
  {{- if and (get (.Values.nativeJobs | default dict) "enabled") (include "iori.nativeJobsEnabled" .) -}}
    {{- $_ := set $cfg.controllerObservations "jobTargetId" "native-jobs" -}}
  {{- end -}}
  {{- $apiPeer := dict "podSelector" (dict "matchLabels" (include "iori.walOwnerLabels" "iori-api" | fromJson)) -}}
  {{- $egress = append $egress (dict "to" (list $apiPeer) "ports" (list (dict "protocol" "TCP" "port" 11443))) -}}
{{- else -}}
  {{- $api := include "iori.kubernetesAPI" $fence.kubernetes | fromJson -}}
  {{- if ne $api.origin $walProfile.genesis.origin -}}
    {{- fail "proxy.fence Kubernetes API origin must match the local WAL controller genesis origin" -}}
  {{- end -}}
  {{- $_ := set $cfg "controllerObservations" (dict "localController" true "nodeName" $walProfile.node) -}}
  {{- $egress = concat $api.egress $egress -}}
{{- end -}}
{{- dict "name" $name "mode" "kubernetes" "image" .Values.proxy.image "revision" $revision "mount" $mount
          "config" $cfg "files" $files "projectedSources" $sources
          "materialKind" $materialKind "tlsLeaf" (ternary "tls-iori-proxy-server" "" $openBao)
          "ingressPeers" $ingressPeers "egress" $egress | toJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.proxy" -}}
{{- $namespace := .Release.Namespace -}}
{{- $openBao := dig "baoCertificates" "enabled" false (.Values.api | default dict) -}}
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
{{- $fence := dict -}}
{{- $fenceLabels := dict -}}
{{- if (.Values.proxy.fence | default dict).enabled -}}
  {{- $fence = include "iori.workloadFenceReadbackProfile" (dict "root" . "wal" $wal) | fromJson -}}
  {{- $fenceLabels = include "iori.workloadFenceReadbackLabels" . | fromJson -}}
  {{- $profiles = append $profiles $fence -}}
{{- end -}}
{{- $guard := dict -}}
{{- $guardLabels := dict -}}
{{- if .Values.proxy.workloadGuard.enabled -}}
  {{- $guard = include "iori.workloadGuardProfile" (dict "root" . "fence" $fence) | fromJson -}}
  {{- $guardLabels = include "iori.workloadGuardLabels" . | fromJson -}}
  {{- $profiles = append $profiles $guard -}}
{{- end -}}
{{- $database := dict -}}
{{- $databaseV2 := include "iori.databaseOpenBaoV2Enabled" . -}}
{{- $databaseV2Port := include "iori.databaseOpenBaoV2Port" . -}}
{{- $databaseValues := .Values.proxy.databaseWorkload | default dict -}}
{{- if $databaseValues.enabled -}}
  {{- $database = include "iori.databaseWorkloadProfile" (dict "root" . "guard" $guard) | mustFromJson -}}
  {{- $_ := set $guard.config.nativeObservation "databaseMounts" (list (include "iori.databaseBindingMount" .)) -}}
{{- end -}}
{{- $delivery := dict -}}
{{- $deliveryLabels := dict -}}
{{- if .Values.proxy.workloadDelivery.enabled -}}
  {{- $delivery = include "iori.workloadDeliveryProfile" (dict "root" . "guard" $guard "fence" $fence) | fromJson -}}
  {{- $deliveryLabels = include "iori.workloadDeliveryLabels" . | fromJson -}}
  {{- $profiles = append $profiles $delivery -}}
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
  {{- $profiles = append $profiles $runtime -}}
{{- else -}}
  {{- $image = (first $profiles).image -}}
  {{- $revision = (first $profiles).revision -}}
{{- end -}}
{{- $observation := dict -}}
{{- if (.Values.proxy.workloadObservation | default dict).enabled -}}
  {{- $observation = include "iori.workloadObservationProfile" (dict "root" . "fence" $fence "guard" $guard "providers" $profiles) | fromJson -}}
{{- end -}}
{{- $nativeNames := list $name -}}
{{- range $profiles -}}
  {{- $nativeNames = append $nativeNames .name -}}
{{- end -}}
{{- range $observation.services -}}
  {{- $nativeNames = append $nativeNames .name -}}
{{- end -}}
{{- range .Values.components -}}
  {{- if and (has .kind (list "ServiceAccount" "Deployment" "Service" "NetworkPolicy" "ClusterRole" "ClusterRoleBinding" "Pod" "Job" "CronJob" "DaemonSet" "StatefulSet")) (has .metadata.name $nativeNames) -}}
    {{- fail "native proxy and prepackaged proxy provider resources cannot be enabled together" -}}
  {{- end -}}
{{- end -}}
{{- $portNumbers := dict "registry" 8443 "route-reference" 9443 "postgres-wal" (include "iori.walOwnerPort" $name | int)
                        "vault-projection-proof" (include "iori.vaultProjectionProofPort" . | int) "openbao-user" 13443
                        "kubernetes" (include "iori.workloadFenceReadbackPort" . | int)
                        "openbao-workload" (include "iori.workloadGuardPort" . | int)
                        "workload-delivery" (include "iori.workloadDeliveryPort" . | int) -}}
{{- $portNames := list -}}
{{- $ports := list -}}
{{- $mounts := list (dict "name" "proxy-config" "mountPath" "/var/run/iori/proxy" "readOnly" true) -}}
{{- $volumes := list -}}
{{- range $key, $connection := include "iori.adapterPostgresConnections" . | mustFromJson -}}
  {{- if hasPrefix "job-" $key -}}
    {{- $sources := include "iori.adapterPostgresProjection" (dict "root" $ "connection" $key "mount" $connection.mount) | fromJsonArray -}}
    {{- $volumes = append $volumes (dict "name" $key "projected" (dict "defaultMode" 288 "sources" $sources)) -}}
    {{- $mounts = append $mounts (dict "name" $key "mountPath" $connection.mount "readOnly" true) -}}
  {{- end -}}
{{- end -}}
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
  {{- else if eq $mode "kubernetes" -}}
    {{- $portName = "workload-fence" -}}
    {{- $selector = $fenceLabels -}}
    {{- $listen = $profile.config.listener.listen -}}
  {{- else if eq $mode "openbao-workload" -}}
    {{- $portName = "workload-guard" -}}
    {{- $selector = $guardLabels -}}
  {{- else if eq $mode "workload-delivery" -}}
    {{- $portName = "workload-https" -}}
    {{- $selector = $deliveryLabels -}}
  {{- end -}}
  {{- if $openBao -}}
    {{- if ne ($profile.materialKind | default "") "ConfigMap" -}}
      {{- fail (printf "OpenBao proxy listener %s requires public configuration and projected materials" $profile.name) -}}
    {{- end -}}
    {{- $leaf := include "iori.baoProxyListenerLeaf" (dict "profile" $profile "listen" $listen) -}}
    {{- if ne $leaf "tls-iori-proxy-server" -}}
      {{- fail (printf "OpenBao proxy listener %s requires the installed proxy server certificate" $profile.name) -}}
    {{- end -}}

  {{- else -}}
    {{- range $label, $dedicated := dict "Vault projection proof" $proof "Vault route" $vaultRoute "workload fence" $fence
        "Vault workload guard" $guard "workload delivery" $delivery -}}
      {{- if and $dedicated (ne $mode $dedicated.mode) -}}
        {{- range list "tls.crt" "tls.key" -}}
          {{- if eq (get $dedicated.files . | trim) (get $profile.files . | trim) -}}
            {{- fail (printf "the proxy %s listener requires the installed proxy server certificate and private key" $label) -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := set $listen "address" (printf ":%d" $port) -}}
  {{- $material := include "iori.privateAdapterMaterial" $profile | fromJson -}}
  {{- $sources := include "iori.privateAdapterSources" (dict "profile" $profile "material" $material) | fromJsonArray -}}
  {{- $volumes = append $volumes (dict "name" $mode "projected" (dict "defaultMode" 288 "sources" $sources)) -}}
  {{- $mounts = append $mounts (dict "name" $mode "mountPath" $profile.mount "readOnly" true) -}}
  {{- if not (and $database (eq $mode "openbao-workload")) -}}
    {{- $listeners = append $listeners (dict "name" $mode "mode" $mode "configFile" (printf "%s/config.json" $profile.mount)) -}}
  {{- end -}}
  {{- $ports = append $ports (dict "name" $portName "containerPort" $port "protocol" "TCP") -}}
  {{- $portNames = append $portNames $portName -}}
  {{- $pullSecrets = concat $pullSecrets ($profile.imagePullSecrets | default list) -}}
  {{- $egress = concat $egress $profile.egress -}}
  {{- if not (has $mode (list "postgres-wal" "vault-projection-proof" "kubernetes" "openbao-workload" "workload-delivery")) -}}
    {{- $ingressPorts = append $ingressPorts (dict "protocol" "TCP" "port" $portName) -}}
  {{- end }}
---
{{ include "iori.privateAdapterMaterialResource" (dict "material" $material "namespace" $namespace) }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ $profile.name }}
  namespace: {{ $namespace | quote }}
spec:
  type: ClusterIP
  {{- if and (eq $mode "postgres-wal") $profile.config.controllerObservations }}
  # The controller uses this listener while other proxy providers are starting.
  publishNotReadyAddresses: true
  {{- end }}
  selector: {{ $selector | toYaml | nindent 4 }}
  ports:
    - {name: https, port: 443, targetPort: {{ $portName }}, protocol: TCP}
    {{- if and $database (eq $mode "openbao-workload") }}
    - {name: db-metadata, port: {{ $database.port }}, targetPort: db-metadata, protocol: TCP}
    {{- if $databaseV2 }}
    - {name: db-v2-values, port: {{ $databaseV2Port }}, targetPort: db-v2-values, protocol: TCP}
    {{- end }}
    {{- end }}
{{- end -}}
{{- if $database -}}
  {{- $_ := include "iori.baoProxyListenerLeaf" (dict "profile" $database "listen" $database.config.metadataListen) -}}
  {{- $mode := $database.mode -}}
  {{- $material := include "iori.privateAdapterMaterial" $database | fromJson -}}
  {{- $sources := include "iori.privateAdapterSources" (dict "profile" $database "material" $material) | fromJsonArray -}}
  {{- $volumes = append $volumes (dict "name" $mode "projected" (dict "defaultMode" 288 "sources" $sources)) -}}
  {{- $mounts = append $mounts (dict "name" $mode "mountPath" $database.mount "readOnly" true) -}}
  {{- if include "iori.kindNativeDatabaseOrders" . -}}
    {{- $pin := include "iori.cnpgKindProjectionPinKey" . -}}
    {{- $volumes = append $volumes (dict "name" "cnpg-projection-pin" "configMap" (dict
          "name" "iori-d5-certificates-public" "items" (list (dict "key" $pin "path" $pin)))) -}}
    {{- $mounts = append $mounts (dict "name" "cnpg-projection-pin"
          "mountPath" (include "iori.cnpgKindProjectionPinMount" .) "readOnly" true) -}}
  {{- end -}}
  {{- $listeners = append $listeners (dict "name" $mode "mode" $mode "configFile" (printf "%s/config.json" $database.mount)) -}}
  {{- $ports = append $ports (dict "name" "db-metadata" "containerPort" ($database.port | int) "protocol" "TCP") -}}
  {{- $egress = concat $egress $database.egress }}
---
{{ include "iori.privateAdapterMaterialResource" (dict "material" $material "namespace" $namespace) }}
{{- end -}}
{{- $databaseV2Agent := dict -}}
{{- if $databaseV2 -}}
  {{- $volumes = concat $volumes (include "iori.databaseOpenBaoV2Volume" (dict "root" . "purpose" "values") | fromYamlArray) -}}
  {{- $mounts = append $mounts (dict "name" "database-openbao-v2" "mountPath" (include "iori.databaseOpenBaoV2Mount" .) "readOnly" true) -}}
  {{- $ports = append $ports (dict "name" "db-v2-values" "containerPort" (int $databaseV2Port) "protocol" "TCP") -}}
  {{- $databaseV2Agent = include "iori.openBaoAgent" (dict "root" . "role" "iori-database-v2-proxy-material" "volume" "openbao-v2-proof"
           "mount" "/var/run/iori/database-v2-proof-keys" "keys" (include "iori.databaseOpenBaoV2ProxyKeys" . | mustFromJson)) | mustFromJson -}}
  {{- $volumes = concat $volumes $databaseV2Agent.volumes -}}
  {{- $mounts = append $mounts $databaseV2Agent.mount }}
---
{{ $databaseV2Agent.configMap | toYaml }}
{{- end -}}
{{- if $observation -}}
  {{- if $openBao -}}
    {{- if ne ($observation.materialKind | default "") "ConfigMap" -}}
      {{- fail "OpenBao proxy workload observation requires public configuration and projected materials" -}}
    {{- end -}}
    {{- range $role, $leaf := dict "sampler" "tls-iori-proxy-server" "readback" "tls-iori-proxy-server" -}}
      {{- $projected := include "iori.baoProxyListenerLeaf" (dict "profile" $observation "listen" (get $observation.config $role).listen "leaf" $leaf) -}}
      {{- if ne $projected "tls-iori-proxy-server" -}}
        {{- fail (printf "OpenBao proxy workload observation %s requires the installed proxy server certificate" $role) -}}
      {{- end -}}

    {{- end -}}
  {{- end -}}
  {{- $mode := $observation.mode -}}
  {{- $material := include "iori.privateAdapterMaterial" $observation | fromJson -}}
  {{- $sources := include "iori.privateAdapterSources" (dict "profile" $observation "material" $material) | fromJsonArray -}}
  {{- $volumes = append $volumes (dict "name" $mode "projected" (dict "defaultMode" 288 "sources" $sources)) -}}
  {{- $mounts = append $mounts (dict "name" $mode "mountPath" $observation.mount "readOnly" true) -}}
  {{- $listeners = append $listeners (dict "name" $mode "mode" $mode "configFile" (printf "%s/config.json" $observation.mount)) }}
---
{{ include "iori.privateAdapterMaterialResource" (dict "material" $material "namespace" $namespace) }}
  {{- range $observation.services }}
    {{- $ports = append $ports (dict "name" .portName "containerPort" (.port | int) "protocol" "TCP") }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ .name }}
  namespace: {{ $namespace | quote }}
spec:
  type: ClusterIP
  selector: {{ include "iori.workloadStatusLabels" $ | fromJson | toYaml | nindent 4 }}
  ports:
    - {name: https, port: 443, targetPort: {{ .portName }}, protocol: TCP}
  {{- end }}
{{- end -}}
{{- $openBaoAgent := $vaultRoute.openBaoAgent -}}
{{- if $openBaoAgent -}}
  {{- $mounts = append $mounts $openBaoAgent.mount -}}
  {{- $volumes = concat $volumes $openBaoAgent.volumes }}
---
{{ $openBaoAgent.configMap | toYaml }}
{{- end -}}
{{- $config := dict "version" 1 "listeners" $listeners | toJson -}}
{{- $configName := printf "%s-config-%s" $name ($config | sha256sum | trunc 16) -}}
{{- $volumes = append $volumes (dict "name" "proxy-config" "configMap" (dict "name" $configName)) -}}
{{- $localWAL := and $wal $wal.config.localController -}}
{{- $localWorkload := and $fence $fence.config.controllerObservations.localController -}}
{{- $walDatabaseClients := and $localWAL (include "iori.singleReleaseKindDatabase" .) -}}
{{- if $localWorkload -}}
  {{- $fenceConfig := $fence.config -}}
  {{- $workload := dict "version" 1 "installationId" $fenceConfig.installationId "targetId" $fenceConfig.targetId
      "controllerId" $fenceConfig.fence.controllerId "systemAccountId" $fenceConfig.fence.install.systemAccountId
      "clusterId" $fenceConfig.fence.install.clusterId "nodeName" $wal.node
      "guard" (not (empty $guard)) "collection" (not (empty $observation)) -}}
  {{- if $delivery -}}
    {{- $_ := set $workload "tokenReview" (dict "issuer" $delivery.config.tokenReview.issuer
        "subjectTokenAudience" $delivery.config.nativeObservation.subjectTokenAudience "kanameIssuer" $delivery.config.kanameIssuer) -}}
  {{- end -}}
  {{- $_ := set $wal "workloadObservations" $workload -}}
  {{- $_ := set $wal.genesis "localWorkload" true -}}
{{- end -}}
{{- if $wal -}}
  {{- $genesis := $wal.genesis | toJson -}}
  {{- $genesisName := printf "iori-wal-genesis-config-%s" ($genesis | sha256sum | trunc 16) -}}
  {{- if $localWAL -}}
    {{- $genesisSource := dict "configMap" (dict "name" $genesisName "items" (list (dict "key" "config.json" "path" "config.json"))) -}}
    {{- $genesisVolume := include "iori.walGenesisVolume" (dict "profile" $wal "configuration" $genesisSource) | fromJson -}}
    {{- $observerName := include "iori.localWALObserverConfigName" $wal -}}
    {{- $observerVolume := include "iori.localWALObserverVolume" (dict "profile" $wal "configName" $observerName) | fromJson -}}
    {{- $volumes = concat $volumes (list $genesisVolume $observerVolume) (include "iori.localWALControlVolume" . | fromYamlArray) -}}
    {{- $mounts = append $mounts (dict "name" "wal-control" "mountPath" "/run/iori/wal-control") }}
---
{{ include "iori.localWALObserverConfig" $wal }}
  {{- end }}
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
    {{- if $fence }}
    - from: {{ $fence.ingressPeers | toYaml | nindent 8 }}
      ports: [{protocol: TCP, port: workload-fence}]
    {{- end }}
    {{- if $guard }}
    - from:
        - podSelector:
            matchLabels: {{ ($deliveryLabels | default $guardLabels) | toYaml | nindent 14 }}
      ports: [{protocol: TCP, port: workload-guard}]
    {{- end }}
    {{- if $database }}
    - from:
        - podSelector:
            matchLabels: {app.kubernetes.io/name: iori-api, app.kubernetes.io/instance: iori-api}
        - podSelector:
            matchLabels: {app.kubernetes.io/name: iori-controller, app.kubernetes.io/instance: iori-controller}
        - podSelector:
            matchLabels: {{ $guardLabels | toYaml | nindent 14 }}
      ports: [{protocol: TCP, port: db-metadata}]
    {{- end }}
    {{- if $databaseV2 }}
    {{- include "iori.databaseOpenBaoV2NetworkRule" (dict "direction" "from" "namespace" "prt-iori" "peer" "iori-controller" "port" $databaseV2Port) | nindent 4 }}
    {{- end }}
    {{- if $delivery }}
    - from:
        - namespaceSelector: {}
          podSelector:
            matchExpressions:
              - {key: iori.pro-robotech.io/environment-id, operator: Exists}
      ports: [{protocol: TCP, port: workload-https}]
    {{- end }}
    {{- if $observation }}
    - from:
        - podSelector:
            matchLabels: {app.kubernetes.io/name: iori-controller, app.kubernetes.io/instance: iori-controller}
      ports: [{protocol: TCP, port: workload-sample}]
    - from:
        - podSelector:
            matchLabels: {app.kubernetes.io/name: iori-controller, app.kubernetes.io/instance: iori-controller}
        - podSelector:
            matchLabels: {app.kubernetes.io/name: iori-api, app.kubernetes.io/instance: iori-api}
      ports: [{protocol: TCP, port: workload-status}]
    {{- end }}
  egress:
    {{- $egress | uniq | toYaml | nindent 4 }}
    {{- if dig "config" "nativeJobMigration" (dict) $delivery }}
    {{- include "iori.databaseOpenBaoV2NetworkRule" (dict "direction" "to" "namespace" "prt-openbao" "peer" "openbao-platform-controller" "port" (include "iori.cnpgMigrationStagePort" .)) | nindent 4 }}
    {{- end }}
    {{- if and (or $ingressPorts $fence) (not $proof) }}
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
      labels: {{ merge (deepCopy $labels) $proofLabels $vaultRouteLabels $fenceLabels $guardLabels $deliveryLabels | toYaml | nindent 8 }}
        app.kubernetes.io/version: {{ $revision | quote }}
    spec:
      {{- with (include "iori.kindServiceDNS" .) }}{{ . | nindent 6 }}{{- end }}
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
      {{- if or $openBaoAgent $databaseV2Agent }}
      initContainers:
        {{- if $openBaoAgent }}
        {{- list $openBaoAgent.container | toYaml | nindent 8 }}
        {{- end }}
        {{- if $databaseV2Agent }}
        {{- list $databaseV2Agent.container | toYaml | nindent 8 }}
        {{- end }}
      {{- end }}
      containers:
        - name: {{ $name }}
          image: {{ $image | quote }}
          imagePullPolicy: IfNotPresent
          args: [proxy, --config, /var/run/iori/proxy/config.json]
          {{- if (.Values.kindApplication | default dict).enabled }}
          env:
            - {name: IORI_WORKLOAD_GUARD_TIMING, value: "1"}
            {{- if $database }}
            - name: IORI_PROXY_POD_NAME
              valueFrom: {fieldRef: {fieldPath: metadata.name}}
            - name: IORI_PROXY_POD_UID
              valueFrom: {fieldRef: {fieldPath: metadata.uid}}
            {{- end }}
            {{- if $databaseV2 }}
            {{- include "iori.databaseOpenBaoV2AuthorityEnv" (dict "root" . "purpose" "values") | nindent 12 }}
            {{- end }}
          {{- end }}
          ports: {{ $ports | toYaml | nindent 12 }}
          startupProbe:
            tcpSocket: {port: {{ $readyPort }}}
            periodSeconds: 2
            failureThreshold: {{ if $wal }}180{{ else }}30{{ end }}
          readinessProbe:
            tcpSocket: {port: {{ $readyPort }}}
            periodSeconds: 5
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            {{- if (.Values.kindApplication | default dict).enabled }}
            requests: {cpu: 250m, memory: 128Mi}
            limits: {cpu: "2", memory: 256Mi}
            {{- else }}
            requests: {cpu: 60m, memory: 64Mi}
            limits: {cpu: 500m, memory: 256Mi}
            {{- end }}
          volumeMounts: {{ $mounts | toYaml | nindent 12 }}
            {{- if include "iori.useProjectedPins" . }}
            {{- include "iori.projectedPinMount" . | nindent 12 }}
            {{- end }}
        {{- if $localWAL }}
        {{- include "iori.localWALControllerContainer" (dict "profile" $wal "databaseClients" $walDatabaseClients) | nindent 8 }}
        {{- end }}
      volumes:
        {{- if include "iori.useProjectedPins" . }}
        {{- include "iori.projectedPinVolume" . | nindent 8 }}
        {{- end }}
        {{- if $walDatabaseClients }}
        {{- include "iori.databaseClientsVolume" . | nindent 8 }}
        {{- end }}
        {{- $volumes | toYaml | nindent 8 }}
{{- if $route }}
---
{{ include "iori.routeReferenceRBAC" (dict "profile" $route "serviceAccount" $name) }}
{{- end -}}
{{- if $localWorkload }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {{ $fence.name }}
rules:
  - apiGroups: [""]
    resources: {{ ternary "[namespaces, serviceaccounts, pods, configmaps]" "[namespaces, serviceaccounts]" (not (empty $guard)) }}
    verbs: [get]
  - apiGroups: [apps]
    resources: {{ ternary "[deployments, replicasets]" "[deployments]" (not (empty $guard)) }}
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: {{ $fence.name }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: {{ $fence.name }}}
subjects:
  - {kind: ServiceAccount, name: {{ $name }}, namespace: {{ $namespace }}}
{{- end -}}
{{- if and $observation $localWorkload }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: iori-workload-observer
rules:
  - {apiGroups: [""], resources: [nodes], verbs: [get]}
  - {apiGroups: [""], resources: [pods], verbs: [list, watch]}
  - {apiGroups: [apps], resources: [replicasets], verbs: [list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: iori-workload-observer
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: iori-workload-observer}
subjects:
  - {kind: ServiceAccount, name: {{ $name }}, namespace: {{ $namespace }}}
{{- end }}
{{- if $delivery }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: iori-workload-delivery-token-review
rules:
  - apiGroups: [authentication.k8s.io]
    resources: [tokenreviews]
    verbs: [create]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: iori-workload-delivery-token-review
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: iori-workload-delivery-token-review}
subjects:
  - {kind: ServiceAccount, name: {{ $name }}, namespace: {{ $namespace }}}
{{- end -}}
{{- end -}}
