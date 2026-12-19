{{- define "iori.apiBaoOAuthReceipt" -}}
{{- $root := .root -}}
{{- $namespace := $root.Release.Namespace -}}
{{- $release := $root.Release.Name -}}
{{- $name := .profile.receiptName -}}
{{- $config := .config -}}
{{- $annotations := dict "meta.helm.sh/release-name" $release "meta.helm.sh/release-namespace" $namespace
      "helm.sh/resource-policy" "keep" "iori.pro-robotech.io/portal-client-name" $config.clientName
      "iori.pro-robotech.io/kaname-issuer" $config.issuer "iori.pro-robotech.io/kaname-audience" $config.audience
      "iori.pro-robotech.io/portal-oauth-callback" (printf "%s/cli/v1/oauth/callback" $config.portalOrigin)
      "iori.pro-robotech.io/portal-enrollment-purpose" $config.openBao.purpose -}}
{{- $labels := dict "app.kubernetes.io/managed-by" "Helm" "iori.pro-robotech.io/installation-id" $config.installationId -}}
{{- $metadata := dict "name" $name "namespace" $namespace "annotations" $annotations "labels" $labels -}}
{{- $receipt := dict "apiVersion" "v1" "kind" "ConfigMap" "metadata" $metadata -}}
{{- $current := lookup "v1" "ConfigMap" $namespace $name -}}
{{- if $current -}}
  {{- $m := $current.metadata | default dict -}}
  {{- $data := $current.data | default dict -}}
  {{- if not (and (eq $current.apiVersion "v1") (eq $current.kind "ConfigMap") (eq $m.name $name) (eq $m.namespace $namespace)
                  $m.uid $m.resourceVersion (not $m.deletionTimestamp) (empty $m.ownerReferences) (empty $current.binaryData)) -}}
    {{- fail (printf "ConfigMap %s is not the pinned portal OAuth receipt" $name) -}}
  {{- end -}}
  {{- range $key, $value := $annotations -}}
    {{- if ne (get ($m.annotations | default dict) $key) $value -}}
      {{- fail (printf "ConfigMap %s has a different portal OAuth enrollment scope" $name) -}}
    {{- end -}}
  {{- end -}}
  {{- range $key, $value := $labels -}}
    {{- if ne (get ($m.labels | default dict) $key) $value -}}
      {{- fail (printf "ConfigMap %s has a different portal OAuth enrollment owner" $name) -}}
    {{- end -}}
  {{- end -}}
  {{- $attempt := get $data "attempt" -}}
  {{- if $current.immutable -}}
    {{- $scope := list "iori.portal-oauth.v2" $config.installationId $namespace $release $name $m.uid
        $config.openBao.purpose $config.clientName $config.issuer $config.audience (get $annotations "iori.pro-robotech.io/portal-oauth-callback") -}}
    {{- if not (and (eq (len $data) 4) (regexMatch `^[0-9a-f]{32}$` $attempt)
                     (eq (get $data "binding") (toJson $scope | sha256sum))
                     (regexMatch `^ic-[0-9abcdefghjkmnpqrstvwxyz]{17}$` (get $data "resource-id"))
                     (regexMatch `^oic-[0-9abcdefghjkmnpqrstvwxyz]{17}$` (get $data "client-id"))) -}}
      {{- fail (printf "ConfigMap %s has an invalid immutable portal OAuth receipt" $name) -}}
    {{- end -}}
    {{- $_ := set $receipt "immutable" true -}}
  {{- else if and $data (not (and (eq (len $data) 1) (regexMatch `^[0-9a-f]{32}$` $attempt))) -}}
    {{- fail (printf "ConfigMap %s has an invalid portal OAuth enrollment attempt" $name) -}}
  {{- end -}}
  {{- if $data -}}{{- $_ := set $receipt "data" $data -}}{{- end -}}
{{- end -}}
{{- $receipt | toJson -}}
{{- end -}}

{{- define "iori.apiBaoOAuthAgentHCL" -}}
log_level = "warn"

vault {
  address = "https://openbao.prt-openbao.svc.cluster.local:8200"
  ca_cert = "/etc/iori/bao-agent/ca.crt"
  retry {
    num_retries = -1
  }
}

auto_auth {
  method "kubernetes" {
    mount_path = "auth/k8s-kind"
    config = {
      role = "iori-oauth-initializer"
      token_path = "/run/iori/bao-agent-auth/token"
    }
  }
}

api_proxy {
  use_auto_auth_token = "force"
}

listener "unix" {
  address = "/run/iori/bao-agent/oauth-enrollment.sock"
  socket_mode = "0600"
  socket_user = "65532"
  socket_group = "65532"
  tls_disable = true
  require_request_header = true
}
{{- end -}}

{{- define "iori.projectGrantAccounts" -}}
{{- $api := mustFromJson (get .Values.api.materialFiles "config.json") -}}
{{- $controller := dig "platform" "placement" "initialWorkload" "controllerId" "" $api -}}
{{- $reader := "svadb6b252c4ed0dc58f" -}}
{{- if not (and (regexMatch `^sva[0-9a-hjkmnp-tv-z]{17}$` $controller) (ne $controller $reader)) -}}
  {{- fail "project grants require the installed controller's distinct Kaname ServiceAccount ID" -}}
{{- end -}}
{{- dict "readerId" $reader "controllerId" $controller | mustToJson -}}
{{- end -}}

{{- define "iori.apiBaoOAuthResources" -}}
{{- $root := .root -}}
{{- $profiles := .profiles -}}
{{- $namespace := $root.Release.Namespace -}}
{{- $account := "kacho-iori-gateway" -}}
{{- $_ := include "iori.openBaoAgentCA" $root -}}
{{- $configData := dict "agent.hcl" (include "iori.apiBaoOAuthAgentHCL" .) -}}
{{- $agentConfig := printf "%s-agent-%s" $account (toJson $configData | sha256sum | trunc 12) -}}
{{- $names := list -}}
{{- $enrollmentEgress := (get .init $profiles.primary.name).egress -}}
{{- range $purpose := $profiles.modes -}}
  {{- $profile := get $profiles $purpose -}}
  {{- $names = append $names $profile.receiptName -}}
  {{- if not (deepEqual (get $.init $profile.name).egress $enrollmentEgress) -}}
    {{- fail "the OpenBao CLI login profiles must use the same Kubernetes API coordinates" -}}
  {{- end -}}
{{- end -}}
{{- $openBao := dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" "prt-openbao"))
      "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "openbao" "app.kubernetes.io/instance" "openbao" "component" "server")) -}}
{{- $dns := dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" "kube-system"))
      "podSelector" (dict "matchLabels" (dict "k8s-app" "kube-dns")) -}}
{{- $egress := concat $enrollmentEgress (list
      (dict "to" (list $openBao) "ports" (list (dict "protocol" "TCP" "port" 8200)))
      (dict "to" (list $dns) "ports" (list (dict "protocol" "UDP" "port" 53) (dict "protocol" "TCP" "port" 53)))) -}}
{{- $security := dict "allowPrivilegeEscalation" false "readOnlyRootFilesystem" true "capabilities" (dict "drop" (list "ALL")) -}}
{{ printf "\n---\n" -}}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {{ $account }}
  namespace: {{ $namespace }}
automountServiceAccountToken: false
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ $agentConfig }}
  namespace: {{ $namespace }}
immutable: true
data: {{ $configData | toYaml | nindent 2 }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: {{ $account }}
  namespace: {{ $namespace }}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: {{ $names | toJson }}
    verbs: [get, update]
  - apiGroups: [apps]
    resources: [deployments]
    resourceNames: [iori-api]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: {{ $account }}
  namespace: {{ $namespace }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: {{ $account }}}
subjects:
  - {kind: ServiceAccount, name: {{ $account }}, namespace: {{ $namespace }}}
{{- $gateway := "iori-gateway" -}}
{{- $tags := dict "app.kubernetes.io/name" $gateway "app.kubernetes.io/instance" $gateway -}}
{{- $adapter := $profiles.primary.enrollment.image -}}
{{- $primaryInit := get .init $profiles.primary.name -}}
{{- $settings := dict -}}
{{- $install := false -}}
{{- range $purpose := $profiles.modes }}
{{- $profile := get $profiles $purpose }}
{{- $init := get $.init $profile.name }}
{{- if ne $adapter $profile.enrollment.image }}
  {{- fail "all OAuth profiles must use the same pinned gateway adapter" }}
{{- end }}
{{- $config := $init.config | mustFromJson }}
{{- $receipt := include "iori.apiBaoOAuthReceipt" (dict "root" $root "profile" $profile "config" $config) | fromJson }}
{{- if $receipt.immutable }}
  {{- $_ := set $config.openBao "mode" "verify" }}
{{- else }}
  {{- $install = true }}
{{- end }}
{{- $_ := set $settings (printf "%s.json" $purpose) ($config | mustToJson) }}
---
{{ $receipt | toYaml }}
{{- end }}
{{- $settingsName := printf "%s-oauth-%s" $gateway (toJson $settings | sha256sum | trunc 12) }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ $settingsName }}
  namespace: {{ $namespace }}
immutable: true
data: {{ $settings | toYaml | nindent 2 }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ $gateway }}
  namespace: {{ $namespace }}
spec:
  podSelector:
    matchLabels: {{ $tags | toYaml | nindent 6 }}
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: prt-envoy}
          podSelector:
            matchLabels:
              app.kubernetes.io/name: envoy
              app.kubernetes.io/component: proxy
              app.kubernetes.io/managed-by: envoy-gateway
              gateway.envoyproxy.io/owning-gateway-name: public-gw
              gateway.envoyproxy.io/owning-gateway-namespace: prt-envoy
      ports: [{port: 8443, protocol: TCP}]
  egress:
    {{- $egress | toYaml | nindent 4 }}
    - to:
        - podSelector:
            matchLabels: {app.kubernetes.io/name: iori-api, app.kubernetes.io/instance: iori-api}
      ports: [{port: 8443, protocol: TCP}]
    - to:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: prt-kaname}
          podSelector:
            matchLabels: {app: kaname}
      ports:
        - {port: 9096, protocol: TCP}
        - {port: 9097, protocol: TCP}
        - {port: 9100, protocol: TCP}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ $gateway }}
  namespace: {{ $namespace }}
spec:
  type: ClusterIP
  selector: {{ $tags | toYaml | nindent 4 }}
  ports: [{name: public, port: 443, targetPort: public, protocol: TCP}]
---
{{- /* OrderedReady prevents concurrent minting on the initial cold start.
       The durable receipt and KV CAS still fence every replay. */}}
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: {{ $gateway }}
  namespace: {{ $namespace }}
  labels: {{ $tags | toYaml | nindent 4 }}
spec:
  serviceName: {{ $gateway }}
  replicas: 2
  podManagementPolicy: OrderedReady
  selector:
    matchLabels: {{ $tags | toYaml | nindent 6 }}
  template:
    metadata:
      labels: {{ $tags | toYaml | nindent 8 }}
        app.kubernetes.io/version: {{ $root.Values.api.sourceRevision | quote }}
    spec:
      {{- with (include "iori.kindServiceDNS" $root) }}{{ . | nindent 6 }}{{- end }}
      serviceAccountName: {{ $account }}
      automountServiceAccountToken: false
      enableServiceLinks: false
      terminationGracePeriodSeconds: 30
      nodeSelector: {kubernetes.io/os: linux, kubernetes.io/arch: amd64}
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile: {type: RuntimeDefault}
      {{- with $root.Values.api.imagePullSecrets }}
      imagePullSecrets: {{ toYaml . | nindent 8 }}
      {{- end }}
      initContainers:
        - name: prepare-gateway
          image: {{ $adapter | quote }}
          imagePullPolicy: IfNotPresent
          args: [prepare-gateway, {{ $primaryInit.apiOrigin | quote }}]
          securityContext: {{ $security | toYaml | nindent 12 }}
          resources:
            requests: {cpu: 25m, memory: 32Mi}
            limits: {cpu: 250m, memory: 128Mi}
          volumeMounts:
            - {name: kube-api, mountPath: /var/run/iori/kind-identity/kubernetes, readOnly: true}
            - {name: adapter, mountPath: /var/run/iori/hook}
        - name: gateway-oauth
          image: {{ include "iori.openBaoAgentImage" $root | quote }}
          imagePullPolicy: IfNotPresent
          command: [/run/iori/hook/iori-adapter]
          args: [gateway-oauth]
          securityContext: {{ $security | toYaml | nindent 12 }}
          resources:
            requests: {cpu: 50m, memory: 64Mi}
            limits: {cpu: 500m, memory: 256Mi}
          volumeMounts:
            - {name: adapter, mountPath: /run/iori/hook, readOnly: true}
            - {name: enrollment, mountPath: {{ $primaryInit.mount | quote }}, readOnly: true}
            - {name: kube-api, mountPath: {{ $primaryInit.tokenMount | quote }}, readOnly: true}
            - {name: agent-config, mountPath: /etc/iori/bao-agent, readOnly: true}
            - {name: agent-auth, mountPath: /run/iori/bao-agent-auth, readOnly: true}
            - {name: agent-socket, mountPath: /run/iori/bao-agent}
      containers:
        - name: iori-gateway
          image: {{ $adapter | quote }}
          imagePullPolicy: IfNotPresent
          args: [public-gateway]
          {{- if $root.Values.admin.userScenarios.enabled }}
          {{- $grant := include "iori.projectGrantAccounts" $root | mustFromJson }}
          env:
            - {name: IORI_GATEWAY_READER_ID, value: {{ $grant.readerId | quote }}}
            - {name: IORI_GATEWAY_CONTROLLER_ID, value: {{ $grant.controllerId | quote }}}
          {{- end }}
          ports:
            - {name: public, containerPort: 8443, protocol: TCP}
            - {name: ops, containerPort: 18081, protocol: TCP}
          startupProbe:
            httpGet: {path: /readyz, port: ops}
            periodSeconds: 2
            failureThreshold: 55
          readinessProbe:
            httpGet: {path: /readyz, port: ops}
            periodSeconds: 3
          livenessProbe:
            httpGet: {path: /livez, port: ops}
            periodSeconds: 10
          securityContext: {{ $security | toYaml | nindent 12 }}
          resources:
            requests: {cpu: 50m, memory: 48Mi}
            limits: {cpu: "1", memory: 256Mi}
          volumeMounts:
            - {name: gateway, mountPath: /var/run/iori/gateway, readOnly: true}
      volumes:
        - name: adapter
          emptyDir: {sizeLimit: 128Mi}
        - name: gateway
          projected:
            defaultMode: 0440
            sources:
              {{- include "iori.caIssuerSources" (dict "backend-ca.crt" "backend-servers" "kaname-ca.crt" "kaname-server"
                    "iam-ca.crt" "kaname-internal" "login-ca.crt" "kaname-login-edge") | fromJsonArray | toYaml | nindent 14 }}
              {{- range $peer, $role := dict "server" "iori-gateway-server" "login" "iori-gateway-to-kaname-login-client" "iam" "iori-gateway-to-kaname-client" }}
              - secret:
                  name: {{ include "iori.baoCertificateSecret" $role }}
                  items: [{key: tls.crt, path: {{ $peer }}.crt}, {key: tls.key, path: {{ $peer }}.key}]
              {{- end }}
              {{- /* Kubelet mounts every volume before running init containers.
                     The keys appear after enrollment, before serving traffic. */}}
              {{- range $purpose := list "primary" "registration" }}
              - configMap:
                  name: {{ (get $profiles $purpose).receiptName }}
                  optional: true
                  items: [{key: client-id, path: {{ $purpose }}.id}]
              {{- end }}
        - name: enrollment
          projected:
            defaultMode: 0440
            sources:
              - configMap:
                  name: {{ $settingsName }}
              {{- if $install }}
              {{- include "iori.caIssuerSources" (dict "kaname-ca.pem" "kaname-server") | fromJsonArray | toYaml | nindent 14 }}
              - secret:
                  name: {{ include "iori.baoCertificateSecret" "iori-oauth-mint" }}
                  items: [{key: tls.crt, path: mint.crt}, {key: tls.key, path: mint.key}]
              - secret:
                  name: {{ include "iori.baoCertificateSecret" "kaname-internal" }}
                  items: [{key: tls.crt, path: edge.crt}, {key: tls.key, path: edge.key}]
              {{- end }}
        - name: agent-config
          projected:
            sources:
              - configMap:
                  name: {{ $agentConfig }}
                  items: [{key: agent.hcl, path: agent.hcl}]
              {{- include "iori.caIssuerSources" (dict "ca.crt" "openbao-server") | fromJsonArray | toYaml | nindent 14 }}
        - name: agent-socket
          emptyDir: {medium: Memory, sizeLimit: 1Mi}
        - name: agent-auth
          projected:
            defaultMode: 0440
            sources:
              - serviceAccountToken: {audience: "iori://kind/iori-oauth-initializer", expirationSeconds: 600, path: token}
        - name: kube-api
          projected:
            defaultMode: 0440
            sources:
              - configMap:
                  name: kube-root-ca.crt
                  items: [{key: ca.crt, path: ca.crt}]
              - serviceAccountToken: {expirationSeconds: 600, path: token}
{{ printf "\n---\n" -}}
{{- end -}}
