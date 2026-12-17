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
      token_path = "/var/run/iori/bao-agent-auth/token"
    }
  }
}

api_proxy {
  use_auto_auth_token = "force"
}

listener "unix" {
  address = "/var/run/iori/bao-agent/oauth-enrollment.sock"
  socket_mode = "0600"
  socket_user = "65532"
  socket_group = "65532"
  tls_disable = true
  require_request_header = true
}
{{- end -}}

{{- define "iori.apiBaoOAuthResources" -}}
{{- $root := .root -}}
{{- $profiles := .profiles -}}
{{- $namespace := $root.Release.Namespace -}}
{{- $account := "iori-oauth-initializer" -}}
{{- $labels := dict "app.kubernetes.io/name" $account -}}
{{- $configData := dict "agent.hcl" (include "iori.apiBaoOAuthAgentHCL" .) "ca.crt" (include "iori.openBaoAgentCA" $root) -}}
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
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ $account }}
  namespace: {{ $namespace }}
spec:
  podSelector:
    matchLabels: {{ $labels | toYaml | nindent 6 }}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: {{ $egress | toYaml | nindent 4 }}
{{- range $purpose := $profiles.modes }}
{{- $profile := get $profiles $purpose }}
{{- $init := get $.init $profile.name }}
{{- $config := $init.config | mustFromJson }}
{{- $receipt := include "iori.apiBaoOAuthReceipt" (dict "root" $root "profile" $profile "config" $config) | fromJson }}
{{- if $receipt.immutable }}
  {{- $_ := set $config.openBao "mode" "verify" }}
{{- end }}
{{- $json := $config | mustToJson }}
{{- $enrollmentConfig := printf "%s-config-%s" $profile.name ($json | sha256sum | trunc 12) }}
---
{{ $receipt | toYaml }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ $enrollmentConfig }}
  namespace: {{ $namespace }}
immutable: true
data:
  enrollment.json: {{ $json | quote }}
---
apiVersion: batch/v1
kind: Job
metadata:
  name: {{ $profile.name }}
  namespace: {{ $namespace }}
  labels: {{ $labels | toYaml | nindent 4 }}
spec:
  {{- /* Dependent Jobs spend part of their deadline waiting for the primary
         receipt. Reserve another 90 s for enrollment within Helm's 12 min. */}}
  activeDeadlineSeconds: {{ ternary 600 690 (eq $purpose "primary") }}
  backoffLimit: 2
  template:
    metadata:
      labels: {{ $labels | toYaml | nindent 8 }}
    spec:
      serviceAccountName: {{ $account }}
      automountServiceAccountToken: false
      enableServiceLinks: false
      restartPolicy: Never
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
      {{- with $root.Values.api.imagePullSecrets }}
      imagePullSecrets: {{ toYaml . | nindent 8 }}
      {{- end }}
      initContainers:
        - name: wait-for-consumer
          image: {{ $profile.enrollment.image | quote }}
          imagePullPolicy: IfNotPresent
          args: [wait-platform-key-consumer, {{ $namespace | quote }}]
          securityContext: {{ $security | toYaml | nindent 12 }}
          resources:
            requests: {cpu: 25m, memory: 32Mi}
            limits: {cpu: 250m, memory: 128Mi}
          volumeMounts:
            - {name: kube-api, mountPath: /var/run/iori/kind-identity/kubernetes, readOnly: true}
        - name: openbao-agent
          image: ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b
          imagePullPolicy: IfNotPresent
          command: [/usr/bin/bao]
          args: [agent, -config=/etc/iori/bao-agent/agent.hcl]
          restartPolicy: Always
          securityContext: {{ $security | toYaml | nindent 12 }}
          resources:
            requests: {cpu: 25m, memory: 32Mi}
            limits: {cpu: 250m, memory: 128Mi}
          volumeMounts:
            - {name: agent-config, mountPath: /etc/iori/bao-agent, readOnly: true}
            - {name: agent-auth, mountPath: /var/run/iori/bao-agent-auth, readOnly: true}
            - {name: agent-socket, mountPath: /var/run/iori/bao-agent}
      containers:
        - name: enroll
          image: {{ $profile.enrollment.image | quote }}
          imagePullPolicy: IfNotPresent
          args: [portal-enroll, --config, {{ printf "%s/enrollment.json" $init.mount | quote }}]
          securityContext: {{ $security | toYaml | nindent 12 }}
          resources:
            requests: {cpu: 50m, memory: 32Mi}
            limits: {cpu: 300m, memory: 96Mi}
          volumeMounts:
            - {name: enrollment, mountPath: {{ $init.mount | quote }}, readOnly: true}
            - {name: kube-api, mountPath: {{ $init.tokenMount | quote }}, readOnly: true}
            - {name: agent-socket, mountPath: /var/run/iori/bao-agent, readOnly: true}
      volumes:
        - name: enrollment
          projected:
            defaultMode: 288
            sources:
              - configMap:
                  name: {{ $enrollmentConfig }}
                  items: [{key: enrollment.json, path: enrollment.json}]
              {{- if not $receipt.immutable }}
              - configMap:
                  name: bao-certificates-trust
                  items: [{key: kaname-server.ca.crt, path: kaname-ca.pem}]
              - secret:
                  name: {{ include "iori.baoCertificateSecret" "iori-oauth-mint" }}
                  items: [{key: tls.crt, path: mint.crt}, {key: tls.key, path: mint.key}]
              - secret:
                  name: {{ include "iori.baoCertificateSecret" "kaname-internal" }}
                  items: [{key: tls.crt, path: edge.crt}, {key: tls.key, path: edge.key}]
              {{- if ne $purpose "primary" }}
              {{- /* Let one Job provision the shared Kaname bootstrap identity on a cold
                     installation. Only the sealed primary receipt contains binding.
                     This public field gates scheduling, never authorization. */}}
              - configMap:
                  name: {{ $profiles.primary.receiptName }}
                  optional: false
                  items: [{key: binding, path: primary.ready}]
              {{- end }}
              {{- end }}
        - name: agent-config
          configMap:
            name: {{ $agentConfig }}
        - name: agent-socket
          emptyDir: {medium: Memory, sizeLimit: 1Mi}
        - name: agent-auth
          projected:
            defaultMode: 288
            sources:
              - serviceAccountToken: {audience: "iori://kind/iori-oauth-initializer", expirationSeconds: 600, path: token}
        - name: kube-api
          projected:
            defaultMode: 288
            sources:
              - configMap:
                  name: kube-root-ca.crt
                  items: [{key: ca.crt, path: ca.crt}]
              - serviceAccountToken: {expirationSeconds: 600, path: token}
{{- end }}
{{ printf "\n---\n" -}}
{{- end -}}
