{{- define "iori.privateAdapter" -}}
{{- $labels := dict "app.kubernetes.io/name" .name "app.kubernetes.io/instance" .name -}}
{{- $files := merge (dict "config.json" (.config | toJson)) .files -}}
{{- $secretDigest := $files | toJson | sha256sum -}}
{{- if .binaryFiles -}}
  {{- $secretDigest = list $files .binaryFiles | toJson | sha256sum -}}
{{- end -}}
{{- $secret := printf "%s-material-%s" .name ($secretDigest | trunc 16) -}}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {{ .name }}
  namespace: {{ .namespace | quote }}
automountServiceAccountToken: false
---
apiVersion: v1
kind: Secret
metadata:
  name: {{ $secret }}
  namespace: {{ .namespace | quote }}
type: Opaque
immutable: true
data:
  {{- range $key, $value := $files }}
  {{ $key }}: {{ $value | b64enc | quote }}
  {{- end }}
  {{- range $key, $value := .binaryFiles }}
  {{ $key }}: {{ $value | quote }}
  {{- end }}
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
              - secret:
                  name: {{ $secret }}
              {{- with .projectedSources }}
              {{- toYaml . | nindent 14 }}
              {{- end }}
              {{- if .kubernetesToken }}
              - serviceAccountToken: {expirationSeconds: 600, path: kube-token}
              - configMap:
                  name: kube-root-ca.crt
                  items: [{key: ca.crt, path: kube-ca.crt}]
              {{- end }}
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
