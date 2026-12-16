{{- define "iori.portalEnrollmentAudience" -}}
{{- $namespace := .namespace -}}
{{- $config := lookup "v1" "ConfigMap" $namespace "kaname-config" -}}
{{- range list (dict "object" .deployment "kind" "Deployment" "name" "kaname" "version" "apps/v1")
              (dict "object" $config "kind" "ConfigMap" "name" "kaname-config" "version" "v1") -}}
  {{- $meta := .object.metadata | default dict -}}
  {{- $annotations := $meta.annotations | default dict -}}
  {{- $labels := $meta.labels | default dict -}}
  {{- if not (and .object (eq .object.apiVersion .version) (eq .object.kind .kind)
                  (eq $meta.name .name) (eq $meta.namespace $namespace) (not $meta.deletionTimestamp)
                  (eq (get $annotations "meta.helm.sh/release-name") "kaname")
                  (eq (get $annotations "meta.helm.sh/release-namespace") $namespace)
                  (eq (get $labels "app.kubernetes.io/managed-by") "Helm")) -}}
    {{- fail "explicit portal audience selection requires the active Helm-owned Kaname Deployment and ConfigMap" -}}
  {{- end -}}
{{- end -}}
{{- $pod := .deployment.spec.template.spec -}}
{{- $configPath := "/etc/kaname/config.yaml" -}}
{{- $runtimePaths := list -}}
{{- $mounts := list -}}
{{- $containerCount := 0 -}}
{{- range $container := $pod.containers -}}
  {{- if eq $container.name "kaname" -}}
    {{- $containerCount = add1 $containerCount -}}
    {{- if $container.envFrom -}}
      {{- fail "explicit portal audience selection requires Kaname configuration without envFrom overrides" -}}
    {{- end -}}
    {{- range $env := $container.env -}}
      {{- if eq $env.name "KANAME_CONFIG_PATH" -}}
        {{- $runtimePaths = append $runtimePaths $env.value -}}
      {{- else if eq $env.name "KANAME_AUTHN__INTERACTIVE_CLIENT__ALLOWED_AUDIENCES" -}}
        {{- fail "explicit portal audience selection requires Kaname's allowlist from config.yaml" -}}
      {{- end -}}
    {{- end -}}
    {{- range $mount := $container.volumeMounts -}}
      {{- $path := clean $mount.mountPath -}}
      {{- if or (eq $path $configPath) (hasPrefix (printf "%s/" $path) $configPath) -}}
        {{- $mounts = append $mounts $mount -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $volume := dict -}}
{{- range $entry := $pod.volumes -}}
  {{- if eq $entry.name "config" -}}
    {{- $volume = $entry.configMap | default dict -}}
  {{- end -}}
{{- end -}}
{{- $mount := first $mounts | default dict -}}
{{- if not (and (eq $containerCount 1) (deepEqual $runtimePaths (list $configPath))
                (eq (len $mounts) 1) (eq $mount.name "config") (eq $mount.mountPath "/etc/kaname")
                $mount.readOnly (not $mount.subPath) (not $mount.subPathExpr)
                (eq $volume.name "kaname-config") (not $volume.optional) (not $volume.items)) -}}
  {{- fail "explicit portal audience selection requires the ready Kaname container to mount kaname-config at its config.yaml path" -}}
{{- end -}}
{{- $source := get ($config.data | default dict) "config.yaml" -}}
{{- if not (and (kindIs "string" $source) $source) -}}
  {{- fail "explicit portal audience selection requires Kaname config.yaml" -}}
{{- end -}}
{{- $authn := get (fromYaml $source) "authn" -}}
{{- if not (kindIs "map" $authn) -}}
  {{- fail "explicit portal audience selection requires a valid authn section in Kaname config.yaml" -}}
{{- end -}}
{{- $interactive := get $authn "interactive-client" -}}
{{- if not (kindIs "map" $interactive) -}}
  {{- fail "explicit portal audience selection requires Kaname authn.interactive-client.allowed-audiences" -}}
{{- end -}}
{{- $allowlist := get $interactive "allowed-audiences" -}}
{{- if not (and (kindIs "slice" $allowlist) $allowlist) -}}
  {{- fail "explicit portal audience selection requires a nonempty Kaname allowed-audiences list" -}}
{{- end -}}
{{- $audiences := dict -}}
{{- range $audience := $allowlist -}}
  {{- if not (and (kindIs "string" $audience) $audience (not (regexMatch `[\p{Z}\p{Cc}]` $audience)) (not (hasKey $audiences $audience))) -}}
    {{- fail "Kaname allowed-audiences must contain unique audiences without whitespace or control characters" -}}
  {{- end -}}
  {{- $_ := set $audiences $audience true -}}
{{- end -}}
{{- if not (hasKey $audiences .audience) -}}
  {{- fail "requested portal audience is absent from Kaname authn.interactive-client.allowed-audiences" -}}
{{- end -}}
{{- end -}}

{{- define "iori.portalEnrollment" -}}
{{- $root := .root -}}
{{- $portal := .profile | default $root.Values.portal -}}
{{- $input := $portal.enrollment -}}
{{- $purpose := .purpose | default "" -}}
{{- $openBao := ne $purpose "" -}}
{{- $dnsLabel := `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` -}}
{{- if not (kindIs "map" $input) -}}
  {{- fail "portal.enrollment must be an object" -}}
{{- end -}}
{{- $options := list "image" "clientName" "kanameNamespace" "kanameTrustDomain" "bootstrapAudience" "kubernetes" -}}
{{- if not $openBao -}}{{- $options = append $options "materialFiles" -}}{{- end -}}
{{- range $key := keys $input -}}
  {{- if not (has $key $options) -}}
    {{- fail "portal.enrollment has an unsupported option" -}}
  {{- end -}}
{{- end -}}
{{- if not (and (kindIs "string" $input.image) (regexMatch `^[^@[:space:]]+@sha256:[a-f0-9]{64}$` $input.image)) -}}
  {{- fail "portal.enrollment.image must pin iori-adapter by SHA-256 digest" -}}
{{- end -}}
{{- $destination := .secretName -}}
{{- if $openBao -}}{{- $destination = $portal.receiptName -}}{{- end -}}
{{- range $value := list $root.Values.installationId $input.clientName $input.kanameNamespace $destination -}}
  {{- if not (and (kindIs "string" $value) (regexMatch $dnsLabel $value)) -}}
    {{- fail "portal enrollment requires DNS labels for the installation, client, Kaname namespace and receipt destination" -}}
  {{- end -}}
{{- end -}}
{{- if not (and (kindIs "string" $input.kanameTrustDomain) (regexMatch `^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$` $input.kanameTrustDomain)
                (kindIs "string" $input.bootstrapAudience) (regexMatch `^[!-~]{1,512}$` $input.bootstrapAudience)
                (kindIs "map" $input.kubernetes)) -}}
  {{- fail "portal.enrollment requires the Kaname trust domain, bootstrap audience, and Kubernetes API coordinates" -}}
{{- end -}}
{{- $api := include "iori.kubernetesAPI" $input.kubernetes | fromJson -}}
{{- if $openBao -}}
  {{- if not (and (has $purpose (list "primary" "registration" "vault"))
                   (eq $input.kanameNamespace "prt-kaname") (eq $input.kanameTrustDomain "kaname.local")) -}}
    {{- fail "OpenBao portal enrollment requires a supported purpose and the Kind Kaname trust domain" -}}
  {{- end -}}
{{- else -}}
{{- $files := list "kaname-ca.pem" "mint.crt" "mint.key" "edge.crt" "edge.key" -}}
{{- if not (and (kindIs "map" $input.materialFiles) (eq (len $input.materialFiles) (len $files))) -}}
  {{- fail "portal.enrollment.materialFiles must contain the five dedicated TLS files" -}}
{{- end -}}
{{- range $file := $files -}}
  {{- $pem := get $input.materialFiles $file -}}
  {{- if not (and (kindIs "string" $pem) (hasPrefix "-----BEGIN " $pem)) -}}
    {{- fail (printf "portal.enrollment.materialFiles requires PEM material for %s" $file) -}}
  {{- end -}}
{{- end -}}
{{- end -}}
{{- $namespace := $input.kanameNamespace -}}
{{- $audience := $portal.kaname.audience -}}
{{- $selected := $portal.loginOnly | default false -}}
{{- $kaname := lookup "apps/v1" "Deployment" $namespace "kaname" -}}
{{- if and (or $selected .requireInstalled) (not $kaname) -}}
  {{- fail "portal enrollment requires server lookup of the active Kaname Deployment" -}}
{{- end -}}
{{- if $kaname -}}
  {{- if $openBao -}}
    {{- $m := $kaname.metadata | default dict -}}
    {{- if not (and (eq $kaname.apiVersion "apps/v1") (eq $kaname.kind "Deployment")
                     (eq $m.name "kaname") (eq $m.namespace $namespace) $m.uid $m.generation
                     (not $m.deletionTimestamp) (empty $m.ownerReferences)
                     (eq (dig "labels" "app.kubernetes.io/managed-by" "" $m) "Helm")
                     (eq (dig "annotations" "meta.helm.sh/release-name" "" $m) "kaname")
                     (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $m) $namespace)) -}}
      {{- fail "OpenBao portal enrollment requires the active Helm-owned Kaname Deployment" -}}
    {{- end -}}
  {{- end -}}
  {{- $interactive := list -}}
  {{- $bootstrap := list -}}
  {{- range $container := $kaname.spec.template.spec.containers -}}
    {{- if eq $container.name "kaname" -}}
      {{- range $env := $container.env -}}
        {{- if eq $env.name "KANAME_INTERACTIVE_CLIENT_AUDIENCE" -}}
          {{- $interactive = append $interactive $env.value -}}
        {{- else if eq $env.name "KANAME_BOOTSTRAP_TOKEN_AUDIENCE" -}}
          {{- $bootstrap = append $bootstrap $env.value -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $replicas := int $kaname.spec.replicas -}}
  {{- if not (and (or $selected (deepEqual $interactive (list $audience))) (deepEqual $bootstrap (list $input.bootstrapAudience))
                  (eq (int $kaname.status.observedGeneration) (int $kaname.metadata.generation))
                  (gt $replicas 0) (eq (int $kaname.status.replicas) $replicas)
                  (eq (int $kaname.status.updatedReplicas) $replicas) (eq (int $kaname.status.readyReplicas) $replicas)
                  (eq (int $kaname.status.availableReplicas) $replicas)) -}}
    {{- fail "the active Kaname Deployment must be ready and expose the expected audiences for enrollment" -}}
  {{- end -}}
  {{- if $selected -}}
    {{- include "iori.portalEnrollmentAudience" (dict "deployment" $kaname "namespace" $namespace "audience" $audience) -}}
  {{- end -}}
{{- end -}}
{{- $mount := "/var/run/iori/portal-enrollment" -}}
{{- $tokenMount := "/var/run/iori/portal-enrollment-kubernetes" -}}
{{- $receiptMount := .receiptMount | default "/var/run/iori/portal-enrollment-receipt" -}}
{{- $peerURI := printf "spiffe://%s/ns/%s/sa/kaname" $input.kanameTrustDomain $namespace -}}
{{- $internal := printf "kaname-internal.%s.svc.cluster.local:9091" $namespace -}}
{{- $peers := dict -}}
{{- range $peer := list "mint" "edge" -}}
  {{- $tls := dict "certificateFile" (printf "%s/%s.crt" $mount $peer) "keyFile" (printf "%s/%s.key" $mount $peer) "caFile" (printf "%s/kaname-ca.pem" $mount) -}}
  {{- $_ := set $peers $peer (dict "address" $internal "peerUri" $peerURI "tls" $tls) -}}
{{- end -}}
{{- $kubernetes := dict "origin" $api.origin "caFile" (printf "%s/ca.crt" $tokenMount) "tokenFile" (printf "%s/token" $tokenMount)
    "namespace" $root.Release.Namespace "release" $root.Release.Name -}}
{{- $config := dict "version" (ternary 2 1 $openBao) "installationId" $root.Values.installationId "clientName" $input.clientName "portalOrigin" $portal.origin
    "issuer" $portal.kaname.issuer "audience" $audience "bootstrapAudience" $input.bootstrapAudience "selectAudience" $selected
    "identityUrl" (printf "https://kaname.%s.svc.cluster.local:9098/iam/v1/me" $namespace) "identityCaFile" (printf "%s/kaname-ca.pem" $mount)
    "mint" $peers.mint "edge" $peers.edge "kubernetes" $kubernetes -}}
{{- if $openBao -}}
  {{- $_ := set $kubernetes "receipt" $destination -}}
  {{- $_ := set $config "openBao" (dict "purpose" $purpose "mode" "install" "agentSocket" "/var/run/iori/bao-agent/oauth-enrollment.sock") -}}
{{- else -}}
  {{- $_ := set $kubernetes "secret" $destination -}}
  {{- with .projectedID -}}
    {{- $_ := set $config "projectedClientIdFile" . -}}
  {{- end -}}
{{- end -}}
{{- $kanamePeer := dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" $namespace)) "podSelector" (dict "matchLabels" (dict "app" "kaname")) -}}
{{- $kanameEgress := dict "to" (list $kanamePeer) "ports" (list (dict "protocol" "TCP" "port" 9091) (dict "protocol" "TCP" "port" 9098)) -}}
{{- dict "mount" $mount "tokenMount" $tokenMount "receiptMount" $receiptMount "config" ($config | mustToJson)
    "egress" (append $api.egress $kanameEgress) | mustToJson -}}
{{- end -}}
