{{- define "iori.vaultRouteInProxy" -}}
{{- if and (.Values.vaultRoute | default dict).enabled (include "iori.singleReleaseKindDatabase" .) -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.vaultRoutePeerLabels" -}}
{{- if include "iori.vaultRouteInProxy" . -}}
{{- $labels := include "iori.walOwnerLabels" "iori-proxy" | fromJson -}}
{{- $_ := set $labels "iori.pro-robotech.io/vault-route" "true" -}}
{{- $labels | toJson -}}
{{- else -}}
{{- include "iori.walOwnerLabels" "iori-vault-route" -}}
{{- end -}}
{{- end -}}

{{- define "iori.vaultRouteProfile" -}}
{{- $route := .Values.vaultRoute -}}
{{- $name := "iori-vault-route" -}}
{{- $namespace := .Release.Namespace -}}
{{- range .Values.components -}}
  {{- if and (eq .metadata.name $name) (has .kind (list "Deployment" "Service" "ServiceAccount" "NetworkPolicy" "Pod" "Job" "CronJob")) -}}
    {{- fail "native vaultRoute and prepackaged route resources cannot be enabled together" -}}
  {{- end -}}
{{- end -}}
{{- $wal := .Values.walOwner | default dict -}}
{{- if not (and (eq $namespace "prt-iori") .Values.api.enabled .Values.api.database.kindGenesis $wal.enabled
                (hasKey ($wal.allowedCallers | default dict) "vaultRoute")) -}}
{{- fail "vaultRoute requires the native Kind API and a pinned route caller in walOwner.allowedCallers.vaultRoute" -}}
{{- end -}}
{{- $image := required "vaultRoute.image is required" $route.image -}}
{{- $revision := required "vaultRoute.sourceRevision is required" $route.sourceRevision -}}
{{- if not (and (regexMatch `^[^@[:space:]]+@sha256:[a-f0-9]{64}$` $image) (regexMatch `^[a-f0-9]{40}$` $revision)) -}}
{{- fail "vaultRoute requires an OCI digest and full source revision" -}}
{{- end -}}
{{- $cluster := lookup "postgresql.cnpg.io/v1" "Cluster" $namespace .Values.postgresql.name -}}
{{- $intake := dict "name" "iori-vault-route-ledger-init" "key" "attempts.sql" -}}
{{- $dbRefs := dig "spec" "bootstrap" "initdb" "postInitApplicationSQLRefs" "configMapRefs" (list) ($cluster | default dict) -}}
{{- $bao := .Values.api.baoCertificates.enabled -}}
{{- if $bao -}}
  {{- if not (has $intake $dbRefs) -}}{{- fail "vaultRoute requires the installed CNPG attempt ledger" -}}{{- end -}}
{{- else -}}
{{- $connection := lookup "v1" "Secret" $namespace "iori-vault-route-connection" -}}
{{- if not (and (has $intake $dbRefs) $connection $connection.immutable (get ($connection.data | default dict) "dsn")
                (not $connection.metadata.deletionTimestamp)) -}}
{{- fail "vaultRoute requires the CNPG attempt ledger and its dedicated immutable DSN" -}}
{{- end -}}
{{- end -}}
{{- $configText := required "vaultRoute.configurationJSON is required" $route.configurationJSON -}}
{{- $config := mustFromJson $configText -}}
{{- $cliLogin := include "iori.apiCLILogin" . | fromJson -}}
{{- if not (and (kindIs "map" $config) (eq (toString $config.version) "1") (eq $config.installationId .Values.installationId)) -}}
{{- fail "vaultRoute configuration must match this installation and version 1" -}}
{{- end -}}
{{- $mount := "/var/run/iori/vault-route" -}}
{{- $openbao := "https://openbao.prt-openbao.svc.cluster.local:8200" -}}
{{- $kaname := "kaname-internal.prt-kaname.svc.cluster.local" -}}
{{- $projection := "https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443" -}}
{{- $walOrigin := "https://iori-wal-owner.prt-iori.svc.cluster.local:443" -}}
{{- if not (and (eq $config.vault.origin $openbao) $config.vault.openBao
                (eq $config.kaname.iamAddress (printf "%s:9091" $kaname))
                (eq $config.kaname.introspectionUrl (printf "https://%s:9097/internal/tokens/introspect" $kaname))
                (eq $config.kaname.audience $openbao) (eq $config.projection.owner.origin $projection)
                (eq $config.wal.owner.origin $walOrigin) (eq $config.wal.profile "kind-single-node")) -}}
{{- fail "vaultRoute must pin the installed OpenBao, internal Kaname, projection owner and Kind WAL endpoints" -}}
{{- end -}}
{{- with $config.kaname.sessionRevocation -}}
  {{- if ne .address (printf "%s:9091" $kaname) -}}
    {{- fail "vaultRoute must use the internal Kaname revocation endpoint" -}}
  {{- end -}}
{{- end -}}
{{- if $route.portalEnrollment -}}
  {{- if not (get .Values.api.materialFiles "config.json") -}}
    {{- fail "vaultRoute.portalEnrollment requires the inline API configuration for the same enrolled client binding" -}}
  {{- end -}}
  {{- $clientIDs := include "iori.vaultPortalClientIDs" (dict "root" . "issuer" $config.kanameIssuer "audience" $config.kaname.audience) | fromJson -}}
  {{- include "iori.bindVaultPortalClient" (dict "kaname" $config.kaname "bindings" $config.proof "clientIDs" $clientIDs) -}}
{{- end -}}
{{- if $cliLogin -}}
  {{- if or (ne $config.kanameIssuer $cliLogin.vault.kaname.issuer) (ne $config.kaname.audience $cliLogin.vault.kaname.audience)
            $config.kaname.portalClientId (hasKey $config.proof "cliClientBindingFiles") -}}
    {{- fail "Vault route must use the same enrolled Kaname issuer, audience and Helm-owned binding as the API" -}}
  {{- end -}}
  {{- $_ := set $config.proof "cliClientBindingFiles" (dict "primaryClientIdFile" (printf "%s/primary-client-id" $mount)
                                                         "vaultClientIdFile" (printf "%s/vault-client-id" $mount)) -}}
{{- end -}}
{{- $files := deepCopy ($route.materialFiles | default dict) -}}
{{- range $key, $contents := $files -}}
  {{- if or (has $key (list "config.json" "body.key" "openbao-ca.crt" "postgres-ca.crt" "route.dsn"))
            (and $cliLogin (has $key (list "primary-client-id" "vault-client-id" "oauth-client-secret")))
            (not (regexMatch `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` $key)) (not (kindIs "string" $contents)) (empty $contents) -}}
  {{- fail "vaultRoute.materialFiles must provide named text materials distinct from its projected files" -}}
  {{- end -}}
{{- end -}}
{{- $public := dict -}}
{{- if $bao -}}
  {{- $pins := include "iori.baoPublicPins" . | fromJson -}}
  {{- if or $files $route.materialBinaryFiles (not $cliLogin.openBao)
            (ne $config.proof.key.publicKey (get $pins "api-route-proof.ed25519"))
            (ne $config.projection.key.publicKey (get $pins "vault-projection-proof-signing.ed25519")) -}}
    {{- fail "OpenBao vaultRoute requires the installed signing keys, public OAuth receipts and no inline materials" -}}
  {{- end -}}
  {{- $public = dict "materialKind" "ConfigMap" "tlsLeaf" "tls-vault-route" -}}
{{- else -}}
{{- range list "tls.crt" "tls.key" "client-ca.crt" -}}
  {{- if not (hasKey $files .) -}}
    {{- fail "vaultRoute.materialFiles requires tls.crt, tls.key and client-ca.crt" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
{{- if or (hasKey $config.proof "bodyKeyId") (hasKey $config.proof "bodyKeyFile") -}}
  {{- fail "the OpenBao Vault route key owns proof.bodyKeyId and proof.bodyKeyFile" -}}
{{- end -}}
{{- $agent := include "iori.openBaoAgent" (dict "root" . "role" "iori-proxy-reader" "keys" (dict "vault-route-body/v1" "body.key")) | fromJson -}}
{{- $_ := set $config.proof "bodyKeyId" "v1" -}}
{{- $_ := set $config.proof "bodyKeyFile" (printf "%s/body.key" $agent.mount.mountPath) -}}
{{- $_ := set $config "listen" (dict "address" ":8443" "certificateFile" (printf "%s/tls.crt" $mount)
                "keyFile" (printf "%s/tls.key" $mount) "clientCAFile" (printf "%s/client-ca.crt" $mount)) -}}
{{- $_ := set $config "database" (dict "dsnFile" (printf "%s/route.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount)) -}}
{{- $_ := set $config.vault "caFile" (printf "%s/openbao-ca.crt" $mount) -}}
{{- $sources := list -}}
{{- if $bao -}}
  {{- $db := include "iori.baoAdapterDatabase" (dict "root" . "role" "vault-route" "mount" $mount) | fromJson -}}
  {{- $_ := set $files "route.dsn" $db.dsn -}}
  {{- $sources = concat $db.sources (include "iori.baoProxyTLS" (dict "root" .
       "leaves" (dict "tls" "vault-route" "route-to-proof" "route-to-proof" "route-to-wal" "route-to-wal" "iori-vault-route-edge" "iori-vault-route-edge")
       "authorities" (dict "client-ca.crt" "route-client" "backend-servers-ca.crt" "backend-servers" "kaname-ca.crt" "kaname-server")) | fromJsonArray) -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" $agent.configMap.metadata.name "items" (list (dict "key" "ca.crt" "path" "openbao-ca.crt")))) -}}
{{- else -}}
{{- $sources = list (dict "secret" (dict "name" "iori-vault-route-connection" "items" (list (dict "key" "dsn" "path" "route.dsn"))))
    (dict "secret" (dict "name" (printf "%s-ca" .Values.postgresql.name) "items" (list (dict "key" "ca.crt" "path" "postgres-ca.crt"))))
    (dict "configMap" (dict "name" $agent.configMap.metadata.name "items" (list (dict "key" "ca.crt" "path" "openbao-ca.crt")))) -}}
{{- end -}}
{{- if $cliLogin -}}
  {{- range $mode := list "primary" "vault" -}}
    {{- $profile := get $cliLogin $mode -}}
    {{- /* WAL genesis and the database fence release the API before it publishes these client IDs. */ -}}
    {{- $projection := dict "name" $profile.secretName "optional" true "items" (list (dict "key" "client-id" "path" (printf "%s-client-id" $mode))) -}}
    {{- if $profile.receiptName -}}
      {{- $_ := set $projection "name" $profile.receiptName -}}
      {{- $_ := unset $projection "optional" -}}
      {{- $sources = append $sources (dict "configMap" $projection) -}}
    {{- else -}}
      {{- $sources = append $sources (dict "secret" $projection) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $egress := list (dict "to" (list (dict "podSelector" (dict "matchLabels" (dict "cnpg.io/cluster" .Values.postgresql.name))))
                         "ports" (list (dict "protocol" "TCP" "port" 5432))) -}}
{{- $walWorkload := include "iori.walOwnerWorkload" . -}}
{{- $proofLabels := include "iori.vaultProjectionPeerLabels" (dict "root" . "mode" "proof") | fromJson -}}
{{- $proofPort := include "iori.vaultProjectionProofPort" . | int -}}
{{- range list (dict "namespace" "prt-kaname" "pod" "kaname" "labels" (dict "app" "kaname") "ports" (list 9091 9097))
               (dict "namespace" "prt-openbao" "pod" "openbao" "labels" (dict "app.kubernetes.io/name" "openbao" "app.kubernetes.io/instance" "openbao" "component" "server") "ports" (list 8200))
               (dict "namespace" $namespace "pod" $walWorkload "ports" (list (include "iori.walOwnerPort" $walWorkload | int)))
               (dict "namespace" $namespace "labels" $proofLabels "ports" (list $proofPort)) -}}
  {{- $ports := list -}}
  {{- range .ports -}}
    {{- $ports = append $ports (dict "protocol" "TCP" "port" .) -}}
  {{- end -}}
  {{- $labels := .labels | default (dict "app.kubernetes.io/name" .pod "app.kubernetes.io/instance" .pod) -}}
  {{- $target := dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" .namespace))
                      "podSelector" (dict "matchLabels" $labels) -}}
  {{- $egress = append $egress (dict "to" (list $target) "ports" $ports) -}}
{{- end -}}
{{- merge $public (dict "name" $name "namespace" $namespace "mode" "openbao-user" "mount" $mount
  "image" $image "revision" $revision "imagePullSecrets" $route.imagePullSecrets "config" $config "files" $files
  "openBaoAgent" $agent "projectedSources" $sources "egress" $egress) | toJson -}}
{{- end -}}
