{{- define "iori.generatedVaultBodyKey" -}}
{{- $route := .Values.vaultRoute | default dict -}}
{{- if and (hasKey $route "generateBodyKey") (not (kindIs "bool" $route.generateBodyKey)) -}}
  {{- fail "vaultRoute.generateBodyKey must be a boolean" -}}
{{- end -}}
{{- if $route.generateBodyKey -}}
  {{- if not (and .Release.IsInstall .Values.api.enabled $route.enabled (get .Values.api.materialFiles "config.json")) -}}
    {{- fail "vaultRoute.generateBodyKey requires a fresh Iori API and Vault route install with Helm API materials" -}}
  {{- end -}}
  {{- if $route.bodyKeyBase64 -}}
    {{- fail "vaultRoute.generateBodyKey owns bodyKeyBase64" -}}
  {{- end -}}
  {{- if eq .Values.api.materialSecret "iori-vault-request-key" -}}
    {{- fail "Vault request key and API material must use different Secrets" -}}
  {{- end -}}
true
{{- end -}}
{{- end -}}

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
{{- $consolidated := include "iori.vaultRouteInProxy" . -}}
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
{{- $connection := lookup "v1" "Secret" $namespace "iori-vault-route-connection" -}}
{{- $ca := lookup "v1" "ConfigMap" "prt-openbao" "openbao-ca" -}}
{{- if not (and (has $intake $dbRefs) $connection $connection.immutable (get ($connection.data | default dict) "dsn")
                (not $connection.metadata.deletionTimestamp) $ca (not $ca.metadata.deletionTimestamp)) -}}
{{- fail "vaultRoute requires the CNPG attempt ledger, its dedicated immutable DSN, and the OpenBao CA" -}}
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
{{- range list "tls.crt" "tls.key" "client-ca.crt" -}}
  {{- if not (hasKey $files .) -}}
    {{- fail "vaultRoute.materialFiles requires tls.crt, tls.key and client-ca.crt" -}}
  {{- end -}}
{{- end -}}
{{- $generatedBodyKey := include "iori.generatedVaultBodyKey" . -}}
{{- $binaryFiles := dict -}}
{{- if $generatedBodyKey -}}
  {{- if or (hasKey $config.proof "bodyKeyId") (hasKey $config.proof "bodyKeyFile") -}}
    {{- fail "vaultRoute.generateBodyKey owns the route proof bodyKeyId and bodyKeyFile" -}}
  {{- end -}}
  {{- $_ := set $config.proof "bodyKeyId" "v1" -}}
{{- else -}}
{{- $bodyKey := required "vaultRoute.bodyKeyBase64 is required" $route.bodyKeyBase64 -}}
{{- if not (and (regexMatch `^[A-Za-z0-9+/]{43}=$` $bodyKey) (eq (len (b64dec $bodyKey)) 32) (eq (b64enc (b64dec $bodyKey)) $bodyKey)) -}}
{{- fail "vaultRoute.bodyKeyBase64 must encode exactly 32 bytes" -}}
{{- end -}}
  {{- $_ := set $binaryFiles "body.key" $bodyKey -}}
{{- end -}}
{{- $_ := set $files "openbao-ca.crt" (required "openbao-ca lacks ca.crt" (get ($ca.data | default dict) "ca.crt")) -}}
{{- $_ := set $config "listen" (dict "address" ":8443" "certificateFile" (printf "%s/tls.crt" $mount)
                "keyFile" (printf "%s/tls.key" $mount) "clientCAFile" (printf "%s/client-ca.crt" $mount)) -}}
{{- $_ := set $config "database" (dict "dsnFile" (printf "%s/route.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount)) -}}
{{- $_ := set $config.vault "caFile" (printf "%s/openbao-ca.crt" $mount) -}}
{{- $_ := set $config.proof "bodyKeyFile" (printf "%s/body.key" $mount) -}}
{{- $sources := list (dict "secret" (dict "name" "iori-vault-route-connection" "items" (list (dict "key" "dsn" "path" "route.dsn"))))
    (dict "secret" (dict "name" (printf "%s-ca" .Values.postgresql.name) "items" (list (dict "key" "ca.crt" "path" "postgres-ca.crt")))) -}}
{{- if $generatedBodyKey -}}
  {{- $sources = append $sources (dict "secret" (dict "name" "iori-vault-request-key" "items" (list (dict "key" "body.key" "path" "body.key")))) -}}
{{- end -}}
{{- if $cliLogin -}}
  {{- range $mode := list "primary" "vault" -}}
    {{- $profile := get $cliLogin $mode -}}
    {{- $projection := dict "name" $profile.secretName "items" (list (dict "key" "client-id" "path" (printf "%s-client-id" $mode))) -}}
    {{- if $consolidated -}}
      {{- /* WAL genesis and the database fence release the API before it publishes these client IDs. */ -}}
      {{- $_ := set $projection "optional" true -}}
    {{- end -}}
    {{- $sources = append $sources (dict "secret" $projection) -}}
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
{{- dict "name" $name "namespace" $namespace "mode" "openbao-user" "mount" $mount
  "image" $image "revision" $revision "imagePullSecrets" $route.imagePullSecrets "config" $config "files" $files
  "binaryFiles" $binaryFiles "projectedSources" $sources "egress" $egress | toJson -}}
{{- end -}}
