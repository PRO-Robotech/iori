{{- define "iori.workloadGuardLabels" -}}
{{- $labels := include "iori.walOwnerLabels" "iori-proxy" | fromJson -}}
{{- $_ := set $labels "iori.pro-robotech.io/workload-guard" "true" -}}
{{- $labels | toJson -}}
{{- end -}}

{{- define "iori.workloadGuardReaderURIs" -}}
{{- $guard := .Values.proxy.workloadGuard -}}
{{- $plan := $guard.planPolicyCallerUri -}}
{{- $target := $guard.targetCallerUri -}}
{{- $peerPattern := `^spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+$` -}}
{{- range $key, $uri := dict "planPolicyCallerUri" $plan "targetCallerUri" $target -}}
  {{- if not (and (kindIs "string" $uri) (le (len $uri) 2048)
                   (regexMatch $peerPattern $uri) (not (regexMatch `/\.{1,2}(/|$)` $uri))) -}}
    {{- fail (printf "proxy.workloadGuard.%s requires an exact SPIFFE reader URI" $key) -}}
  {{- end -}}
{{- end -}}
{{- if eq $plan $target -}}
  {{- fail "proxy.workloadGuard requires distinct plan policy and workload target reader URIs" -}}
{{- end -}}
{{- dict "plan" $plan "target" $target | toJson -}}
{{- end -}}

{{- define "iori.workloadGuardPort" -}}
15443
{{- end -}}

{{- define "iori.workloadDeliveryOrigin" -}}
https://iori-workload-delivery-owner.prt-iori.svc.cluster.local
{{- end -}}

{{- define "iori.nativeWorkloadObservationEndpoints" -}}
{{- dict
    "fence" (printf "%s:443" (include "iori.workloadFenceReadbackOrigin" .))
    "target" "https://iori-api-projection.prt-iori.svc.cluster.local:11443"
    "projection" "https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443"
    "registry" "https://zot.prt-zot.svc.cluster.local:5000"
    | toJson -}}
{{- end -}}

{{- define "iori.nativeWorkloadObservation" -}}
{{- $native := .config -}}
{{- $mount := .mount -}}
{{- $root := .root -}}
{{- if not (and (kindIs "map" $native) (get $native "render") (get $native "subjectTokenAudience")
    (regexMatch `^[A-Za-z0-9_-]{43}$` (get $native "witnessPublicKey" | toString))) -}}
  {{- fail "nativeObservation requires the workload renderer, token audience and Ed25519 witness public key" -}}
{{- end -}}
{{- include "iori.bindNativeWorkloadRuntimeClass" (dict "root" $root "config" $native "profile" "proxy.workloadGuard nativeObservation") -}}
{{- range $name, $origin := include "iori.nativeWorkloadObservationEndpoints" $root | fromJson -}}
  {{- $peer := get $native $name -}}
  {{- $transportOrigin := trimSuffix ":443" $origin -}}
  {{- if not (and (kindIs "map" $peer) (or (not $peer.origin) (eq $peer.origin $origin) (eq $peer.origin $transportOrigin))) -}}
    {{- fail (printf "nativeObservation.%s must use the installed Kind endpoint" $name) -}}
  {{- end -}}
  {{- $_ := set $peer "origin" $transportOrigin -}}
{{- end -}}
{{- range $key := list "targetId" "kubernetes" "planDatabase" "wal" "deliveryOrigin" "vaultProfileDigest" -}}
  {{- if hasKey $native $key -}}
    {{- fail (printf "Helm supplies nativeObservation.%s for the Kind workload guard" $key) -}}
  {{- end -}}
{{- end -}}
{{- $api := include "iori.kubernetesAPI" $root.Values.proxy.fence.kubernetes | fromJson -}}
{{- $_ := set $native "targetId" $root.Values.proxy.fence.targetId -}}
{{- $_ := set $native "kubernetes" (dict "origin" $api.origin "caFile" (printf "%s/kube-ca.crt" $mount)
                           "readTokenFile" (printf "%s/kube-token" $mount)) -}}
{{- $_ := set $native "planDatabase" (dict "dsnFile" (printf "%s/witness.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount)) -}}
{{- $_ := set $native "wal" .wal -}}
{{- $_ := set $native "deliveryOrigin" (include "iori.workloadDeliveryOrigin" $root) -}}
{{- $projection := mustFromJson $root.Values.vaultProjection.proof.configurationJSON -}}
{{- $digest := dig "vault" "profileDigest" "" $projection -}}
{{- if not (regexMatch `^sha256:[a-f0-9]{64}$` $digest) -}}
  {{- fail "nativeObservation requires the installed Vault projection profile digest" -}}
{{- end -}}
{{- $_ := set $native "vaultProfileDigest" $digest -}}
{{- $native | toJson -}}
{{- end -}}

{{- define "iori.nativeWorkloadMaterialPaths" -}}
{{- if kindIs "map" .value -}}
  {{- range $key, $value := .value -}}
    {{- if and (hasSuffix "File" $key) $value -}}
      {{- if not (and (kindIs "string" $value) (hasPrefix (printf "%s/" $.mount) $value)
                       (has (trimPrefix (printf "%s/" $.mount) $value) $.paths)) -}}
        {{- fail (printf "%s must select a file in its dedicated proxy material volume" $key) -}}
      {{- end -}}
    {{- else -}}
      {{- include "iori.nativeWorkloadMaterialPaths" (dict "value" $value "mount" $.mount "paths" $.paths) -}}
    {{- end -}}
  {{- end -}}
{{- else if kindIs "slice" .value -}}
  {{- range .value -}}
    {{- include "iori.nativeWorkloadMaterialPaths" (dict "value" . "mount" $.mount "paths" $.paths) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "iori.workloadGuardProfile" -}}
{{- $guard := .Values.proxy.workloadGuard -}}
{{- $walOwner := .Values.walOwner -}}
{{- $name := "iori-vault-workload-route" -}}
{{- $namespace := .Release.Namespace -}}
{{- $mount := "/var/run/iori/vault-workload-route" -}}
{{- $callerRole := "vaultWorkloadGuard" -}}
{{- $uris := include "iori.workloadGuardReaderURIs" . | fromJson -}}
{{- $apiConfig := mustFromJson (get .Values.api.materialFiles "config.json" | default "{}") -}}
{{- if not (dig "vaultProjectionAuthority" "nativeWorkloads" (dict) $apiConfig) -}}
  {{- fail "proxy.workloadGuard requires Helm-owned API native workload projection configuration" -}}
{{- end -}}
{{- if not (and (include "iori.singleReleaseKindDatabase" .) .Values.proxy.fence.enabled
    (get .Values.proxy.fence.readers "workloadGuard") (include "iori.vaultProjectionProofInProxy" .)
    (hasKey ($walOwner.allowedCallers | default dict) $callerRole)) -}}
  {{- fail "proxy.workloadGuard requires the Kind Iori release, fence, projection proof and its own vaultWorkloadGuard WAL caller" -}}
{{- end -}}
{{- $bao := .Values.api.baoCertificates.enabled -}}
{{- $dsn := "iori-vault-workload-guard-connection" -}}
{{- $witnessDSN := "iori-workload-fence-reader-connection" -}}
{{- $pgCA := "iori-postgres-ca" -}}
{{- $cluster := lookup "postgresql.cnpg.io/v1" "Cluster" $namespace .Values.postgresql.name -}}
{{- $dbRefs := dig "spec" "bootstrap" "initdb" "postInitApplicationSQLRefs" "configMapRefs" (list) ($cluster | default dict) -}}
{{- $roles := dig "spec" "managed" "roles" (list) ($cluster | default dict) -}}
{{- $guardRole := false -}}
{{- range $roles -}}
  {{- if and (eq .name "iori_vault_workload_guard") (deepEqual .inRoles (list "iori_vault_route_runtime"))
              (or (and $bao .disablePassword .login (empty .passwordSecret))
                  (and (not $bao) (eq (dig "passwordSecret" "name" "" .) "iori-vault-workload-guard-login"))) -}}
    {{- $guardRole = true -}}
  {{- end -}}
{{- end -}}
{{- if not (and $guardRole (not $cluster.metadata.deletionTimestamp)
    (has (dict "name" "iori-vault-route-ledger-init" "key" "attempts.sql") $dbRefs)
    (has (dict "name" "iori-workload-fence-init" "key" "contract.sql") $dbRefs)
    (has (dict "name" "iori-workload-plan-init" "key" "contract.sql") $dbRefs)) -}}
  {{- fail "proxy.workloadGuard requires the CNPG workload fence and plan contracts and the dedicated attempt-ledger role" -}}
{{- end -}}
{{- if not $bao -}}
{{- range $secretName := list $dsn $witnessDSN -}}
  {{- $secret := lookup "v1" "Secret" $namespace $secretName -}}
  {{- if not (and $secret $secret.immutable (not $secret.metadata.deletionTimestamp) (get ($secret.data | default dict) "dsn")) -}}
    {{- fail (printf "proxy.workloadGuard requires the installed immutable DSN Secret %s" $secretName) -}}
  {{- end -}}
{{- end -}}
{{- $ca := lookup "v1" "Secret" $namespace $pgCA -}}
{{- if not (and $ca (not $ca.metadata.deletionTimestamp) (get ($ca.data | default dict) "ca.crt")) -}}
  {{- fail "proxy.workloadGuard requires the installed PostgreSQL CA" -}}
{{- end -}}
{{- end -}}
{{- $openbao := "https://openbao.prt-openbao.svc.cluster.local:8200" -}}
{{- $audience := printf "%s/workload" $openbao -}}
{{- $baoCA := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-ca" "release" "openbao-materials"
    "keys" (list "ca.crt")) | fromJson -}}
{{- $bootstrap := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-iori-jwt-bootstrap" "release" "openbao-jwt-authority"
    "keys" (list "jwt-config.json" "jwt-workload-role.json")) | fromJson -}}
{{- $issuer := dig "bound_issuer" "" (mustFromJson (get $bootstrap.data "jwt-config.json")) -}}
{{- $installedRole := mustFromJson (get $bootstrap.data "jwt-workload-role.json") -}}
{{- if not (and $issuer (eq (get $installedRole "bound_audiences") $audience)
    (eq (dig "bound_claims" "kaname_principal_type" "" $installedRole) "service_account")) -}}
  {{- fail "proxy.workloadGuard requires the installed Kaname workload-only OpenBao JWT role" -}}
{{- end -}}
{{- $cfg := mustFromJson (required "proxy.workloadGuard.configurationJSON is required" $guard.configurationJSON) -}}
{{- if not (and (kindIs "map" $cfg) (kindIs "map" $cfg.kaname) (kindIs "map" $cfg.vault) (kindIs "map" $cfg.nativeObservation)
    (kindIs "map" $cfg.proof) (kindIs "map" $cfg.wal) (kindIs "map" $cfg.wal.owner)
    (not (hasKey $cfg "database")) (not (hasKey $cfg "listen"))
    (not (hasKey $cfg "observation")) (not (hasKey $cfg "scopedObservation"))) -}}
  {{- fail "proxy.workloadGuard requires the native Deployment configuration and uses Helm-owned attempt-ledger credentials" -}}
{{- end -}}
{{- if not (and (eq (toString $cfg.version) "1") (eq $cfg.installationId .Values.installationId)
    (eq $cfg.kanameIssuer $issuer) (eq $cfg.kaname.audience $audience)
    (not $cfg.kaname.portalClientId) (not $cfg.kaname.serviceAccountClients)
    (eq $cfg.kaname.iamAddress "kaname-internal.prt-kaname.svc.cluster.local:9091")
    (eq $cfg.kaname.introspectionUrl "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect")
    (or (not $cfg.kaname.sessionRevocation)
        (eq $cfg.kaname.sessionRevocation.address "kaname-internal.prt-kaname.svc.cluster.local:9091"))) -}}
  {{- fail "proxy.workloadGuard must pin the installed Kaname issuer, audience and internal endpoints" -}}
{{- end -}}
{{- $proof := $cfg.proof -}}
{{- if not (and (not (hasKey $proof "clusterId")) (kindIs "map" $proof.key)
    (regexMatch `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` ($proof.profileId | default ""))
    (regexMatch `^sha256:[a-f0-9]{64}$` ($proof.profileDigest | default ""))
    (regexMatch `^spiffe://[a-z0-9._-]{1,255}/ns/prt-iori/sa/iori-workload-delivery-owner$` ($cfg.callerUri | default ""))
    (eq $proof.audience "https://iori-vault-workload-route.prt-iori.svc.cluster.local:443")) -}}
  {{- fail "proxy.workloadGuard requires the workload plan profile and the dedicated delivery caller and proof audience" -}}
{{- end -}}
{{- $_ := set $proof "clusterId" .Values.proxy.fence.clusterId -}}
{{- $otherCallers := list $cfg.callerUri (get .Values.proxy.fence.readers "workloadGuard")
                        (dig $callerRole "uri" "" $walOwner.allowedCallers) -}}
{{- if or (has $uris.plan $otherCallers) (has $uris.target $otherCallers) -}}
  {{- fail "proxy.workloadGuard runtime readers require identities separate from the delivery, fence and WAL callers" -}}
{{- end -}}
{{- $vault := $cfg.vault -}}
{{- $login := $vault.openBao | default dict -}}
{{- if not (and (eq $vault.origin $openbao) (not $vault.namespace) (eq $login.authMount "iori-workload") (eq $login.role "kaname")
    (regexMatch `^sha256:[a-f0-9]{64}$` ($login.revisionDigest | default "")) (not (hasKey $vault "caFile"))) -}}
  {{- fail "proxy.workloadGuard must pin the installed OpenBao workload login" -}}
{{- end -}}
{{- $loginDigest := printf "sha256:%s" (printf "iori-openbao-profile-v1\x00%s\x00\x00%s\x00%s\x00%s" $openbao $login.authMount $login.role $login.revisionDigest | sha256sum) -}}
{{- if and $vault.profileDigest (ne $vault.profileDigest $loginDigest) -}}
  {{- fail "proxy.workloadGuard OpenBao login revision does not match its profile digest" -}}
{{- end -}}
{{- $_ := set $vault "profileDigest" $loginDigest -}}
{{- $_ := set $vault "caFile" (printf "%s/openbao-ca.crt" $mount) -}}
{{- if not (and (eq $cfg.wal.owner.origin "https://iori-wal-owner.prt-iori.svc.cluster.local:443")
                (eq $cfg.wal.profile "kind-single-node")) -}}
  {{- fail "proxy.workloadGuard must pin the installed Kind WAL endpoint" -}}
{{- end -}}
{{- $_ := set $cfg "listen" (dict "certificateFile" (printf "%s/tls.crt" $mount) "keyFile" (printf "%s/tls.key" $mount)
                           "clientCAFile" (printf "%s/client-ca.crt" $mount)) -}}
{{- $_ := set $cfg "database" (dict "dsnFile" (printf "%s/attempt.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount)) -}}
{{- $files := deepCopy $guard.materialFiles -}}
{{- if hasKey $cfg.nativeObservation "registry" -}}
  {{- fail "Helm supplies nativeObservation.registry for the Kind workload guard" -}}
{{- end -}}
{{- $zot := include "iori.nativeZotRegistry" (dict "mount" $mount "namespace" $namespace) | fromJson -}}
{{- $_ := set $cfg.nativeObservation "registry" $zot.config -}}
{{- $reserved := list "config.json" "openbao-ca.crt" "postgres-ca.crt" "attempt.dsn" "witness.dsn" "kube-token" "kube-ca.crt"
    "zot-ca.crt" "zot-password" "zot-registry-token" -}}
{{- if not (kindIs "map" $files) -}}
  {{- fail "proxy.workloadGuard.materialFiles must map filenames to contents" -}}
{{- end -}}
{{- range $filename, $contents := $files -}}
  {{- if not (and (regexMatch `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` $filename) (not (has $filename $reserved))
                  (kindIs "string" $contents) (not (empty (trim $contents)))) -}}
    {{- fail "proxy.workloadGuard.materialFiles requires nonempty text in simple non-reserved files" -}}
  {{- end -}}
{{- end -}}
{{- $public := dict -}}
{{- $sources := list -}}
{{- $paths := list -}}
{{- if $bao -}}
  {{- $pins := include "iori.baoPublicPins" . | fromJson -}}
  {{- if or $files $guard.materialBinaryFiles (ne $cfg.callerUri "spiffe://iori-kind.local/ns/prt-iori/sa/iori-workload-delivery-owner")
            (ne $cfg.proof.key.publicKey (get $pins "delivery-proof.ed25519"))
            (ne $cfg.nativeObservation.witnessPublicKey (get $pins "workload-owner.ed25519")) -}}
    {{- fail "the OpenBao workload guard requires the installed signing keys, workload delivery caller and no inline material" -}}
  {{- end -}}
  {{- $attempt := include "iori.baoAdapterDatabase" (dict "root" . "role" "vault-workload-guard" "mount" $mount) | fromJson -}}
  {{- $witness := include "iori.baoAdapterDatabase" (dict "root" . "role" "workload-fence-reader" "mount" $mount "leaf" "witness-postgres" "sharedCA" true) | fromJson -}}
  {{- $_ := set $files "attempt.dsn" $attempt.dsn -}}
  {{- $_ := set $files "witness.dsn" $witness.dsn -}}
  {{- $tls := include "iori.baoProxyTLS" (dict "root" .
       "leaves" (dict "tls" "workload-guard" "guard-to-fence" "guard-to-fence" "guard-to-policy" "guard-to-policy"
                      "guard-to-target" "guard-to-target" "guard-to-wal" "guard-to-wal" "iori-vault-workload-guard-edge" "iori-vault-workload-guard-edge")
       "authorities" (dict "client-ca.crt" "route-client" "backend-servers-ca.crt" "backend-servers"
                           "delivery-ca.crt" "backend-servers" "kaname-ca.crt" "kaname-server")) | fromJsonArray -}}
  {{- range $source := $tls -}}
    {{- range (coalesce $source.secret $source.configMap).items -}}{{- $paths = append $paths .path -}}{{- end -}}
  {{- end -}}
  {{- $sources = concat $attempt.sources $witness.sources $tls -}}
  {{- $public = dict "materialKind" "ConfigMap" "tlsLeaf" "tls-workload-guard" -}}
{{- else -}}
{{- range list "tls.crt" "tls.key" "client-ca.crt" -}}
  {{- if not (hasKey $files .) -}}
    {{- fail "proxy.workloadGuard.materialFiles requires tls.crt, tls.key and client-ca.crt" -}}
  {{- end -}}
{{- end -}}
{{- end -}}
{{- $files = mergeOverwrite $files $zot.files -}}
{{- $_ := set $cfg "nativeObservation" (include "iori.nativeWorkloadObservation" (dict "root" . "config" $cfg.nativeObservation "mount" $mount "wal" $cfg.wal) | fromJson) -}}
{{- $_ := set $files "openbao-ca.crt" (get $baoCA.data "ca.crt") -}}
{{- $materialConfig := deepCopy $cfg -}}
{{- $_ := unset $materialConfig.nativeObservation.registry "bearerTokenFile" -}}
{{- include "iori.nativeWorkloadMaterialPaths" (dict "value" $materialConfig "mount" $mount
    "paths" (concat $paths (keys $files) (without $reserved "config.json" "zot-password" "zot-registry-token"))) -}}
{{- if not $bao -}}
{{- $sources = list
    (dict "secret" (dict "name" $dsn "items" (list (dict "key" "dsn" "path" "attempt.dsn"))))
    (dict "secret" (dict "name" $witnessDSN "items" (list (dict "key" "dsn" "path" "witness.dsn"))))
    (dict "secret" (dict "name" $pgCA "items" (list (dict "key" "ca.crt" "path" "postgres-ca.crt")))) -}}
{{- end -}}
{{- $sources = concat $sources $zot.projectedSources -}}
{{- $api := include "iori.kubernetesAPI" .Values.proxy.fence.kubernetes | fromJson -}}
{{- $egress := $api.egress -}}
{{- range list
    (dict "namespace" "prt-kaname" "labels" (dict "app" "kaname") "ports" (list 9091 9097))
    (dict "namespace" "prt-openbao" "labels" (dict "app.kubernetes.io/name" "openbao" "app.kubernetes.io/instance" "openbao" "component" "server") "ports" (list 8200))
    (dict "namespace" "prt-zot" "labels" (dict "app.kubernetes.io/name" "zot" "app.kubernetes.io/instance" "zot") "ports" (list 5000))
    (dict "labels" (dict "cnpg.io/cluster" .Values.postgresql.name) "ports" (list 5432))
    (dict "labels" (include "iori.walOwnerLabels" "iori-api" | fromJson) "ports" (list 11443))
    (dict "labels" (include "iori.workloadGuardLabels" . | fromJson) "ports" (list (include "iori.workloadGuardPort" . | int)
        (include "iori.workloadFenceReadbackPort" . | int) (include "iori.vaultProjectionProofPort" . | int)
        (include "iori.walOwnerPort" "iori-proxy" | int))) -}}
  {{- $ports := list -}}
  {{- range .ports -}}
    {{- $ports = append $ports (dict "protocol" "TCP" "port" .) -}}
  {{- end -}}
  {{- $target := dict "podSelector" (dict "matchLabels" .labels) -}}
  {{- if .namespace -}}
    {{- $_ := set $target "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" .namespace)) -}}
  {{- end -}}
  {{- $egress = append $egress (dict "to" (list $target) "ports" $ports) -}}
{{- end -}}
{{- merge $public (dict "name" $name "mode" "openbao-workload" "image" .Values.proxy.image "revision" $walOwner.sourceRevision
          "mount" $mount "config" $cfg "files" $files "projectedSources" $sources "kubernetesToken" true "egress" $egress) | toJson -}}
{{- end -}}
