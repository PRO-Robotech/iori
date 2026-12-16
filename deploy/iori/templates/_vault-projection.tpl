{{- define "iori.vaultProjectionLabels" -}}
{{- dict "app.kubernetes.io/name" "iori-vault-projection-owner" "app.kubernetes.io/instance" (printf "iori-vault-projection-%s" .) "app.kubernetes.io/component" (printf "vault-projection-%s" .) | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionProofInProxy" -}}
{{- if and .Values.vaultProjection.enabled (include "iori.singleReleaseKindDatabase" .) -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.vaultProjectionPeerLabels" -}}
{{- $combined := include "iori.vaultProjectionProofInProxy" .root -}}
{{- if and $combined (eq .mode "proof") -}}
{{- $labels := include "iori.walOwnerLabels" "iori-proxy" | fromJson -}}
{{- $_ := set $labels "iori.pro-robotech.io/vault-projection-proof" "true" -}}
{{- $labels | toJson -}}
{{- else if and $combined (eq .mode "reconcile") -}}
{{- dict "app.kubernetes.io/name" "iori-acl-controller" "app.kubernetes.io/instance" "iori-acl-controller"
         "app.kubernetes.io/component" "vault-projection-reconcile" | toJson -}}
{{- else -}}
{{- include "iori.vaultProjectionLabels" .mode -}}
{{- end -}}
{{- end -}}

{{- define "iori.vaultProjectionProofPort" -}}
{{- ternary "12443" "8443" (not (empty (include "iori.vaultProjectionProofInProxy" .))) -}}
{{- end -}}

{{- define "iori.vaultProjectionProofPeers" -}}
{{- $peers := list -}}
{{- range list
  (dict "app.kubernetes.io/name" "iori-api" "app.kubernetes.io/instance" "iori-api")
  (include "iori.vaultRoutePeerLabels" .root | fromJson) -}}
{{- $peers = append $peers (dict "podSelector" (dict "matchLabels" .)) -}}
{{- end -}}
{{- if .proof.workloadCallers -}}
  {{- range list
    (dict "app.kubernetes.io/name" "iori-workload-delivery-owner" "app.kubernetes.io/instance" "iori-workload-delivery-owner")
    (dict "app.kubernetes.io/name" "iori-vault-route" "app.kubernetes.io/instance" "iori-vault-workload-route") -}}
  {{- $peers = append $peers (dict "podSelector" (dict "matchLabels" .)) -}}
  {{- end -}}
{{- end -}}
{{- if .proof.planPolicyCallerUri -}}
  {{- $peers = append $peers (dict "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "iori-controller"
      "app.kubernetes.io/instance" "iori-controller"))) -}}
{{- end -}}
{{- if .proof.runtimePlanPolicyCallerUri -}}
  {{- $labels := include "iori.workloadGuardLabels" .root | fromJson -}}
  {{- $peers = append $peers (dict "podSelector" (dict "matchLabels" $labels)) -}}
{{- end -}}
{{- $peers | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionDatabaseSources" -}}
{{- list
  (dict "secret" (dict "name" (printf "%s-connection" .name) "items" (list (dict "key" "dsn" "path" "projection.dsn"))))
  (dict "secret" (dict "name" (printf "%s-ca" .cluster) "items" (list (dict "key" "ca.crt" "path" "postgres-ca.crt"))))
  | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionEgressRules" -}}
{{- $root := .root -}}
{{- $mode := .mode -}}
{{- $clusterName := .clusterName -}}
{{- $kube := $root.Values.vaultProjection.readback -}}
{{- $walWorkload := include "iori.walOwnerWorkload" $root -}}
{{- $extra := .extra }}
- to:
    - podSelector:
        matchLabels: {cnpg.io/cluster: {{ $clusterName | quote }}}
  ports: [{protocol: TCP, port: 5432}]
- to:
    - podSelector:
        matchLabels: {app.kubernetes.io/name: iori-api, app.kubernetes.io/instance: iori-api}
  ports: [{protocol: TCP, port: 11443}]
- to:
    - podSelector:
        matchLabels: {{ include "iori.walOwnerLabels" $walWorkload | fromJson | toYaml | nindent 10 }}
  ports: [{protocol: TCP, port: {{ include "iori.walOwnerPort" $walWorkload }}}]
- to:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: prt-openbao}
      podSelector:
        matchLabels: {app.kubernetes.io/name: openbao, app.kubernetes.io/instance: openbao, component: server}
  ports: [{protocol: TCP, port: 8200}]
- to:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: kube-system}
      podSelector:
        matchLabels: {k8s-app: kube-dns}
  ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
{{- if eq $mode "reconcile" }}
- to:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: prt-kaname}
      podSelector:
        matchLabels: {app: kaname}
  ports: [{protocol: TCP, port: 9096}, {protocol: TCP, port: 9097}]
  {{- if not $root.Values.api.baoCertificates.enabled }}
- to: [{ipBlock: {cidr: {{ printf "%s/32" $kube.apiServerIP | quote }}}}]
  ports: [{protocol: TCP, port: 443}]
    {{- if $kube.apiServerNodeIP }}
- to: [{ipBlock: {cidr: {{ printf "%s/32" $kube.apiServerNodeIP | quote }}}}]
  ports: [{protocol: TCP, port: {{ int $kube.apiServerNodePort }}}]
    {{- end }}
  {{- end }}
{{- end }}
{{- with $extra }}
{{- . | toYaml | nindent 0 }}
{{- end }}
{{- end -}}

{{- define "iori.vaultProjectionProfiles" -}}
{{- $projection := .Values.vaultProjection -}}
{{- $namespace := .Release.Namespace -}}
{{- $wal := .Values.walOwner | default dict -}}
{{- $bao := .Values.api.baoCertificates.enabled -}}
{{- if not (and (eq $namespace "prt-iori") .Values.api.enabled .Values.api.database.kindGenesis $wal.enabled
                 (hasKey ($wal.allowedCallers | default dict) "projectionProof")
                 (hasKey ($wal.allowedCallers | default dict) "projectionReconciler")) -}}
  {{- fail "vaultProjection requires the native Kind API and both pinned projection callers in walOwner.allowedCallers" -}}
{{- end -}}
{{- if not (and (regexMatch `^([^@[:space:]]+/)?iori-vault-projection-owner@sha256:[a-f0-9]{64}$` $projection.image)
                 (regexMatch `^[a-f0-9]{40}$` $projection.sourceRevision)) -}}
  {{- fail "vaultProjection requires an iori-vault-projection-owner OCI digest and full source revision" -}}
{{- end -}}
{{- if or (ne $projection.sourceRevision .Values.api.sourceRevision) (ne $projection.sourceRevision $wal.sourceRevision)
          (and .Values.vaultRoute.enabled (ne $projection.sourceRevision .Values.vaultRoute.sourceRevision)) -}}
  {{- fail "vaultProjection, API, WAL owner and enabled Vault route require the same source revision" -}}
{{- end -}}
{{- if or (not .Release.IsInstall) (hasKey $projection.reconcile "schedule") (hasKey $projection.reconcile "suspend") -}}
  {{- fail "vaultProjection requires a fresh Helm install and runs a persistent reconciler without schedule or suspend" -}}
{{- end -}}
{{- $kube := $projection.readback -}}
{{- $ipv4 := `^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$` -}}
{{- if and (not $bao) (not (and (regexMatch $ipv4 $kube.apiServerIP)
                 (or (not $kube.apiServerNodeIP) (and (regexMatch $ipv4 $kube.apiServerNodeIP)
                     (regexMatch `^[1-9][0-9]{0,4}$` (toString $kube.apiServerNodePort))
                     (le (int $kube.apiServerNodePort) 65535))))) -}}
  {{- fail "vaultProjection.readback requires an exact Kubernetes API Service IP and optionally an exact API node IP and port" -}}
{{- end -}}
{{- $clusterName := .Values.postgresql.name -}}
{{- $cluster := lookup "postgresql.cnpg.io/v1" "Cluster" $namespace $clusterName -}}
{{- $dbRefs := dig "spec" "bootstrap" "initdb" "postInitApplicationSQLRefs" "configMapRefs" (list) ($cluster | default dict) -}}
{{- if not (and $cluster (not $cluster.metadata.deletionTimestamp)
                 (has (dict "name" "iori-vault-projection-ledger-init" "key" "journal.sql") $dbRefs)) -}}
  {{- fail "vaultProjection requires the installed CNPG projection ledger" -}}
{{- end -}}
{{- if not $bao -}}
  {{- $pgCA := lookup "v1" "Secret" $namespace (printf "%s-ca" $clusterName) -}}
  {{- if not (and $pgCA (not $pgCA.metadata.deletionTimestamp) (get ($pgCA.data | default dict) "ca.crt")) -}}
    {{- fail "vaultProjection requires the installed CNPG projection ledger and PostgreSQL CA" -}}
  {{- end -}}
{{- end -}}
{{- $readback := include "iori.vaultProjectionReadbackInputs" . | fromJson -}}
{{- $public := $readback.expected -}}
{{- $subjects := $readback.subjects -}}
{{- if and $bao (not (and (eq (toString $public.version) "2") $public.closedBootstrap
                          $public.humanIdentityLookup $public.humanRoleActivation (empty $subjects))) -}}
  {{- fail "OpenBao vaultProjection requires the verified v2 bootstrap profile with an empty subject inventory" -}}
{{- end -}}
{{- $openbaoOrigin := "https://openbao.prt-openbao.svc.cluster.local:8200" -}}
{{- $apiOrigin := "https://iori-api-projection.prt-iori.svc.cluster.local:11443" -}}
{{- $walOrigin := "https://iori-wal-owner.prt-iori.svc.cluster.local:443" -}}
{{- $writer := include "iori.vaultProjectionPeerLabels" (dict "root" . "mode" "reconcile") | fromJson -}}
{{- $names := list "iori-vault-projection-proof" "iori-vault-projection-reconcile" (get $writer "app.kubernetes.io/instance") -}}
{{- $applications := list "iori-vault-projection-owner" (get $writer "app.kubernetes.io/name") -}}
{{- range .Values.components -}}
  {{- $labels := dig "spec" "template" "metadata" "labels" (dict) . -}}
  {{- if eq .kind "CronJob" -}}
    {{- $labels = dig "spec" "jobTemplate" "spec" "template" "metadata" "labels" (dict) . -}}
  {{- end -}}
  {{- if and (has .kind (list "Deployment" "StatefulSet" "Service" "ServiceAccount" "NetworkPolicy" "Pod" "Job" "CronJob"))
             (or (has .metadata.name $names) (hasPrefix "iori-vault-projection-reconcile-" .metadata.name)
                 (has (get $labels "app.kubernetes.io/name") $applications)
                 (has (dig "metadata" "labels" "app.kubernetes.io/name" "" .) $applications)) -}}
    {{- fail "native vaultProjection and prepackaged projection resources cannot be enabled together" -}}
  {{- end -}}
{{- end -}}
{{- $profiles := dict -}}
{{- $seenCertificates := dict -}}
{{- $seenKeys := dict -}}
{{- range $mode := list "proof" "reconcile" -}}
{{- $name := printf "iori-vault-projection-%s" $mode -}}
{{- $mount := printf "/run/iori/vault-projection-%s" $mode -}}
{{- $input := get $projection $mode -}}
{{- if not $bao -}}
  {{- $connection := lookup "v1" "Secret" $namespace (printf "%s-connection" $name) -}}
  {{- if not (and $connection $connection.immutable (not $connection.metadata.deletionTimestamp) (get ($connection.data | default dict) "dsn")) -}}
    {{- fail (printf "vaultProjection.%s requires its installed immutable CNPG connection Secret" $mode) -}}
  {{- end -}}
{{- end -}}
{{- $config := mustFromJson (required (printf "vaultProjection.%s.configurationJSON is required" $mode) $input.configurationJSON) -}}
{{- if not (and (kindIs "map" $config) (eq (toString $config.version) "1") (eq $config.installationId $.Values.installationId)
                 (kindIs "map" $config.vault) (eq $config.vault.origin $openbaoOrigin) (kindIs "map" $config.vault.openBao)
                 (eq (dig "wal" "owner" "origin" "" $config) $walOrigin) (eq (dig "wal" "profile" "" $config) "kind-single-node")) -}}
  {{- fail (printf "vaultProjection.%s must match this installation and the native OpenBao and Kind WAL endpoints" $mode) -}}
{{- end -}}
{{- $vault := $config.vault -}}
{{- if or (hasKey $vault "metadataTokenFile") (hasKey $vault "profileReadTokenFile") (hasKey $vault "openBaoCertificateAuth")
          (hasKey $vault "openBaoReadbackFile") (hasKey $vault "openBaoReadbackSubjects") -}}
  {{- fail "vaultProjection reads certificate authentication from the installed OpenBao profile and forbids static token files" -}}
{{- end -}}
{{- $jwt := $vault.openBao -}}
{{- if not (and (eq (default "" $vault.namespace) "") (eq $jwt.authMount "iori-kind") (eq $jwt.role "kaname")
                 (kindIs "string" $jwt.revisionDigest) (regexMatch `^sha256:[a-f0-9]{64}$` $jwt.revisionDigest)
                 (eq $vault.profileDigest $public.profileDigest)) -}}
  {{- fail "vaultProjection configuration must match the registered OpenBao JWT role and profile digest" -}}
{{- end -}}
{{- /* Match internal/vaultkv.OpenBaoProfileDigest for the root namespace. */ -}}
{{- $profileDigest := printf "sha256:%s" (printf "iori-openbao-profile-v1\x00%s\x00\x00%s\x00%s\x00%s" $vault.origin $jwt.authMount $jwt.role $jwt.revisionDigest | sha256sum) -}}
{{- if ne $profileDigest $public.profileDigest -}}
  {{- fail "vaultProjection OpenBao revision does not produce the registered profile digest" -}}
{{- end -}}
{{- if or (hasKey $vault "subjectEntityIds") (hasKey $jwt "mountAccessor") -}}
  {{- fail "vaultProjection obtains subject entity IDs and the JWT accessor from the verified OpenBao profile" -}}
{{- end -}}
{{- if and (hasKey $jwt "humanTokenPolicies") (not (hasKey $readback.jwtProfile "humanTokenPolicies")) -}}
  {{- fail "vaultProjection humanTokenPolicies must come from the installed OpenBao JWT bootstrap" -}}
{{- end -}}
{{- range $field, $value := $readback.jwtProfile -}}
  {{- if and (hasKey $jwt $field) (ne (toJson (get $jwt $field)) (toJson $value)) -}}
    {{- fail (printf "vaultProjection.%s openBao.%s differs from the installed OpenBao JWT profile" $mode $field) -}}
  {{- end -}}
  {{- $_ := set $jwt $field $value -}}
{{- end -}}
{{- $_ := set $vault "openBaoReadbackFile" "/run/iori/openbao-readback/profile.json" -}}
{{- $_ := set $vault "openBaoReadbackSubjects" $subjects -}}
{{- $humanPrimarySecret := "" -}}
{{- $humanVaultSecret := "" -}}
{{- if hasKey $config "humanPrimaryClientIdFile" -}}
  {{- fail "vaultProjection projects the enrolled primary OAuth client ID" -}}
{{- end -}}
{{- if and (eq $mode "reconcile") (hasKey $jwt "humanTokenPolicies") -}}
  {{- $cli := include "iori.apiCLILogin" $ | fromJson -}}
  {{- $recordKey := ternary "receiptName" "secretName" (not (empty $cli.openBao)) -}}
  {{- $humanPrimarySecret = dig "primary" $recordKey "" $cli -}}
  {{- if not $humanPrimarySecret -}}
    {{- fail "human Vault projection requires the enrolled primary OAuth client" -}}
  {{- end -}}
  {{- $_ := set $config "humanPrimaryClientIdFile" (printf "%s/human-primary-client-id" $mount) -}}
  {{- if and $readback.deferredHuman (not $bao) -}}
    {{- $humanVaultSecret = dig "vault" $recordKey "" $cli -}}
    {{- if not $humanVaultSecret -}}
      {{- fail "deferred human Vault projection requires the enrolled Vault OAuth client" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $authority := dig "candidateAuthority" "origin" "" $config -}}
{{- if eq $mode "proof" -}}
  {{- if not (and (kindIs "map" $config.proof) $config.proof (not $config.catalogFile)
                   (or (not $authority) (eq $authority $apiOrigin))
                   (or (not $config.proof.callers) (eq $authority $apiOrigin))) -}}
    {{- fail "vaultProjection.proof requires its proof profile and the projection API for actor candidates" -}}
  {{- end -}}
  {{- if ne (empty $config.nativeWorkloads) (empty $config.proof.planPolicyCallerUri) -}}
    {{- fail "vaultProjection.proof renders native workload discovery and its pinned plan caller together" -}}
  {{- end -}}
  {{- if hasKey $config.proof "runtimePlanPolicyCallerUri" -}}
    {{- fail "proxy.workloadGuard supplies proof.runtimePlanPolicyCallerUri" -}}
  {{- end -}}
  {{- if $.Values.proxy.workloadGuard.enabled -}}
    {{- $uris := include "iori.workloadGuardReaderURIs" $ | fromJson -}}
    {{- $otherCallers := concat (list $config.proof.planPolicyCallerUri) ($config.proof.callers | default list)
                 ($config.proof.workloadCallers | default list) -}}
    {{- if not $config.nativeWorkloads -}}
      {{- fail "proxy.workloadGuard requires native plan policy in vaultProjection.proof" -}}
    {{- end -}}
    {{- if or (has $uris.plan $otherCallers) (has $uris.target $otherCallers) -}}
      {{- fail "proxy.workloadGuard runtime readers require identities separate from existing Vault proof callers" -}}
    {{- end -}}
    {{- $_ := set $config.proof "runtimePlanPolicyCallerUri" $uris.plan -}}
  {{- end -}}
{{- else if or $config.proof (ne $authority $apiOrigin) -}}
  {{- fail "vaultProjection.reconcile requires the projection API and one catalog, without a proof listener" -}}
{{- end -}}
{{- $zot := dict -}}
{{- with $config.nativeWorkloads -}}
  {{- include "iori.bindNativeWorkloadRuntimeClass" (dict "root" $ "config" . "profile" (printf "vaultProjection.%s nativeWorkloads" $mode)) -}}
  {{- if include "iori.singleReleaseKindDatabase" $ -}}
    {{- if hasKey . "registry" -}}
      {{- fail "Helm supplies nativeWorkloads.registry for the Kind Vault projection" -}}
    {{- end -}}
    {{- $zot = include "iori.nativeZotRegistry" (dict "mount" $mount "namespace" $.Release.Namespace) | fromJson -}}
    {{- include "iori.checkNativeZotMaterialPath" (dict "value" $config "tokenFile" $zot.config.bearerTokenFile) -}}
    {{- $_ := set . "registry" $zot.config -}}
  {{- else if regexMatch `^https://zot\.prt-zot\.svc\.cluster\.local(:[0-9]+)?$` (dig "registry" "origin" "" .) -}}
    {{- fail "the installed Zot reader for Vault projection requires the native Iori release" -}}
  {{- end -}}
  {{- $fenceProfile := $.Values.proxy.fence -}}
  {{- $apiConfig := mustFromJson (default "{}" (get $.Values.api.materialFiles "config.json")) -}}
  {{- $apiNative := dig "vaultProjectionAuthority" "nativeWorkloads" (dict) $apiConfig -}}
  {{- if not $apiNative -}}
    {{- fail "vaultProjection requires the API native workload profile in the same Helm release" -}}
  {{- end -}}
  {{- $readerRole := "aclController" -}}
  {{- if eq $mode "proof" -}}
    {{- $readerRole = "projectionProof" -}}
    {{- if not (and $config.proof.planPolicyCallerUri $apiNative.proofCallerUri
                    $.Values.assignmentController.enabled (include "iori.vaultProjectionProofInProxy" $)) -}}
      {{- fail "native plan policy requires the controller and the Iori proxy with its pinned API reader" -}}
    {{- end -}}
  {{- end -}}
  {{- if not (and (not $config.workloads) $.Values.api.enabled
                  $fenceProfile.enabled (get $fenceProfile.readers $readerRole)
                  (eq (dig "runtimeBindingAuthority" "origin" "" $config) $apiOrigin)) -}}
    {{- fail "native ACL workload profiles require Iori runtime and their own proxy.fence reader" -}}
  {{- end -}}
  {{- $fence := .fence | default dict -}}
  {{- if or (hasKey . "clusterId") (hasKey . "targetId") (hasKey $fence "origin") -}}
    {{- fail "proxy.fence supplies the native ACL workload cluster, target and fence origin" -}}
  {{- end -}}
  {{- $_ := set . "clusterId" $fenceProfile.clusterId -}}
  {{- $_ := set . "targetId" $fenceProfile.targetId -}}
  {{- $_ := set $fence "origin" (include "iori.workloadFenceReadbackOrigin" $) -}}
  {{- $_ := set . "fence" $fence -}}
{{- end -}}
{{- $files := deepCopy $input.materialFiles -}}
{{- $binary := $input.materialBinaryFiles -}}
{{- if not (and (kindIs "map" $files) (kindIs "map" $binary)) -}}
  {{- fail "vaultProjection materialFiles and materialBinaryFiles must map filenames to contents" -}}
{{- end -}}
{{- if $bao -}}
  {{- if or $binary (and (eq $mode "proof") $files) (without (keys $files) "catalog.json") -}}
    {{- fail (printf "OpenBao vaultProjection.%s requires projected certificates and rejects inline credentials" $mode) -}}
  {{- end -}}
  {{- if and (eq $mode "reconcile") (not (hasKey $files "catalog.json")) -}}
    {{- $_ := set $files "catalog.json" (dict "version" 1 "subjects" (list) | toJson) -}}
  {{- end -}}
{{- end -}}
{{- $reserved := list "config.json" "openbao-ca.crt" "postgres-ca.crt" "projection.dsn" -}}
{{- if $zot -}}
  {{- $reserved = concat $reserved (list "zot-ca.crt" "zot-password" "zot-registry-token") -}}
{{- end -}}
{{- $filename := `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` -}}
{{- range $key, $value := $files -}}
  {{- if not (and (regexMatch $filename $key) (not (has $key $reserved)) (kindIs "string" $value) (not (empty $value))) -}}
    {{- fail "vaultProjection materialFiles requires nonempty text with simple non-reserved filenames" -}}
  {{- end -}}
{{- end -}}
{{- range $key, $value := $binary -}}
  {{- if not (and (regexMatch $filename $key) (not (has $key $reserved)) (not (hasKey $files $key))
                   (kindIs "string" $value) (not (empty $value)) (eq $value (b64enc (b64dec $value)))) -}}
    {{- fail "vaultProjection materialBinaryFiles requires canonical base64 with distinct non-reserved filenames" -}}
  {{- end -}}
{{- end -}}
{{- $publishedRoles := get $public.workloads $mode -}}
{{- if not (kindIs "map" $publishedRoles) -}}
  {{- fail (printf "vaultProjection.%s is missing from the installed OpenBao cert profile" $mode) -}}
{{- end -}}
{{- $auth := dict -}}
{{- $sources := list -}}
{{- $materialKind := "Secret" -}}
{{- $tlsLeaf := "" -}}
{{- if $bao -}}
  {{- $material := include "iori.vaultProjectionBaoMaterials" (dict "root" $ "mode" $mode "mount" $mount "config" $config
         "roles" $publishedRoles "humanPrimaryReceipt" $humanPrimarySecret) | fromJson -}}
  {{- $auth = $material.auth -}}
  {{- $sources = $material.sources -}}
  {{- $_ := set $files "projection.dsn" $material.dsn -}}
  {{- $materialKind = "ConfigMap" -}}
  {{- if eq $mode "proof" -}}{{- $tlsLeaf = "tls-projection-proof" -}}{{- end -}}
{{- else -}}
{{- $sources = include "iori.vaultProjectionDatabaseSources" (dict "name" $name "cluster" $clusterName) | fromJsonArray -}}
{{- range $field, $purpose := dict "metadata" "metadata" "profileRead" "profile" -}}
  {{- $role := include "iori.vaultProjectionCertificateRole" (dict "mode" $mode "purpose" $purpose "mount" $mount "files" $files "role" (get $publishedRoles $field)) | fromJson -}}
  {{- $certDigest := get $files (printf "%s.crt" $purpose) | trim | sha256sum -}}
  {{- $keyDigest := get $files (printf "%s.key" $purpose) | trim | sha256sum -}}
  {{- if or (hasKey $seenCertificates $certDigest) (hasKey $seenKeys $keyDigest) -}}
    {{- fail "vaultProjection requires four separate cert-login certificates and private keys" -}}
  {{- end -}}
  {{- $_ := set $seenCertificates $certDigest true -}}
  {{- $_ := set $seenKeys $keyDigest true -}}
  {{- $_ := set $auth $field $role -}}
{{- end -}}
{{- end -}}
{{- $_ := set $vault "openBaoCertificateAuth" $auth -}}
{{- $_ := set $vault "caFile" (printf "%s/openbao-ca.crt" $mount) -}}
{{- $_ := set $config "database" (dict "dsnFile" (printf "%s/projection.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount)) -}}
{{- if eq $mode "proof" -}}
  {{- if not $bao -}}
    {{- range list "tls.crt" "tls.key" "client-ca.crt" -}}
      {{- if not (hasKey $files .) -}}
        {{- fail "vaultProjection.proof.materialFiles requires tls.crt, tls.key and client-ca.crt" -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := set $config.proof "listen" (dict "address" (printf ":%s" (include "iori.vaultProjectionProofPort" $)) "certificateFile" (printf "%s/tls.crt" $mount)
                "keyFile" (printf "%s/tls.key" $mount) "clientCAFile" (printf "%s/client-ca.crt" $mount)) -}}
{{- else -}}
  {{- if not (hasKey $files "catalog.json") -}}
    {{- fail "vaultProjection.reconcile.materialFiles requires catalog.json" -}}
  {{- end -}}
  {{- $catalog := mustFromJson (get $files "catalog.json") -}}
  {{- if not (and (kindIs "map" $catalog) (eq (toString $catalog.version) "1") (kindIs "slice" $catalog.subjects)
                   (eq (len $catalog.subjects) (len $subjects))) -}}
    {{- fail "vaultProjection reconcile catalog must cover the exact registered subject inventory" -}}
  {{- end -}}
  {{- $catalogSubjects := dict -}}
  {{- range $subject := $catalog.subjects -}}
    {{- if not (and (kindIs "map" $subject) (kindIs "string" $subject.subjectId) (has $subject.subjectId $subjects)
                   (not (hasKey $catalogSubjects $subject.subjectId)) (kindIs "slice" $subject.candidates)) -}}
      {{- fail "vaultProjection reconcile catalog requires unique registered subjects and explicit candidates" -}}
    {{- end -}}
    {{- $_ := set $catalogSubjects $subject.subjectId true -}}
  {{- end -}}
  {{- $_ := set $config "catalogFile" (printf "%s/catalog.json" $mount) -}}
{{- end -}}
{{- $_ := set $files "openbao-ca.crt" (get $readback.trust "openbao-ca.crt") -}}
{{- $egressPeers := $input.additionalEgressPeers -}}
{{- if $zot -}}
  {{- $files = mergeOverwrite $files $zot.files -}}
  {{- $egressPeers = append $egressPeers (dict "origin" $zot.config.origin "namespace" "prt-zot"
      "podLabels" (dict "app.kubernetes.io/name" "zot" "app.kubernetes.io/instance" "zot")) -}}
{{- end -}}
{{- $extra := include "iori.vaultProjectionExtraEgress" (dict "root" $ "mode" $mode "config" $config "peers" $egressPeers "apiOrigin" $apiOrigin) | fromJsonArray -}}
{{- $network := dict "root" $ "mode" $mode "clusterName" $clusterName "extra" $extra -}}
{{- $egress := include "iori.vaultProjectionEgressRules" $network | fromYamlArray -}}
{{- $ingress := list -}}
{{- if eq $mode "proof" -}}
  {{- $ingress = include "iori.vaultProjectionProofPeers" (dict "root" $ "proof" $config.proof) | fromJsonArray -}}
{{- end -}}
{{- if $zot -}}
  {{- $sources = concat $sources $zot.projectedSources -}}
{{- end -}}
{{- $_ := set $profiles $mode (dict "name" $name "mode" (printf "vault-projection-%s" $mode) "config" $config
    "mount" $mount "image" $projection.image "revision" $projection.sourceRevision "imagePullSecrets" $projection.imagePullSecrets
    "files" $files "binaryFiles" $binary "resources" $input.resources "projectedSources" $sources "materialKind" $materialKind "tlsLeaf" $tlsLeaf
    "ingressPeers" $ingress "egress" $egress "humanPrimarySecret" $humanPrimarySecret "humanVaultSecret" $humanVaultSecret) -}}
{{- end -}}
{{- dict "profiles" $profiles "readback" $readback "cluster" $clusterName | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionBaoMaterials" -}}
{{- $root := .root -}}
{{- $mode := .mode -}}
{{- $mount := .mount -}}
{{- $config := .config -}}
{{- $auth := dict "issuerCAFile" (printf "%s/projection-client.ca.crt" $mount) -}}
{{- $leaves := dict -}}
{{- $keys := dict -}}
{{- $authorities := dict "projection-client.ca.crt" "projection-client" "backend-servers-ca.crt" "backend-servers" -}}
{{- range $field, $purpose := dict "metadata" "metadata" "profileRead" "profile" -}}
  {{- $name := printf "iori-projection-%s-%s" $mode $purpose -}}
  {{- $role := get $.roles $field -}}
  {{- if not (and (kindIs "map" $role) (eq $role.role $name) (eq $role.policy $name) (eq $role.commonName $name)) -}}
    {{- fail (printf "OpenBao vaultProjection.%s requires the installed %s certificate role" $mode $purpose) -}}
  {{- end -}}
  {{- $_ := set $auth $field (dict "role" $name "policy" $name "certificateFile" (printf "%s/%s.crt" $mount $purpose)
        "keyFile" (printf "%s/%s.key" $mount $purpose)) -}}
  {{- $_ := set $leaves $purpose $name -}}
{{- end -}}
{{- $peers := dict "candidate" $config.candidateAuthority "runtime" $config.runtimeBindingAuthority
                   "wal" $config.wal.owner "fence" (dig "nativeWorkloads" "fence" (dict) $config) -}}
{{- range $peer, $owner := $peers -}}
  {{- if $owner -}}
    {{- $name := printf "%s-to-%s" $mode $peer -}}
    {{- $tls := dict "caFile" (printf "%s/backend-servers-ca.crt" $mount)
        "certificateFile" (printf "%s/%s.crt" $mount $name) "keyFile" (printf "%s/%s.key" $mount $name) -}}
    {{- if and $owner.tls (not (deepEqual $owner.tls $tls)) -}}
      {{- fail (printf "OpenBao vaultProjection.%s requires the exact projected mTLS identity for %s" $mode $peer) -}}
    {{- end -}}
    {{- $_ := set $owner "tls" $tls -}}
    {{- $_ := set $leaves $name $name -}}
  {{- end -}}
{{- end -}}
{{- if eq $mode "proof" -}}
  {{- $_ := set $leaves "tls" "projection-proof" -}}
  {{- $_ := set $authorities "client-ca.crt" "proof-client" -}}
  {{- if $config.proof.callers -}}
    {{- $signing := $config.proof.signingKey | default dict -}}
    {{- $seed := "vault-projection-proof-signing.seed" -}}
    {{- $seedPath := printf "%s/%s" $mount $seed -}}
    {{- $id := `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` -}}
    {{- if not (and (kindIs "map" $signing) (regexMatch $id ($signing.issuer | default ""))
                     (regexMatch $id ($signing.keyId | default ""))
                     (eq ($signing.seedFile | default $seedPath) $seedPath)) -}}
      {{- fail "OpenBao vaultProjection.proof requires the exact projected proof signing key" -}}
    {{- end -}}
    {{- $_ := set $signing "seedFile" $seedPath -}}
    {{- $_ := set $config.proof "signingKey" $signing -}}
    {{- $_ := set $keys $seed "vault-projection-proof-signing" -}}
    {{- if $root.Values.vaultRoute.enabled -}}
      {{- $pins := include "iori.baoPublicPins" $root | fromJson -}}
      {{- $route := mustFromJson (required "vaultRoute.configurationJSON is required" $root.Values.vaultRoute.configurationJSON) -}}
      {{- $key := dig "projection" "key" (dict) $route -}}
      {{- if not (and (eq $key.issuer $signing.issuer) (eq $key.keyId $signing.keyId)
                      (eq $key.publicKey (get $pins "vault-projection-proof-signing.ed25519"))) -}}
        {{- fail "OpenBao vaultProjection.proof and Vault route require the same installed proof signing key" -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $db := include "iori.baoAdapterDatabase" (dict "root" $root "role" (printf "vault-projection-%s" $mode) "mount" $mount) | fromJson -}}
{{- $sources := concat $db.sources (include "iori.baoProxyTLS" (dict "root" $root "leaves" $leaves
                                 "authorities" $authorities "keys" $keys) | fromJsonArray) -}}
{{- with .humanPrimaryReceipt -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" . "items" (list (dict "key" "client-id" "path" "human-primary-client-id")))) -}}
{{- end -}}
{{- dict "auth" $auth "dsn" $db.dsn "sources" $sources | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionCertificateRole" -}}
{{- $role := .role -}}
{{- $name := printf "iori-projection-%s-%s" .mode .purpose -}}
{{- $pem := get .files (printf "%s.crt" .purpose) -}}
{{- $key := get .files (printf "%s.key" .purpose) -}}
{{- if not (and (kindIs "map" $role) (eq $role.role $name) (eq $role.policy $name)
                 (kindIs "string" $role.certificate)
                 (kindIs "string" $key) (not (empty (trim $key)))
                 (kindIs "string" $pem) (hasPrefix "-----BEGIN CERTIFICATE-----" (trim $pem))
                 (eq (trim $role.certificate) (trim $pem))) -}}
  {{- fail (printf "vaultProjection.%s requires the installed OpenBao cert role and matching %s certificate and key" .mode .purpose) -}}
{{- end -}}
{{- dict "role" $name "policy" $name
       "certificateFile" (printf "%s/%s.crt" .mount .purpose) "keyFile" (printf "%s/%s.key" .mount .purpose) | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionExtraEgress" -}}
{{- $origins := dict -}}
{{- $owners := list .config.runtimeBindingAuthority .config.databaseBindingAuthority -}}
{{- with .config.nativeWorkloads -}}
  {{- $owners = concat $owners (list .fence .registry) -}}
{{- end -}}
{{- range .config.workloads -}}
  {{- $owners = append $owners .planOwner -}}
  {{- with .deployment -}}
    {{- $owners = concat $owners (list .profileOwner .fenceOwner) -}}
    {{- with .controller -}}
      {{- $owners = append $owners .connection -}}
    {{- end -}}
    {{- with .managedAcl -}}
      {{- if $.config.proof -}}
        {{- fail "managed Deployment ACL belongs to the reconcile profile" -}}
      {{- end -}}
      {{- $owners = append $owners .registry -}}
    {{- end -}}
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
{{- if and .root .root.Values.proxy.fence.enabled (or (eq .mode "reconcile") .config.nativeWorkloads) -}}
  {{- $readbackOrigin := include "iori.workloadFenceReadbackOrigin" .root -}}
  {{- $explicitPortOrigin := printf "%s:443" $readbackOrigin -}}
  {{- $reader := ternary "projectionProof" "aclController" (eq .mode "proof") -}}
  {{- $aclReader := hasKey .root.Values.proxy.fence.readers $reader -}}
  {{- if and (or (hasKey $origins $readbackOrigin) (hasKey $origins $explicitPortOrigin)) (not $aclReader) -}}
    {{- if eq .mode "reconcile" -}}
      {{- fail "the ACL controller requires its exact proxy.fence reader role" -}}
    {{- end -}}
    {{- fail "the native ACL profile requires its exact proxy.fence reader role" -}}
  {{- end -}}
  {{- if $aclReader -}}
    {{- $peer := dict "podSelector" (dict "matchLabels" (include "iori.workloadFenceReadbackLabels" .root | fromJson)) -}}
    {{- $port := dict "protocol" "TCP" "port" (include "iori.workloadFenceReadbackPort" .root | int) -}}
    {{- $rules = append $rules (dict "to" (list $peer) "ports" (list $port)) -}}
    {{- $_ := unset $origins $readbackOrigin -}}
    {{- $_ := unset $origins $explicitPortOrigin -}}
  {{- end -}}
{{- end -}}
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
restartPolicy: Always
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
{{- if and (eq .mode "reconcile") (not .openBaoReadback) }}
initContainers:
  - name: openbao-readback
    image: docker.io/library/python:3.13-alpine@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d
    imagePullPolicy: IfNotPresent
    command: ["python3", "-IB", "/etc/iori-run/publish.py"]
    env:
      - {name: IORI_PROJECTION_KUBE_IP, value: {{ .projection.readback.apiServerIP | quote }}}
      - {name: IORI_PROJECTION_RELEASE, value: {{ .release | quote }}}
      - {name: IORI_PROJECTION_INPUT_DIGEST, value: {{ .readback.digest | quote }}}
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: [ALL]}
    resources:
      requests: {cpu: 20m, memory: 24Mi}
      limits: {cpu: 200m, memory: 96Mi}
    volumeMounts:
      - {name: verifier-scripts, mountPath: /etc/iori-run, readOnly: true}
      - {name: verifier-trust, mountPath: /etc/iori-trust, readOnly: true}
      - {name: verifier-identity, mountPath: /etc/iori-verifier, readOnly: true}
      - {name: verifier-kubernetes, mountPath: /etc/iori-kube, readOnly: true}
      - {name: openbao-readback, mountPath: /run/iori/openbao-readback, readOnly: true}
      {{- if .humanVaultSecret }}
      - {name: verifier-vault-oauth, mountPath: /etc/iori-vault-oauth, readOnly: true}
      {{- end }}
{{- end }}
containers:
  - name: iori-vault-projection-owner
    image: {{ .projection.image | quote }}
    imagePullPolicy: IfNotPresent
    args: [--mode, {{ .mode | quote }}, --config, {{ printf "%s/config.json" .mount | quote }}{{ if eq .mode "reconcile" }}, --interval, "30s"{{ end }}
           {{- with .readiness }}, --readiness-file, {{ . | quote }}{{- end }}]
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
    {{- else if .readiness }}
    readinessProbe:
      exec:
        command: ["/iori-vault-projection-owner", readiness, --file, {{ .readiness | quote }}, --max-age, "2m"]
      periodSeconds: 5
      timeoutSeconds: 2
      failureThreshold: 1
    {{- end }}
    volumeMounts:
      - {name: material, mountPath: {{ .mount | quote }}, readOnly: true}
      - {name: openbao-readback, mountPath: /run/iori/openbao-readback, readOnly: true}
      {{- with .readiness }}
      - {name: reconcile-ops, mountPath: {{ dir . | quote }}}
      {{- end }}
volumes:
  - name: material
    projected:
      defaultMode: 0440
      sources: {{ toYaml .projectedSources | nindent 8 }}
        {{- if not .openBaoReadback }}
        {{- with .humanPrimarySecret }}
        - secret:
            name: {{ . | quote }}
            items: [{key: client-id, path: human-primary-client-id}]
        {{- end }}
        {{- end }}
  - name: openbao-readback
    configMap:
      name: openbao-iori-projection-cert-profile
      defaultMode: 0440
      optional: {{ and (eq .mode "reconcile") (not .openBaoReadback) }}
      items: [{key: profile.json, path: profile.json}]
{{- if .readiness }}
  - name: reconcile-ops
    emptyDir: {medium: Memory, sizeLimit: 1Mi}
{{- end }}
{{- if and (eq .mode "reconcile") (not .openBaoReadback) }}
  {{- with .humanVaultSecret }}
  - name: verifier-vault-oauth
    secret:
      secretName: {{ . | quote }}
      defaultMode: 0440
      items: [{key: client-id, path: client-id}]
  {{- end }}
  - name: verifier-scripts
    configMap:
      name: iori-vault-projection-readback-scripts
      defaultMode: 0440
  - name: verifier-trust
    configMap:
      name: iori-vault-projection-readback-trust
      defaultMode: 0440
  - name: verifier-identity
    secret:
      secretName: iori-vault-projection-readback-tls
      defaultMode: 0440
  - name: verifier-kubernetes
    projected:
      defaultMode: 0440
      sources:
        - serviceAccountToken: {path: token, expirationSeconds: 600}
        - configMap:
            name: kube-root-ca.crt
            items: [{key: ca.crt, path: ca.crt}]
{{- end }}
{{- end -}}
