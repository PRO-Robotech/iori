{{- define "iori.vaultProjectionLabels" -}}
{{- dict "app.kubernetes.io/name" "iori-vault-projection-owner" "app.kubernetes.io/instance" (printf "iori-vault-projection-%s" .) "app.kubernetes.io/component" (printf "vault-projection-%s" .) | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionProofInProxy" -}}
{{- if and .Values.vaultProjection.enabled (include "iori.singleReleaseKindDatabase" .) -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.vaultProjectionReadbackVolume" -}}
{{- dict "name" "openbao-readback" "configMap" (dict "name" "openbao-iori-projection-profile"
    "optional" . "defaultMode" 288 "items" (list (dict "key" "profile.json" "path" "profile.json"))) | toJson -}}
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

{{- define "iori.vaultProjectionEgressRules" -}}
{{- $root := .root -}}
{{- $mode := .mode -}}
{{- $clusterName := .clusterName -}}
{{- $walWorkload := include "iori.walOwnerWorkload" $root -}}
{{- $extra := .extra }}
{{- if eq $mode "proof" }}
- to:
    - podSelector:
        matchLabels: {cnpg.io/cluster: {{ $clusterName | quote }}}
  ports: [{protocol: TCP, port: 5432}]
{{- end }}
- to:
    - podSelector:
        matchLabels: {app.kubernetes.io/name: iori-api, app.kubernetes.io/instance: iori-api}
  ports: [{protocol: TCP, port: {{ ternary 11444 11443 (eq $mode "reconcile") }}}]
{{- if eq $mode "proof" }}
- to:
    - podSelector:
        matchLabels: {{ include "iori.walOwnerLabels" $walWorkload | fromJson | toYaml | nindent 10 }}
  ports: [{protocol: TCP, port: {{ include "iori.walOwnerPort" $walWorkload }}}]
{{- else }}
{{- $kube := include "iori.kubernetesAPI" $root.Values.proxy.fence.kubernetes | fromJson }}
{{- $kube.egress | toYaml | nindent 0 }}
- to:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: prt-openbao}
      podSelector:
        matchLabels: {app.kubernetes.io/name: openbao, app.kubernetes.io/instance: openbao, component: server}
  ports: [{protocol: TCP, port: 8200}]
{{- end }}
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
{{- end }}
{{- with $extra }}
{{- . | toYaml | nindent 0 }}
{{- end }}
{{- end -}}

{{- define "iori.vaultProjectionProfiles" -}}
{{- $projection := .Values.vaultProjection -}}
{{- $namespace := .Release.Namespace -}}
{{- $wal := .Values.walOwner | default dict -}}
{{- if not (include "iori.vaultProjectionProofInProxy" .) -}}
  {{- fail "vaultProjection requires the prt-iori/iori Kind release with the native API, proof listener and WAL owner in iori-proxy" -}}
{{- end -}}
{{- if not (hasKey ($wal.allowedCallers | default dict) "proxy") -}}
  {{- fail "vaultProjection requires a pinned proxy WAL reader" -}}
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
{{- $clusterName := .Values.postgresql.name -}}
{{- $cluster := include "iori.kindDatabaseDefinition" . | mustFromJson -}}
{{- $dbRefs := dig "spec" "bootstrap" "initdb" "postInitApplicationSQLRefs" "configMapRefs" (list) ($cluster | default dict) -}}
{{- if not (and $cluster (not $cluster.metadata.deletionTimestamp)
                 (has (dict "name" "iori-vault-projection-ledger-init" "key" "journal.sql") $dbRefs)) -}}
  {{- fail "vaultProjection requires the installed CNPG projection ledger" -}}
{{- end -}}
{{- $readback := include "iori.vaultProjectionReadbackInputs" . | fromJson -}}
{{- $public := $readback.expected -}}
{{- $subjects := $readback.subjects -}}
{{- if not (and (eq (toString $public.version) "3") (eq $public.authMount "k8s-kind") $public.closedBootstrap
                $public.humanIdentityLookup $public.humanRoleActivation (empty $subjects)) -}}
  {{- fail "OpenBao vaultProjection requires the verified v3 bootstrap profile with an empty subject inventory" -}}
{{- end -}}
{{- $openbaoOrigin := "https://openbao.prt-openbao.svc.cluster.local:8200" -}}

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
{{- $controllerProof := dict -}}
{{- range $mode := list "proof" "reconcile" -}}
{{- $apiOrigin := printf "https://iori-api-projection.prt-iori.svc.cluster.local:%d" (ternary 11444 11443 (eq $mode "reconcile")) -}}
{{- $name := printf "iori-vault-projection-%s" $mode -}}
{{- $mount := printf "/run/iori/vault-projection-%s" $mode -}}
{{- $input := get $projection $mode -}}
{{- $config := mustFromJson (required (printf "vaultProjection.%s.configurationJSON is required" $mode) $input.configurationJSON) -}}
{{- if not (and (kindIs "map" $config) (eq (toString $config.version) "1") (eq $config.installationId $.Values.installationId)
                 (kindIs "map" $config.vault) (eq $config.vault.origin $openbaoOrigin) (kindIs "map" $config.vault.openBao)
                 (or (and (eq $mode "proof") (eq (dig "wal" "owner" "origin" "" $config) $walOrigin) (eq (dig "wal" "profile" "" $config) "kind-single-node") (not $config.acl))
                     (and (eq $mode "reconcile") (not (hasKey $config "wal")) (not (hasKey $config "database"))
                          (not $config.databaseBindingAuthority) (not $config.databasePreparationAuthority)
                          (not (hasKey ($config.nativeWorkloads | default dict) "fence")) (eq $config.acl.privateAudience $apiOrigin)))) -}}
  {{- fail (printf "vaultProjection.%s must match this installation and the native OpenBao and Kind WAL endpoints" $mode) -}}
{{- end -}}
{{- $vault := $config.vault -}}
{{- if or (hasKey $vault "metadataTokenFile") (hasKey $vault "profileReadTokenFile") (hasKey $vault "openBaoCertificateAuth") (hasKey $vault "openBaoKubernetesAuth")
          (hasKey $vault "openBaoReadbackFile") (hasKey $vault "openBaoReadbackSubjects") -}}
  {{- fail "vaultProjection reads Kubernetes authentication from the installed OpenBao profile and forbids static token files" -}}
{{- end -}}
{{- $jwt := $vault.openBao -}}
{{- $projectedJWKSCA := include "iori.useProjectedPins" $ -}}
{{- if or (hasKey $jwt "jwksCaFile") (hasKey $jwt "jwksCaSha256") (and $projectedJWKSCA (hasKey $jwt "jwksCaPem")) -}}
  {{- fail "vaultProjection JWKS CA file and digest must come from the installed Kaname trust" -}}
{{- end -}}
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
{{- if $projectedJWKSCA -}}
  {{- $_ := set $jwt "jwksCaFile" (printf "%s/kaname-jwks-ca.crt" $mount) -}}
{{- end -}}
{{- $_ := set $vault "openBaoReadbackFile" "/run/iori/openbao-readback/profile.json" -}}
{{- $_ := set $vault "openBaoReadbackSubjects" $subjects -}}
{{- $humanPrimaryReceipt := "" -}}
{{- if hasKey $config "humanPrimaryClientIdFile" -}}
  {{- fail "vaultProjection projects the enrolled primary OAuth client ID" -}}
{{- end -}}
{{- if and (eq $mode "reconcile") (hasKey $jwt "humanTokenPolicies") -}}
  {{- $cli := include "iori.apiCLILogin" $ | fromJson -}}
  {{- $humanPrimaryReceipt = dig "primary" "receiptName" "" $cli -}}
  {{- if not $humanPrimaryReceipt -}}
    {{- fail "human Vault projection requires the enrolled primary OAuth client" -}}
  {{- end -}}
  {{- $_ := set $config "humanPrimaryClientIdFile" (printf "%s/human-primary-client-id" $mount) -}}
{{- end -}}
{{- $authority := dig "candidateAuthority" "origin" "" $config -}}
{{- if eq $mode "proof" -}}
  {{- if not (and (kindIs "map" $config.proof) $config.proof (not $config.catalogFile)
                   (or (not $authority) (eq $authority $apiOrigin))
                   (or (not $config.proof.callers) (eq $authority $apiOrigin))) -}}
    {{- fail "vaultProjection.proof requires its proof profile and the projection API for actor candidates" -}}
  {{- end -}}
  {{- if hasKey $config.proof "controllerObservation" -}}
    {{- fail "Helm owns proof.controllerObservation" -}}
  {{- end -}}
  {{- $_ := set $config.proof "controllerObservation" true -}}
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
    {{- $sameProxy := and (eq $uris.plan "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal") (has $uris.plan ($config.proof.callers | default list))
                         (ne $uris.plan $config.proof.planPolicyCallerUri) (not (has $uris.plan ($config.proof.workloadCallers | default list))) -}}
    {{- if or (and (has $uris.plan $otherCallers) (not $sameProxy)) (has $uris.target $otherCallers) -}}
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
    {{- $zot = include "iori.nativeZotRegistry" (dict "root" $ "mount" $mount "namespace" $.Release.Namespace) | fromJson -}}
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
  {{- $readerRole := "api" -}}
  {{- if eq $mode "proof" -}}
    {{- $readerRole = "proxy" -}}
    {{- if not (and $config.proof.planPolicyCallerUri $apiNative.proofCallerUri
                    $.Values.assignmentController.enabled (include "iori.vaultProjectionProofInProxy" $)) -}}
      {{- fail "native plan policy requires the controller and the Iori proxy with its pinned API reader" -}}
    {{- end -}}
  {{- end -}}
  {{- if not (and (not $config.workloads) $.Values.api.enabled
                  $fenceProfile.enabled (get $fenceProfile.readers $readerRole)
                  (eq (dig "runtimeBindingAuthority" "origin" "" $config) $apiOrigin)) -}}
    {{- fail "native ACL requires the installed API for reconciliation and the proxy for proof" -}}
  {{- end -}}
  {{- $fence := .fence | default dict -}}
  {{- if or (hasKey . "clusterId") (hasKey . "targetId") (hasKey $fence "origin") -}}
    {{- fail "proxy.fence supplies the native ACL workload cluster, target and fence origin" -}}
  {{- end -}}
  {{- $_ := set . "clusterId" $fenceProfile.clusterId -}}
  {{- $_ := set . "targetId" $fenceProfile.targetId -}}
  {{- if include "iori.nativeJobsEnabled" $ -}}
    {{- $_ := set . "job" (include "iori.nativeJobRuntimeCoordinates" $ | mustFromJson) -}}
  {{- end -}}
  {{- if eq $mode "proof" -}}
    {{- $_ := set $fence "origin" (include "iori.workloadFenceReadbackOrigin" $) -}}
    {{- $_ := set . "fence" $fence -}}
  {{- end -}}
{{- end -}}
{{- $files := deepCopy $input.materialFiles -}}
{{- $binary := $input.materialBinaryFiles -}}
{{- if not (and (kindIs "map" $files) (kindIs "map" $binary)) -}}
  {{- fail "vaultProjection materialFiles and materialBinaryFiles must map filenames to contents" -}}
{{- end -}}
  {{- if or $binary (and (eq $mode "proof") $files) (without (keys $files) "catalog.json") -}}
    {{- fail (printf "OpenBao vaultProjection.%s requires projected certificates and rejects inline credentials" $mode) -}}
  {{- end -}}
  {{- if and (eq $mode "reconcile") (not (hasKey $files "catalog.json")) -}}
    {{- $_ := set $files "catalog.json" (dict "version" 1 "subjects" (list) | toJson) -}}
  {{- end -}}
{{- $reserved := list "config.json" "openbao-ca.crt" "postgres-ca.crt" "postgres-client.crt" "postgres-client.key" "projection.dsn" -}}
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
  {{- fail (printf "vaultProjection.%s is missing from the installed OpenBao Kubernetes profile" $mode) -}}
{{- end -}}
{{- $tlsLeaf := "" -}}
  {{- $material := include "iori.vaultProjectionBaoMaterials" (dict "root" $ "mode" $mode "mount" $mount "config" $config
         "roles" $publishedRoles "humanPrimaryReceipt" $humanPrimaryReceipt) | fromJson -}}
{{- $auth := $material.auth -}}
{{- $sources := $material.sources -}}
  {{- if eq $mode "proof" -}}{{- $_ := set $files "projection.dsn" $material.dsn -}}{{- end -}}
  {{- if eq $mode "proof" -}}{{- $tlsLeaf = "tls-iori-proxy-server" -}}{{- end -}}
{{- $_ := set $vault "openBaoKubernetesAuth" $auth -}}
{{- $_ := set $vault "caFile" (printf "%s/openbao-ca.crt" $mount) -}}
{{- if eq $mode "proof" -}}
  {{- $controllerSources := $material.controllerSources -}}
  {{- $controllerFiles := dict -}}
  {{- if $projectedJWKSCA -}}
    {{- $controllerSources = concat $controllerSources (include "iori.caIssuerSources" (dict "openbao-ca.crt" "openbao-server") | fromJsonArray) -}}
  {{- else -}}
    {{- $_ := set $controllerFiles "openbao-ca.crt" (get $readback.trust "openbao-ca.crt") -}}
  {{- end -}}
  {{- $controllerProof = dict "name" "iori-controller-vault-projection-proof" "mount" $mount "materialKind" "ConfigMap"
      "config" (pick $config "version" "installationId" "timeout" "vault") "files" $controllerFiles "projectedSources" $controllerSources -}}
  {{- /* No mount, cert-login role or bootstrap receipt is consumed by the proxy. */ -}}
  {{- $publicVault := pick $vault "origin" "namespace" "kvMount" "databaseKvMounts" "profileDigest" -}}
  {{- $_ := set $publicVault "openBao" (pick $jwt "issuer") -}}
  {{- $_ := set $config "vault" $publicVault -}}
{{- end -}}
{{- if eq $mode "proof" -}}
  {{- $_ := set $config "database" (dict "dsnFile" (printf "%s/projection.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount)) -}}
  {{- if include "iori.nativeJobsEnabled" $ -}}
    {{- $_ := set $config.proof "nativeJobs" (include "iori.nativeJobPlanOwner" (dict "root" $ "mount" $mount "config" $config) | mustFromJson) -}}
    {{- $sources = concat $sources (include "iori.nativeJobPlanPublicSources" $ | fromJsonArray) -}}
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
{{- if eq $mode "reconcile" -}}
  {{- if ($.Values.kindApplication | default dict).enabled -}}
    {{- $sources = concat $sources (include "iori.caIssuerSources" (dict "openbao-ca.crt" "openbao-server") | fromJsonArray) -}}
  {{- else -}}
    {{- $_ := set $files "openbao-ca.crt" (get $readback.trust "openbao-ca.crt") -}}
  {{- end -}}
{{- end -}}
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
    "files" $files "binaryFiles" $binary "resources" $input.resources "projectedSources" $sources "materialKind" "ConfigMap" "tlsLeaf" $tlsLeaf
    "ingressPeers" $ingress "egress" $egress) -}}
{{- end -}}
{{- dict "profiles" $profiles "readback" $readback "cluster" $clusterName "controllerProof" $controllerProof | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionBaoMaterials" -}}
{{- $root := .root -}}
{{- $mode := .mode -}}
{{- $mount := .mount -}}
{{- $config := .config -}}
{{- $auth := dict "metadataTokenFile" (printf "%s/metadata.jwt" $mount) "profileTokenFile" (printf "%s/profile.jwt" $mount) -}}
{{- $leaves := dict -}}
{{- $keys := dict -}}
{{- $authorities := dict "backend-servers-ca.crt" "backend-servers" -}}
{{- $tokens := list -}}
{{- $account := ternary "iori-api" "iori-vault-projection-reconcile" (eq $mode "proof") -}}
{{- range $field, $purpose := dict "metadata" "metadata" "profileRead" "profile" -}}
  {{- $name := printf "iori-projection-%s-%s" $mode $purpose -}}
  {{- $audience := printf "vault://prt-iori/%s" $name -}}
  {{- $binding := dict "role" $name "policy" $name "namespace" "prt-iori" "serviceAccount" $account "audience" $audience -}}
  {{- if not (deepEqual (get $.roles $field) $binding) -}}
    {{- fail (printf "vaultProjection.%s requires the exact OpenBao Kubernetes role %s" $mode $name) -}}
  {{- end -}}
  {{- $tokens = append $tokens (dict "serviceAccountToken" (dict "path" (printf "%s.jwt" $purpose) "expirationSeconds" 600 "audience" $audience)) -}}
{{- end -}}
{{- $controllerSources := list -}}
{{- if eq $mode "proof" -}}
  {{- $controllerSources = $tokens -}}
  {{- if include "iori.useProjectedPins" $root -}}
    {{- $controllerSources = concat $controllerSources (include "iori.caIssuerSources" (dict "kaname-jwks-ca.crt" "kaname-server") | fromJsonArray) -}}
  {{- end -}}
{{- else if include "iori.useProjectedPins" $root -}}
  {{- $_ := set $authorities "kaname-jwks-ca.crt" "kaname-server" -}}
{{- end -}}
{{- if eq $mode "reconcile" -}}
  {{- $acl := $config.acl -}}
  {{- $fed := $acl.federatedCredential -}}
  {{- $api := (mustFromJson (get $root.Values.api.materialFiles "config.json")).vaultProjectionAuthority.aclFederation -}}
  {{- if not (and (eq $acl.accountId $api.accountId) (eq $acl.controllerId $api.serviceAccountId)
         (eq $fed.clientId $api.clientId) (eq $acl.privateAudience $api.audience)
         (eq $fed.kubernetes.serviceAccount "iori-vault-projection-reconcile")
         (not (or $acl.bearerFile $acl.enrolledCredential $acl.connection $fed.issuance $fed.jwks))) -}}
    {{- fail "ACL requires its own enrolled Kaname client, SA and Iori API audience" -}}
  {{- end -}}
  {{- $pin := get (include "iori.kanameServerPins" $root | fromJson) "kaname-server.spki.sha256" -}}
  {{- if not (and (regexMatch `^[a-f0-9]{64}$` $pin) (ne $pin (repeat 64 "0"))) -}}
    {{- fail "ACL requires the published Kaname server SPKI" -}}
  {{- end -}}
  {{- $_ := set $authorities "kaname-ca.crt" "kaname-server" -}}
  {{- range $field, $origin := dict "issuance" "https://kaname.prt-kaname.svc.cluster.local:9096" "jwks" "https://kaname-internal.prt-kaname.svc.cluster.local:9097" -}}
    {{- $_ := set $fed $field (dict "origin" $origin "caFile" (printf "%s/kaname-ca.crt" $mount) "spkiSha256" $pin) -}}
  {{- end -}}
  {{- range $owner := list $config.candidateAuthority $config.runtimeBindingAuthority -}}
    {{- if or $owner.tls (ne $owner.peerUri "spiffe://iori-kind.local/owners/iori-api") (ne $owner.origin $acl.privateAudience) -}}
      {{- fail "ACL requires API server trust without client certificates" -}}
    {{- end -}}
    {{- $_ := set $owner "tls" (dict "caFile" (printf "%s/backend-servers-ca.crt" $mount)) -}}
  {{- end -}}
{{- else -}}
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
    {{- $_ := set $leaves $name (ternary "iori-proxy-to-api-client" "iori-proxy-internal-client" (has $peer (list "candidate" "runtime"))) -}}
  {{- end -}}
{{- end -}}
{{- end -}}
{{- if eq $mode "proof" -}}
  {{- $_ := set $leaves "tls" "iori-proxy-server" -}}
  {{- $_ := set $authorities "client-ca.crt" "proxy-client" -}}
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
{{- $db := dict "sources" (list) "dsn" "" -}}
{{- if eq $mode "proof" -}}
  {{- $db = include "iori.baoAdapterDatabase" (dict "root" $root "role" "vault-projection-proof" "mount" $mount) | fromJson -}}
{{- end -}}
{{- $sources := concat $db.sources (include "iori.baoProxyTLS" (dict "root" $root "leaves" $leaves
                                 "authorities" $authorities "keys" $keys) | fromJsonArray) -}}
{{- if eq $mode "reconcile" -}}
  {{- $sources = concat $sources $tokens -}}
{{- end -}}
{{- with .humanPrimaryReceipt -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" . "items" (list (dict "key" "client-id" "path" "human-primary-client-id")))) -}}
{{- end -}}
{{- dict "auth" $auth "dsn" $db.dsn "sources" $sources "controllerSources" $controllerSources | toJson -}}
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
{{- if and .root .root.Values.proxy.fence.enabled (eq .mode "proof") .config.nativeWorkloads -}}
  {{- $readbackOrigin := include "iori.workloadFenceReadbackOrigin" .root -}}
  {{- $explicitPortOrigin := printf "%s:443" $readbackOrigin -}}
  {{- $reader := "proxy" -}}
  {{- $aclReader := hasKey .root.Values.proxy.fence.readers $reader -}}
  {{- if and (or (hasKey $origins $readbackOrigin) (hasKey $origins $explicitPortOrigin)) (not $aclReader) -}}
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
containers:
  - name: iori-vault-projection-owner
    image: {{ .projection.image | quote }}
    imagePullPolicy: IfNotPresent
    env:
      - name: IORI_CONTROLLER_POD_NAMESPACE
        valueFrom: {fieldRef: {fieldPath: metadata.namespace}}
      - name: IORI_CONTROLLER_POD_NAME
        valueFrom: {fieldRef: {fieldPath: metadata.name}}
      - name: IORI_CONTROLLER_POD_UID
        valueFrom: {fieldRef: {fieldPath: metadata.uid}}
    args: [--mode, "reconcile", --config, {{ printf "%s/config.json" .mount | quote }}, --interval, "30s", --readiness-file, {{ .readiness | quote }}]
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: [ALL]}
    resources: {{ toYaml .resources | nindent 6 }}
    readinessProbe:
      exec:
        command: ["/iori-vault-projection-owner", readiness, --file, {{ .readiness | quote }}, --max-age, "2m"]
      periodSeconds: 5
      timeoutSeconds: 2
      failureThreshold: 1
    volumeMounts:
      - {name: kubernetes, mountPath: /var/run/iori/kubernetes, readOnly: true}
      - {name: material, mountPath: {{ .mount | quote }}, readOnly: true}
      - {name: openbao-readback, mountPath: /run/iori/openbao-readback, readOnly: true}
      - {name: reconcile-ops, mountPath: {{ dir .readiness | quote }}}
volumes:
  - name: kubernetes
    projected:
      defaultMode: 0440
      sources:
        - configMap: {name: kube-root-ca.crt, items: [{key: ca.crt, path: ca.crt}]}
        - serviceAccountToken: {path: token, expirationSeconds: 600, audience: "https://kubernetes.default.svc.cluster.local"}
  - name: material
    projected:
      defaultMode: 0440
      sources: {{ toYaml .projectedSources | nindent 8 }}
  {{- list (include "iori.vaultProjectionReadbackVolume" false | fromJson) | toYaml | nindent 2 }}
  - name: reconcile-ops
    emptyDir: {medium: Memory, sizeLimit: 1Mi}
{{- end -}}
