{{- define "iori.nativeJobCreatorUID" -}}
{{- $account := lookup "v1" "ServiceAccount" "kube-system" "job-controller" | default dict -}}
{{- $meta := $account.metadata | default dict -}}
{{- if not (and (eq $account.apiVersion "v1") (eq $account.kind "ServiceAccount")
    (eq $meta.namespace "kube-system") (eq $meta.name "job-controller") (not $meta.deletionTimestamp)
    (regexMatch `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` ($meta.uid | default ""))) -}}
  {{- fail "nativeJobs requires the existing Kubernetes Job controller ServiceAccount with a confirmed UID" -}}
{{- end -}}
{{- $meta.uid -}}
{{- end -}}

{{- define "iori.nativeJobRuntimeCoordinates" -}}
{{- $controller := mustFromJson (get .Values.assignmentController.materialFiles "config.json" | default "{}") -}}
{{- $iori := $controller.iori | default dict -}}
{{- if not (and (eq $controller.installationId "iori-mvp")
    (regexMatch `^sva[0-9a-hjkmnp-tv-z]{17}$` ($iori.controllerId | default ""))
    (regexMatch `^acc[0-9a-hjkmnp-tv-z]{17}$` ($iori.accountId | default ""))) -}}
  {{- fail "nativeJobs requires the installed assignment controller federation" -}}
{{- end -}}
{{- dict "controllerId" $iori.controllerId "controllerHomeAccountId" $iori.accountId
    "podCreatorUid" (include "iori.nativeJobCreatorUID" .) | mustToJson -}}
{{- end -}}

{{- define "iori.nativeJobDatabase" -}}
{{- $mount := printf "/var/run/iori/job-%s" . -}}
{{- dict "dsnFile" (printf "%s/%s.dsn" $mount .) "caFile" (printf "%s/postgres-ca.crt" $mount) | mustToJson -}}
{{- end -}}

{{- define "iori.nativeJobPlanOwner" -}}
{{- $root := .root -}}
{{- $mount := .mount -}}
{{- $projection := .config -}}
{{- $native := $projection.nativeWorkloads -}}
{{- $guard := mustFromJson $root.Values.proxy.workloadGuard.configurationJSON -}}
{{- $coordinates := deepCopy $native.job -}}
{{- if not (and $root.Values.proxy.workloadGuard.enabled $root.Values.proxy.workloadDelivery.enabled
    (eq $guard.proof.profileDigest $root.Values.kindApplication.deliveryProfile)
    (eq $projection.proof.runtimePlanPolicyCallerUri "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal")) -}}
  {{- fail "nativeJobs requires the installed protected delivery and pinned runtime ACL reader" -}}
{{- end -}}
{{- $kubeMount := "/var/run/iori/vault-workload-route" -}}
{{- $server := include "iori.kubernetesAPI" $root.Values.proxy.fence.kubernetes | mustFromJson -}}
{{- $kube := dict "origin" $server.origin "caFile" (printf "%s/kube-ca.crt" $kubeMount)
                  "readTokenFile" (printf "%s/kube-token" $kubeMount) -}}
{{- $render := merge (dict "podCreator" "system:serviceaccount:kube-system:job-controller"
    "podCreatorUid" $coordinates.podCreatorUid) (pick $native.render "carrierImage" "runtimeClassName" "runAsUser" "runAsGroup") -}}
{{- $material := dict "clusterId" "iori-kind" "kubernetes" $kube "ioriKvMount" $projection.vault.kvMount
    "kanameOrigin" $guard.kanameIssuer "issuer" $guard.kanameIssuer "vaultOrigin" $projection.vault.origin "vaultNamespace" ""
    "protectedOwnerOrigin" (include "iori.workloadDeliveryOrigin" $root) -}}
{{- $activation := dict "installationId" "iori-mvp" "clusterId" "iori-kind" "kubernetes" $kube
    "admissionCaFile" (printf "%s/job-admission-ca.crt" $mount) "podCreatorUid" $coordinates.podCreatorUid
    "database" (include "iori.nativeJobDatabase" "activation" | mustFromJson) "wal" $projection.wal "timeout" "3s" -}}
{{- merge (omit $coordinates "podCreatorUid") (dict "profileId" $guard.proof.profileId "profileDigest" $guard.proof.profileDigest "kubernetesVersion" "v1.37.0"
    "controllerSpkiFile" (printf "%s/iori-controller-to-proxy-client.spki.sha256" $mount)
    "deliveryReaderSpkiFile" (printf "%s/iori-proxy-internal-client.spki.sha256" $mount)
    "deliveryCaFile" (printf "%s/backend-servers-ca.crt" $mount)
    "target" $projection.runtimeBindingAuthority "database" (include "iori.nativeJobDatabase" "plan" | mustFromJson)
    "material" $material "registry" $native.registry "render" $render "activation" $activation) | mustToJson -}}
{{- end -}}

{{- define "iori.nativeJobPlanPublicSources" -}}
{{- list
  (dict "configMap" (dict "name" "iori-certificates-public" "items" (list
    (dict "key" "iori-controller-to-proxy-client.spki.sha256" "path" "iori-controller-to-proxy-client.spki.sha256")
    (dict "key" "iori-proxy-internal-client.spki.sha256" "path" "iori-proxy-internal-client.spki.sha256"))))
  (dict "secret" (dict "name" (include "iori.baoCertificateSecret" "native-admission") "items" (list
    (dict "key" "ca.crt" "path" "job-admission-ca.crt")))) | mustToJson -}}
{{- end -}}
