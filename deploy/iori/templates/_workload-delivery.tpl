{{- define "iori.workloadDeliveryLabels" -}}
{{- $labels := include "iori.walOwnerLabels" "iori-proxy" | fromJson -}}
{{- $_ := set $labels "iori.pro-robotech.io/workload-delivery" "true" -}}
{{- $labels | toJson -}}
{{- end -}}

{{- define "iori.workloadDeliveryPort" -}}
16443
{{- end -}}

{{- define "iori.workloadDeliveryProfile" -}}
{{- $root := .root -}}
{{- $delivery := $root.Values.proxy.workloadDelivery -}}
{{- $guard := .guard.config -}}
{{- $name := "iori-workload-delivery-owner" -}}
{{- $mount := "/var/run/iori/workload-delivery-owner" -}}
{{- $cfg := mustFromJson (required "proxy.workloadDelivery.configurationJSON is required" $delivery.configurationJSON) -}}
{{- if not (and (kindIs "map" $cfg) (eq (toString $cfg.version) "1") (eq $cfg.installationId $guard.installationId)
    (kindIs "map" $cfg.kaname) (kindIs "map" $cfg.tokenReview)
    (kindIs "map" $cfg.guard) (kindIs "map" $cfg.signer)) -}}
  {{- fail "proxy.workloadDelivery requires version 1 and the dedicated Kaname, TokenReview, guard and proof signer settings" -}}
{{- end -}}
{{- range list "clusterId" "vaultProfileDigest" "profileId" "profileDigest" "observationVault" "observation" "nativeObservation"
                "jobIssuance" "kanameTokenCaFile" "listen" "routes" -}}
  {{- if hasKey $cfg . -}}
    {{- fail (printf "Helm supplies workload delivery %s for the installed native guard" .) -}}
  {{- end -}}
{{- end -}}
{{- if not (and (eq $cfg.kanameIssuer $guard.kanameIssuer) (eq $cfg.kaname.audience $guard.kaname.audience)
    (eq $cfg.kaname.iamAddress $guard.kaname.iamAddress) (eq $cfg.kaname.introspectionUrl $guard.kaname.introspectionUrl)
    (or (not $cfg.kaname.sessionRevocation) (eq $cfg.kaname.sessionRevocation.address $guard.kaname.iamAddress))
    (not $cfg.kaname.portalClientId) (not $cfg.kaname.serviceAccountClients)) -}}
  {{- fail "proxy.workloadDelivery must use the installed guard Kaname issuer, audience and internal endpoints" -}}
{{- end -}}
{{- if not (and (regexMatch `^https://[a-zA-Z0-9][a-zA-Z0-9.:-]+$` ($cfg.tokenReview.issuer | default ""))
                (eq (len $cfg.tokenReview) 1)) -}}
  {{- fail "proxy.workloadDelivery.tokenReview requires only the exact Kubernetes issuer and uses the proxy bound API credential" -}}
{{- end -}}
{{- $controller := mustFromJson (get $root.Values.assignmentController.materialFiles "config.json" | default "{}") -}}
{{- $kubeIssuer := dig "iori" "federatedCredential" "kubernetes" "issuer" "" $controller -}}
{{- if and $kubeIssuer (ne $kubeIssuer $cfg.tokenReview.issuer) -}}
  {{- fail "proxy.workloadDelivery.tokenReview issuer must match the controller Kubernetes federation issuer" -}}
{{- end -}}
{{- if or (hasKey $cfg.guard "origin") (ne $cfg.signer.issuer $guard.proof.key.issuer) (ne $cfg.signer.keyId $guard.proof.key.keyId) -}}
  {{- fail "proxy.workloadDelivery uses the installed guard origin and its pinned signer issuer and key ID" -}}
{{- end -}}
{{- if and $guard.observationKvMount (ne $guard.observationKvMount $guard.vault.kvMount) -}}
  {{- fail "proxy.workloadDelivery requires its primary observation mount on the installed workload guard" -}}
{{- end -}}
{{- $receiver := $cfg.guard -}}
{{- $_ := set $receiver "origin" (trimSuffix ":443" $guard.proof.audience) -}}
{{- $_ := unset $cfg "guard" -}}
{{- $signer := $cfg.signer -}}
{{- $_ := unset $cfg "signer" -}}
{{- $_ := set $cfg "routes" (list (dict "kvMount" $guard.vault.kvMount "guard" $receiver
                                        "proofAudience" $guard.proof.audience "signer" $signer)) -}}
{{- $_ := set $cfg "observationVault" (pick $guard.vault "origin" "namespace" "kvMount") -}}
{{- $_ := set $cfg "clusterId" $guard.proof.clusterId -}}
{{- $_ := set $cfg "profileId" $guard.proof.profileId -}}
{{- $_ := set $cfg "profileDigest" $guard.proof.profileDigest -}}
{{- $_ := set $cfg "listen" (dict "certificateFile" (printf "%s/tls.crt" $mount) "keyFile" (printf "%s/tls.key" $mount)) -}}
{{- $_ := set $cfg "kanameTokenCaFile" (printf "%s/kaname-token-ca.crt" $mount) -}}

{{- $files := deepCopy $delivery.materialFiles -}}
{{- $binary := deepCopy $delivery.materialBinaryFiles -}}
{{- $reserved := list "config.json" "kaname-token-ca.crt" -}}
{{- if not (and (kindIs "map" $files) (kindIs "map" $binary)) -}}
  {{- fail "proxy.workloadDelivery materialFiles and materialBinaryFiles must map filenames to contents" -}}
{{- end -}}
{{- $filename := `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` -}}
{{- range $key, $value := $files -}}
  {{- if not (and (regexMatch $filename $key) (not (has $key $reserved)) (kindIs "string" $value) (not (empty (trim $value)))) -}}
    {{- fail "proxy.workloadDelivery.materialFiles requires nonempty text in simple non-reserved files" -}}
  {{- end -}}
{{- end -}}
{{- range $key, $value := $binary -}}
  {{- if not (and (regexMatch $filename $key) (not (has $key $reserved)) (not (hasKey $files $key))
                   (kindIs "string" $value) (not (empty $value)) (eq $value (b64enc (b64dec $value)))) -}}
    {{- fail "proxy.workloadDelivery.materialBinaryFiles requires canonical base64 in distinct non-reserved files" -}}
  {{- end -}}
{{- end -}}
{{- range list "tls.crt" "tls.key" -}}
  {{- if not (hasKey $files .) -}}
    {{- fail "proxy.workloadDelivery.materialFiles requires tls.crt and tls.key" -}}
  {{- end -}}
{{- end -}}
{{- $seed := get $binary (trimPrefix (printf "%s/" $mount) ($signer.seedFile | default "")) -}}
{{- if ne (len (b64dec $seed)) 32 -}}
  {{- fail "proxy.workloadDelivery requires a 32-byte Ed25519 signer seed in materialBinaryFiles" -}}
{{- end -}}
{{- $kaname := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-iori-jwt-bootstrap"
    "release" "openbao-jwt-authority" "keys" (list "kaname-ca.crt")) | fromJson -}}
{{- $_ := set $files "kaname-token-ca.crt" (get $kaname.data "kaname-ca.crt") -}}
{{- include "iori.nativeWorkloadMaterialPaths" (dict "value" $cfg "mount" $mount "paths" (concat (keys $files) (keys $binary))) -}}
{{- $_ := set $cfg "nativeObservation" $guard.nativeObservation -}}
{{- $peer := dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" "prt-kaname"))
                 "podSelector" (dict "matchLabels" (dict "app" "kaname")) -}}
{{- $egress := list (dict "to" (list $peer) "ports" (list (dict "protocol" "TCP" "port" 9096))) -}}
{{- dict "name" $name "mode" "workload-delivery" "image" $root.Values.proxy.image "revision" $root.Values.walOwner.sourceRevision
          "mount" $mount "config" $cfg "files" $files "binaryFiles" $binary "egress" $egress | toJson -}}
{{- end -}}
