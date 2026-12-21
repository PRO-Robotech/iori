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
{{- $openBao := $root.Values.api.baoCertificates.enabled -}}
{{- $name := "iori-workload-delivery-owner" -}}
{{- $mount := "/var/run/iori/workload-delivery-owner" -}}
{{- $cfg := mustFromJson (required "proxy.workloadDelivery.configurationJSON is required" $delivery.configurationJSON) -}}
{{- if not (and (kindIs "map" $cfg) (eq (toString $cfg.version) "1") (eq $cfg.installationId $guard.installationId)
    (kindIs "map" $cfg.kaname) (kindIs "map" $cfg.tokenReview)
    (or $openBao (and (kindIs "map" $cfg.guard) (kindIs "map" $cfg.signer)))) -}}
  {{- fail "proxy.workloadDelivery requires version 1 and the dedicated Kaname, TokenReview, guard and proof signer settings" -}}
{{- end -}}
{{- range list "clusterId" "vaultProfileDigest" "profileId" "profileDigest" "observationVault" "observation" "nativeObservation"
                "jobIssuance" "nativeJobMigration" "kanameTokenCaFile" "listen" "routes" -}}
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
  {{- fail "proxy.workloadDelivery.tokenReview requires only the exact Kubernetes issuer" -}}
{{- end -}}
{{- $controller := mustFromJson (get $root.Values.assignmentController.materialFiles "config.json" | default "{}") -}}
{{- $kubeIssuer := dig "iori" "federatedCredential" "kubernetes" "issuer" "" $controller -}}
{{- if and $kubeIssuer (ne $kubeIssuer $cfg.tokenReview.issuer) -}}
  {{- fail "proxy.workloadDelivery.tokenReview issuer must match the controller Kubernetes federation issuer" -}}
{{- end -}}
{{- if and $guard.observationKvMount (ne $guard.observationKvMount $guard.vault.kvMount) -}}
  {{- fail "proxy.workloadDelivery requires its primary observation mount on the installed workload guard" -}}
{{- end -}}
{{- $receiver := $cfg.guard -}}
{{- $signer := $cfg.signer -}}
{{- $material := dict -}}
{{- $tokenCA := "kaname-token-ca.crt" -}}
{{- if $openBao -}}
  {{- $bao := include "iori.workloadDeliveryBaoMaterial" (dict "root" $root "delivery" $delivery "config" $cfg "guard" $guard "mount" $mount) | fromJson -}}
  {{- $_ := set $cfg.kaname "tls" $bao.kanameTLS -}}
  {{- $receiver = $bao.receiver -}}
  {{- $signer = $bao.signer -}}
  {{- $material = $bao.material -}}
  {{- $tokenCA = "kaname-ca.crt" -}}
{{- else -}}
  {{- if or (hasKey $cfg.guard "origin") (ne $cfg.signer.issuer $guard.proof.key.issuer) (ne $cfg.signer.keyId $guard.proof.key.keyId) -}}
    {{- fail "proxy.workloadDelivery uses the installed guard origin and its pinned signer issuer and key ID" -}}
  {{- end -}}
  {{- $material = include "iori.workloadDeliveryLegacyMaterial" (dict "delivery" $delivery "signer" $signer "mount" $mount) | fromJson -}}
{{- end -}}
{{- $_ := set $receiver "origin" (trimSuffix ":443" $guard.proof.audience) -}}
{{- $_ := unset $cfg "guard" -}}
{{- $_ := unset $cfg "signer" -}}
{{- $_ := set $cfg "routes" (list (dict "kvMount" $guard.vault.kvMount "guard" $receiver
                                        "proofAudience" $guard.proof.audience "signer" $signer)) -}}
{{- $_ := set $cfg "observationVault" (pick $guard.vault "origin" "namespace" "kvMount") -}}
{{- $_ := set $cfg "clusterId" $guard.proof.clusterId -}}
{{- $_ := set $cfg "profileId" $guard.proof.profileId -}}
{{- $_ := set $cfg "profileDigest" $guard.proof.profileDigest -}}
{{- $_ := set $cfg "listen" (dict "certificateFile" (printf "%s/tls.crt" $mount) "keyFile" (printf "%s/tls.key" $mount)) -}}
{{- $_ := set $cfg "kanameTokenCaFile" (printf "%s/%s" $mount $tokenCA) -}}
{{- include "iori.nativeWorkloadMaterialPaths" (dict "value" $cfg "mount" $mount "paths" $material.paths) -}}
{{- $_ := unset $material "paths" -}}
{{- $_ := set $cfg "nativeObservation" $guard.nativeObservation -}}
{{- $reviewEgress := list -}}
{{- if .fence.config.controllerObservations.localController -}}
  {{- $_ := set $cfg.tokenReview "localController" true -}}
{{- else -}}
  {{- $api := include "iori.kubernetesAPI" $root.Values.proxy.fence.kubernetes | fromJson -}}
  {{- $_ := set $cfg.tokenReview "origin" $api.origin -}}
  {{- $_ := set $cfg.tokenReview "caFile" (printf "%s/kube-ca.crt" $mount) -}}
  {{- $_ := set $cfg.tokenReview "credentialFile" (printf "%s/kube-token" $mount) -}}
  {{- $_ := set $material "kubernetesToken" true -}}
  {{- $reviewEgress = $api.egress -}}
{{- end -}}
{{- if include "iori.nativeJobsEnabled" $root -}}
  {{- $_ := set $cfg "jobIssuance" (dict "database" (include "iori.nativeJobDatabase" "issuance" | mustFromJson)
      "wal" $guard.nativeObservation.wal) -}}
  {{- if dig "nativeEnrollment" "migration" (dict) ($root.Values.databaseOrder | default dict) -}}
    {{- $_ := set $cfg "nativeJobMigration" (include "iori.nativeJobMigrationDelivery"
        (dict "root" $root "wal" $guard.nativeObservation.wal) | mustFromJson) -}}
  {{- end -}}
{{- end -}}
{{- $peer := dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" "prt-kaname"))
                 "podSelector" (dict "matchLabels" (dict "app" "kaname")) -}}
{{- $egress := append $reviewEgress (dict "to" (list $peer) "ports" (list (dict "protocol" "TCP" "port" 9096))) -}}
{{- merge (dict "name" $name "mode" "workload-delivery" "image" $root.Values.proxy.image "revision" $root.Values.walOwner.sourceRevision
                "mount" $mount "config" $cfg "egress" $egress) $material | toJson -}}
{{- end -}}

{{- define "iori.workloadDeliveryBaoMaterial" -}}
{{- $root := .root -}}
{{- $cfg := .config -}}
{{- $guard := .guard -}}
{{- $mount := .mount -}}
{{- if not (and (eq $root.Release.Name "iori") (eq $root.Release.Namespace "prt-iori")
    (kindIs "map" .delivery.materialFiles) (empty .delivery.materialFiles)
    (kindIs "map" .delivery.materialBinaryFiles) (empty .delivery.materialBinaryFiles)) -}}
  {{- fail "OpenBao workload delivery requires the iori release in prt-iori and empty materialFiles and materialBinaryFiles" -}}
{{- end -}}
{{- range $field := keys $cfg -}}
  {{- if not (has $field (list "version" "installationId" "timeout" "kanameIssuer" "kaname" "tokenReview")) -}}
    {{- fail "OpenBao workload delivery configuration accepts only public installation, Kaname and TokenReview settings" -}}
  {{- end -}}
{{- end -}}
{{- range $field := keys $cfg.kaname -}}
  {{- if not (has $field (list "audience" "iamAddress" "introspectionUrl" "timeout")) -}}
    {{- fail "OpenBao workload delivery mounts the Proxy Kaname identity from the certificate inventory" -}}
  {{- end -}}
{{- end -}}
{{- $duration := `^\+?(([0-9]+(\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h))+$` -}}
{{- if not (and (not (kindIs "string" $cfg.version)) (kindIs "string" $cfg.timeout) (regexMatch $duration $cfg.timeout)
    (kindIs "string" $cfg.kaname.timeout) (regexMatch $duration $cfg.kaname.timeout)) -}}
  {{- fail "OpenBao workload delivery requires numeric version 1 and explicit upstream durations" -}}
{{- end -}}
{{- if not (and (eq $cfg.kanameIssuer "https://kaname.prt-kaname.svc.cluster.local:9096")
                (eq $guard.callerUri "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal")) -}}
  {{- fail "OpenBao workload delivery requires the inventoried guard caller and the canonical Kaname issuer" -}}
{{- end -}}
{{- $jwt := include "iori.baoJWTBootstrap" (dict "root" $root) | mustFromJson -}}
{{- $expectedIssuer := mustFromJson (get $jwt.data "jwt-config.json") -}}
{{- $trust := include "iori.apiBaoTrust" $root | fromJson -}}
{{- $kanameCA := get $trust "kaname-ca.crt" | trim -}}
{{- if not (and (eq (get $expectedIssuer "bound_issuer") $cfg.kanameIssuer)
                (eq (get $expectedIssuer "jwks_ca_pem" | trim) $kanameCA)
                (eq (get $jwt.data "kaname-ca.crt" | trim) $kanameCA)) -}}
  {{- fail "OpenBao workload delivery Kaname issuer and CA must match the installed JWT authority" -}}
{{- end -}}
{{- $proof := $guard.proof.key -}}
{{- $pins := include "iori.baoPublicPins" $root | fromJson -}}
{{- $key := get $pins "delivery-proof.ed25519" -}}
{{- $identity := `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` -}}
{{- $issuerName := `^[A-Za-z0-9][A-Za-z0-9._~:/-]{0,255}$` -}}
{{- if not (and (or (regexMatch `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$` $key)
                (and (include "iori.useProjectedPins" $root) (eq $key "@iori-public:delivery-proof.ed25519"))) (eq $proof.publicKey $key)
                (regexMatch $issuerName ($proof.issuer | default "")) (ne $proof.issuer $cfg.kanameIssuer)
                (regexMatch $identity ($proof.keyId | default ""))) -}}
  {{- fail "OpenBao workload delivery proof must match the guard's pinned delivery-proof certificate key" -}}
{{- end -}}
{{- $leaves := dict "tls" "iori-proxy-server" "proxy-to-kaname" "iori-proxy-to-kaname-client" "guard" "iori-proxy-internal-client" -}}
{{- $authorities := dict "kaname-ca.crt" "kaname-server" "guard-ca.crt" "backend-servers" -}}
{{- $keys := dict "proof.seed" "delivery-proof" -}}
{{- $sources := include "iori.baoProxyTLS" (dict "root" $root "leaves" $leaves "authorities" $authorities "keys" $keys) | fromJsonArray -}}
{{- $paths := concat (keys $authorities) (keys $keys) -}}
{{- range $base := keys $leaves -}}
  {{- $paths = append (append $paths (printf "%s.crt" $base)) (printf "%s.key" $base) -}}
{{- end -}}
{{- $kanameTLS := dict "certificateFile" (printf "%s/proxy-to-kaname.crt" $mount) "keyFile" (printf "%s/proxy-to-kaname.key" $mount)
                      "caFile" (printf "%s/kaname-ca.crt" $mount) -}}
{{- $guardTLS := dict "certificateFile" (printf "%s/guard.crt" $mount) "keyFile" (printf "%s/guard.key" $mount)
                     "caFile" (printf "%s/guard-ca.crt" $mount) -}}
{{- dict "kanameTLS" $kanameTLS "receiver" (dict "peerUri" "spiffe://iori-kind.local/owners/iori-proxy" "tls" $guardTLS)
        "signer" (dict "issuer" $proof.issuer "keyId" $proof.keyId "seedFile" (printf "%s/proof.seed" $mount))
        "material" (dict "materialKind" "ConfigMap" "tlsLeaf" "tls-iori-proxy-server" "files" (dict) "binaryFiles" (dict)
                         "projectedSources" $sources "paths" $paths) | toJson -}}
{{- end -}}

{{- define "iori.workloadDeliveryLegacyMaterial" -}}
{{- $files := deepCopy .delivery.materialFiles -}}
{{- $binary := deepCopy .delivery.materialBinaryFiles -}}
{{- $reserved := list "config.json" "kaname-token-ca.crt" "kube-ca.crt" "kube-token" -}}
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
{{- $seed := get $binary (trimPrefix (printf "%s/" .mount) (.signer.seedFile | default "")) -}}
{{- if ne (len (b64dec $seed)) 32 -}}
  {{- fail "proxy.workloadDelivery requires a 32-byte Ed25519 signer seed in materialBinaryFiles" -}}
{{- end -}}
{{- $kaname := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-iori-jwt-bootstrap"
    "release" "openbao" "keys" (list "kaname-ca.crt")) | fromJson -}}
{{- $_ := set $files "kaname-token-ca.crt" (get $kaname.data "kaname-ca.crt") -}}
{{- dict "files" $files "binaryFiles" $binary "paths" (concat (keys $files) (keys $binary)) | toJson -}}
{{- end -}}
