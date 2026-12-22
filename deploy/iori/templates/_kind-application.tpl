{{/* Resolve only the fixed public inputs to the Kind installation. */}}
{{- define "iori.kindPublicConfig" -}}
{{- $ns := .namespace | default "prt-kaname" -}}
{{- $cm := lookup "v1" "ConfigMap" $ns .name | default dict -}}
{{- $m := $cm.metadata | default dict -}}
{{- $a := $m.annotations | default dict -}}
{{- if not (and (eq $cm.kind "ConfigMap") (eq $cm.apiVersion "v1") $cm.immutable
                (eq $m.name .name) (eq $m.namespace $ns) $m.uid $m.resourceVersion
                (not $m.deletionTimestamp) (empty $m.ownerReferences) (empty $cm.binaryData)
                (eq (get ($m.labels | default dict) "app.kubernetes.io/managed-by") "Helm")
                (eq (get $a "meta.helm.sh/release-name") .release)
                (eq (get $a "meta.helm.sh/release-namespace") $ns)) -}}
  {{- fail (printf "missing immutable public record %s/%s" $ns .name) -}}
{{- end -}}
{{- if .dataKey -}}
  {{- get ($cm.data | default dict) .dataKey -}}
{{- else -}}
  {{- $cm.data | mustToJson -}}
{{- end -}}
{{- end -}}

{{/* The publisher seals its receipt only after verifying both Zot and the offline signature. */}}
{{- define "iori.kindCarrier" -}}
{{- $digest := .digest -}}
{{- if not (and (kindIs "string" $digest) (regexMatch `^sha256:[a-f0-9]{64}$` $digest)) -}}
  {{- fail "Kind requires kindApplication.carrierDigest as a lowercase SHA-256 digest" -}}
{{- end -}}
{{- $record := include "iori.kindPublicConfig" (dict "namespace" "prt-zot" "name" "iori-launch-publisher" "release" (ternary "zot" "iori-launch-publisher" .unified)) | mustFromJson -}}
{{- $target := printf "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@%s" $digest -}}
{{- $public := get $record "publisher-public.pem" -}}
{{- $raw := get $record "signature-bundle.json" -}}
{{- if not (and (eq (len $record) 4) (eq (get $record "carrier-image") $target)
                (regexMatch "^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n$" $public)
                (eq (sha256sum $public) (get $record "publisher-key.sha256")) $raw (le (len $raw) 32768)) -}}
  {{- fail "invalid Kind carrier publication or signer" -}}
{{- end -}}
{{- $bundle := mustFromJson $raw -}}
{{- $envelope := $bundle.dsseEnvelope | default dict -}}
{{- if not (and (eq $bundle.mediaType "application/vnd.dev.sigstore.bundle.v0.3+json")
                (eq $envelope.payloadType "application/vnd.in-toto+json") $envelope.payload
                (eq (len ($envelope.signatures | default list)) 1) (first $envelope.signatures).sig
                (dig "verificationMaterial" "publicKey" "hint" "" $bundle)) -}}
  {{- fail "invalid Kind carrier signature bundle" -}}
{{- end -}}
{{- $statement := $envelope.payload | b64dec | mustFromJson -}}
{{- if not (and (eq $statement._type "https://in-toto.io/Statement/v1")
                (eq $statement.predicateType "https://sigstore.dev/cosign/sign/v1")
                (eq (len ($statement.subject | default list)) 1)
                (deepEqual (first $statement.subject).digest (dict "sha256" (trimPrefix "sha256:" $digest)))) -}}
  {{- fail "Kind carrier signature subject does not match the release" -}}
{{- end -}}
{{- dict "image" $target "publicKey" $public | mustToJson -}}
{{- end -}}

{{- define "iori.kindApplicationPublication" -}}
{{- $receipt := lookup "v1" "ConfigMap" "prt-kaname" "kaname-publication-receipt" -}}
{{- $_ := include "iori.kanamePublicationPins" (dict "receipt" $receipt "deployment" .deployment
              "image" .root.Values.kindApplication.kanameImage) -}}
{{- end -}}

{{- define "iori.kindKanamePins" -}}
{{- $descriptor := required "missing public registration descriptor" (.root.Files.Get "files/kind/kaname-registration.pb") -}}
{{- $descriptorSha256 := sha256sum $descriptor -}}
{{- if ne $descriptorSha256 "14ddbbb3164d53b9ec709c733ec80930f5db466c269cec2895105ba2f279f8e7" -}}
  {{- fail "unexpected Kaname registration descriptor" -}}
{{- end -}}
{{- $imageDigest := ternary "sha256:dc246440f776b47af1e48e4185c613d7963247f09217a9a6a42a6ed434fd2635"
                           "sha256:ffac4bb0c673687c79879e0c9c09723232d1adedcc3250f34f9fda135de04663" .nativePublication -}}
{{- dict "descriptorSha256" $descriptorSha256 "sourceRevision" "f564026b1a9776b19a08a781a6ddbbd8fe239764" "imageDigest" $imageDigest | mustToJson -}}
{{- end -}}

{{- define "iori.kindApplicationBindings" -}}
{{- $unified := not (empty (include "iori.kindUnifiedWALInstallation" .)) -}}
{{- $identity := include "iori.kindPublicConfig" (dict "name" "iori-kind-identity" "release" (ternary "kaname" "iori-kind-identity" $unified)) | mustFromJson -}}
{{- $published := dict -}}
{{- if $unified -}}
  {{- $deployment := lookup "apps/v1" "Deployment" "prt-kaname" "kaname" | default dict -}}
  {{- include "iori.kindApplicationPublication" (dict "root" . "deployment" $deployment) -}}
{{- else -}}
  {{- $published = include "iori.kindPublicConfig" (dict "name" "kaname-publication-owner" "release" "kaname") | mustFromJson -}}
{{- end -}}
{{- $raw := get $identity "initial-federation.json" -}}
{{- $fed := mustFromJson $raw -}}
{{- $expiry := $fed.expiresAt | int64 -}}
{{- if not (and (eq (sha256sum $raw) (get $identity "initial-federation.sha256"))
                (or $unified (deepEqual $fed (mustFromJson (get $published "initial-federation.json"))))
                (eq $fed.module "iori-controller-installation") (eq $fed.serviceAccountName "kacho-iori-controller")
                (eq $fed.accountId "acc1a18042d81fb438d6") (eq $fed.keyAlgorithm "RS256")
                (eq $fed.subject "system:serviceaccount:prt-iori:iori-controller")
                (eq $fed.issuer "https://kubernetes.default.svc.cluster.local")
                (eq $fed.audience "https://iori-api-private.prt-iori.svc.cluster.local:9443")
                (regexMatch "^soc[0-9a-hjkmnp-tv-z]{17}$" $fed.clientId)
                (gt $expiry (now | unixEpoch | int64))) -}}
  {{- fail "the active Kaname installation does not match the Kind OIDC publication" -}}
{{- end -}}
{{- $serviceAccount := "svaf64f2e840c05dbaf8" -}}
{{- $bindings := dict "federation.accountId" $fed.accountId "federation.clientId" $fed.clientId
     "federation.serviceAccountId" $serviceAccount "federation.subjectId" (printf "service_account:%s" $serviceAccount)
     "federation.serviceAccountClients" (dict $fed.clientId $serviceAccount) "federation.maxTokenTtl" "15m"
     "federation.trustExpiresAt" (dateInZone "2006-01-02T15:04:05Z" $expiry "UTC") -}}
{{- $network := include "iori.kindPublicConfig" (dict "name" "iori-kind-identity-config" "release" (ternary "kaname" "iori-kind-identity" $unified)) | mustFromJson -}}
{{- $api := mustFromJson (get $network "config.json") -}}
{{- if $unified -}}
  {{- $aclRaw := get $identity "acl-initial-federation.json" -}}
  {{- $acl := mustFromJson $aclRaw -}}
  {{- $aclSelection := dict "module" $acl.module "accountId" $acl.accountId "serviceAccountName" $acl.serviceAccountName "audience" $acl.audience -}}
  {{- if not (and (eq (sha256sum $aclRaw) (get $identity "acl-initial-federation.sha256"))
                  (eq (len $acl) 10) (deepEqual $aclSelection $api.aclFederation)
                  (eq $acl.module "iori-acl-controller-installation") (eq $acl.serviceAccountName "kacho-iori-acl-controller")
                  (eq $acl.accountId $fed.accountId) (eq $acl.issuer $fed.issuer)
                  (eq $acl.keyAlgorithm $fed.keyAlgorithm) (eq $acl.publicKeyPem $fed.publicKeyPem)
                  (eq $acl.subject "system:serviceaccount:prt-iori:iori-vault-projection-reconcile")
                  (eq $acl.audience "https://iori-api-projection.prt-iori.svc.cluster.local:11444")
                  (regexMatch "^soc[0-9a-hjkmnp-tv-z]{17}$" $acl.clientId) (ne $acl.clientId $fed.clientId)
                  (eq (int64 $acl.expiresAt) $expiry)) -}}
    {{- fail "the active Kaname ACL controller identity differs from the Kind OIDC publication" -}}
  {{- end -}}
  {{- $aclServiceAccount := "svad3c477f1b3ffbb975" -}}
  {{- $_ := merge $bindings (dict "aclFederation.accountId" $acl.accountId "aclFederation.clientId" $acl.clientId
         "aclFederation.serviceAccountId" $aclServiceAccount "aclFederation.subjectId" (printf "service_account:%s" $aclServiceAccount)
         "aclFederation.serviceAccountClients" (dict $acl.clientId $aclServiceAccount) "aclFederation.maxTokenTtl" "15m"
         "aclFederation.trustExpiresAt" (dateInZone "2006-01-02T15:04:05Z" $expiry "UTC") "aclFederation.audience" $acl.audience) -}}
{{- end -}}
{{- $service := lookup "v1" "Service" "default" "kubernetes" | default dict -}}
{{- $ip := dig "spec" "clusterIP" "" $service -}}
{{- $serviceHTTPS := false -}}
{{- range (dig "spec" "ports" (list) $service) -}}
  {{- if and (eq .name "https") (eq .protocol "TCP") (eq (int .port) 443) (eq (int .targetPort) 6443) -}}
    {{- $serviceHTTPS = true -}}
  {{- end -}}
{{- end -}}
{{- $slice := lookup "discovery.k8s.io/v1" "EndpointSlice" "default" "kubernetes" | default dict -}}
{{- $meta := $slice.metadata | default dict -}}
{{- $backends := list -}}
{{- $sliceHTTPS := false -}}
{{- range $slice.ports -}}
  {{- if and (eq .name "https") (eq .protocol "TCP") (eq (int .port) 6443) -}}
    {{- $sliceHTTPS = true -}}
  {{- end -}}
{{- end -}}
{{- if and (eq $slice.apiVersion "discovery.k8s.io/v1") (eq $slice.kind "EndpointSlice") (eq $slice.addressType "IPv4")
           (eq $meta.name "kubernetes") (eq $meta.namespace "default") (not $meta.deletionTimestamp)
           (eq (dig "labels" "kubernetes.io/service-name" "" $meta) "kubernetes") $sliceHTTPS -}}
  {{- range $slice.endpoints -}}
    {{- if and (dig "conditions" "ready" false .) (not (dig "conditions" "terminating" false .)) -}}
      {{- $backends = concat $backends .addresses -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $backend := first $backends | default "" -}}
{{- $octet := `(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])` -}}
{{- $ipv4 := printf `^(%s\.){3}%s$` $octet $octet -}}
{{- $localIP := `^(0\.|127\.|169\.254\.|22[4-9]\.|23[0-9]\.|24[0-9]\.|25[0-5]\.)` -}}
{{- if not (and (eq $service.apiVersion "v1") (eq $service.kind "Service")
                (eq (dig "metadata" "name" "" $service) "kubernetes") (eq (dig "metadata" "namespace" "" $service) "default")
                (not (dig "metadata" "deletionTimestamp" "" $service)) (eq (dig "spec" "type" "" $service) "ClusterIP")
                (eq $ip "10.96.0.1") (eq $ip $api.apiServiceIp) $serviceHTTPS
                (eq (len $backends) 1) (regexMatch $ipv4 $backend) (not (regexMatch $localIP $backend))
                (ne $backend $ip) (ne $backend "10.244.0.1") (eq $backend $api.apiEndpointIp)
                (eq (int $api.version) 1) (eq $api.federation.accountId $fed.accountId)
                (eq $api.federation.audience $fed.audience) (eq $api.federation.module $fed.module)
                (eq $api.federation.serviceAccountName $fed.serviceAccountName)
                (eq (int $api.apiEndpointPort) 6443)) -}}
  {{- fail "unexpected Kind API service, endpoint, or federation binding" -}}
{{- end -}}
{{- $_ := set $bindings "network.apiServerIP" $api.apiEndpointIp -}}
{{- $_ := set $bindings "network.apiServerPort" $api.apiEndpointPort -}}
{{- $endpointCIDR := printf "%s/32" $api.apiEndpointIp -}}
{{- $_ := set $bindings "network.federationCIDR" $endpointCIDR -}}
{{- $_ := set $bindings "network.federationPort" $api.apiEndpointPort -}}
{{/* The host-side kindnet veth provides the local webhook ingress CIDR. */}}
{{- $_ := set $bindings "network.nativeAdmissionCIDR" "10.244.0.1/32" -}}
{{- $_ := set $bindings "network.kubernetesOrigin" (printf "https://%s:%d" $api.apiEndpointIp (int $api.apiEndpointPort)) -}}
{{- $pins := include "iori.baoPublicPins" . | mustFromJson -}}
{{- range $key, $role := dict "controllerWal" "iori-controller-to-proxy-client" "proxyWal" "iori-proxy-internal-client" -}}
  {{- $_ := set $bindings (printf "pins.%s" $key) (get $pins (printf "%s.spki.sha256" $role)) -}}
{{- end -}}
{{- range $key, $role := dict "apiRouteProof" "api-route-proof" "workloadDelivery" "delivery-proof"
                              "vaultProjectionProof" "vault-projection-proof-signing" "workloadOwner" "workload-owner" -}}
  {{- $_ := set $bindings (printf "signing.%s" $key) (get $pins (printf "%s.ed25519" $role)) -}}
{{- end -}}
{{- $login := include "iori.baoLoginProfile" . | mustFromJson -}}
{{- range $key, $value := $login.digests -}}
  {{- $_ := set $bindings (printf "openBao.%s" $key) $value -}}
{{- end -}}
{{- $trust := include "iori.apiBaoTrust" . | mustFromJson -}}
{{- $deliveryCA := printf "sha256:%s" (sha256sum (get $trust "backend-servers-ca.crt")) -}}
{{- $_ := set $bindings "pins.workloadDeliveryCA" $deliveryCA -}}
{{- $kaname := include "iori.kindKanamePins" (dict "root" . "nativePublication" $unified) | mustFromJson -}}
{{- $_ := set $bindings "kaname.sourceRevision" $kaname.sourceRevision -}}
{{- $_ := set $bindings "kaname.descriptorSha256" $kaname.descriptorSha256 -}}
{{- $release := .Values.kindApplication -}}
{{- if not (regexMatch (printf "^[^@[:space:]]+/kaname@%s$" $kaname.imageDigest) ($release.kanameImage | default "")) -}}
  {{- fail "Kind requires the Kaname publication image with the approved digest" -}}
{{- end -}}
{{- $_ := set $bindings "kaname.image" $release.kanameImage -}}
{{- $images := dict "api" "api" "controller" "controller" "admin" "admin"
                    "adapter" "adapter" "projection" "vault-projection-owner" "wal" "wal-owner" -}}
{{- if not $unified -}}
  {{- $_ := set $images "carrier" "launch-init" -}}
{{- end -}}
{{- if not (and (kindIs "map" $release.images) (eq (len $release.images) (len $images))
                (kindIs "string" $release.sourceRevision) (regexMatch "^[0-9a-f]{40}$" $release.sourceRevision)) -}}
  {{- fail (printf "Kind requires a complete release with one source revision and %s image digests" (ternary "six" "seven" $unified)) -}}
{{- end -}}
{{- range $key, $name := $images -}}
  {{- $image := get $release.images $key -}}
  {{- if not (and (kindIs "string" $image) (regexMatch (printf "^[^@[:space:]]+/iori-%s@sha256:[0-9a-f]{64}$" $name) $image)) -}}
    {{- fail (printf "Kind requires an immutable iori-%s image" $name) -}}
  {{- end -}}
  {{- $_ := set $bindings (printf "images.%s" $key) $image -}}
{{- end -}}
{{- $carrierDigest := $release.carrierDigest | default "" -}}
{{- if not $unified -}}
  {{- $carrierDigest = last (splitList "@" $release.images.carrier) -}}
{{- end -}}
{{- $carrier := include "iori.kindCarrier" (dict "digest" $carrierDigest "unified" $unified) | mustFromJson -}}
{{- if $unified -}}
  {{- $import := include "iori.kindPublicConfig" (dict "namespace" "prt-oci-publish" "name" "application-publisher-config"
                       "release" "application-publisher" "dataKey" "server.json") | mustFromJson -}}
  {{- if not (kindIs "map" $import) -}}
    {{- fail "application-publisher server.json must be an object" -}}
  {{- end -}}
  {{- $registry := get $import "registry" -}}
  {{- if not (and (kindIs "string" $registry) (regexMatch (printf `^(%s\.){3}%s:[1-9][0-9]{0,4}$` $octet $octet) $registry)) -}}
    {{- fail "application-publisher registry must be a literal IPv4:port authority" -}}
  {{- end -}}
  {{- $hostPort := splitList ":" $registry -}}
  {{- $registryIP := first $hostPort -}}
  {{- $registryPort := last $hostPort | int -}}
  {{- if or (gt $registryPort 65535) (regexMatch $localIP $registryIP) -}}
    {{- fail "application-publisher registry requires a reachable IPv4 authority with a valid port" -}}
  {{- end -}}
  {{/* Kind pins Zot to 10.96.0.50 in its node hosts and in the Zot Service. */}}
  {{- if or (eq $registryIP $ip) (eq $registryIP "10.244.0.1") (eq $registryIP "10.96.0.50")
            (and (eq $registryIP $backend) (eq $registryPort (int $api.apiEndpointPort))) -}}
    {{- fail "application-publisher registry must be separate from Kubernetes and Zot" -}}
  {{- end -}}
  {{- if not (and (eq (len $import) 5) (eq (get $import "installationId") "iori-mvp")
                 (eq (get $import "carrierDigest") $carrierDigest)) -}}
    {{- fail "application-publisher server.json does not match the native publisher profile and carrier digest" -}}
  {{- end -}}
  {{- $adapter := get $import "adapterImage" -}}
  {{- $endpoint := get $import "apiEndpoint" -}}
  {{- if not (and (kindIs "string" $adapter) (eq $adapter $release.images.adapter)
                  (kindIs "string" $endpoint) (eq $endpoint (printf "%s:%d" $backend (int $api.apiEndpointPort)))) -}}
    {{- fail "application-publisher server.json does not match the installed adapter and API endpoint" -}}
  {{- end -}}
  {{- $_ := set $bindings "network.importRegistry" $registry -}}
{{- else -}}
  {{- $_ := set $bindings "network.importRegistry" (first (splitList "/" $release.images.carrier)) -}}
{{- end -}}
{{- $publisher := include "iori.kindPublicConfig" (dict "namespace" "prt-oci-publish" "name" "application-publisher-public" "release" (ternary "application-publisher" "bao-certificates" $unified)) | mustFromJson -}}
{{- $public := get $publisher "publisher-public.pem" -}}
{{- if not (and (eq (len $publisher) 1) (ne (trim $public) (trim $carrier.publicKey))
                (regexMatch "^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n$" $public)) -}}
  {{- fail "expected an independent application signing key from OpenBao PKI" -}}
{{- end -}}
{{- $_ := set $bindings "signing.application" $public -}}
{{- $_ := set $bindings "images.carrier" $carrier.image -}}
{{- $_ := set $bindings "signing.carrier" $carrier.publicKey -}}
{{/* Digest of pause 3.10.1 from Kubernetes' registry promotion inventory. */}}
{{- $_ := set $bindings "images.dormant" "registry.k8s.io/pause@sha256:278fb9dbcca9518083ad1e11276933a2e96f23de604a3a08cc3c80002767d24c" -}}
{{- $profile := list "iori-kind-protected-delivery-v1" .Values.installationId "iori-kind" "protected" "urn:iori:workload"
                     $carrier.image $login.digests.workloadProfileDigest $deliveryCA (get $bindings "signing.workloadDelivery") -}}
{{- if $unified -}}
  {{/* The last field must be the actual issuing key. Compute the digest after its projection. */}}
  {{- $_ := set $bindings "workload.profileDigest" (printf "@iori-profile:%s" (mustToJson (initial $profile) | b64enc)) -}}
{{- else -}}
  {{- $_ := set $bindings "workload.profileDigest" (printf "sha256:%s" (sha256sum (mustToJson $profile))) -}}
{{- end -}}
{{- $bindings | mustToJson -}}
{{- end -}}

{{- define "iori.kindCNPGInfrastructureNamespaceUID" -}}
{{- $namespace := lookup "v1" "Namespace" "" "prt-cnpg" | default dict -}}
{{- if ne (dig "status" "phase" "" $namespace) "Active" -}}
  {{- fail "database registration requires the live Active Namespace prt-cnpg" -}}
{{- end -}}
{{- $uidPattern := `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$` -}}
{{- include "iori.kindWALPlacementUID" (dict "object" $namespace "kind" "Namespace" "name" "prt-cnpg" "namespace" "" "uidPattern" $uidPattern) -}}
{{- end -}}

{{- define "iori.kindApplicationValues" -}}
{{- if not (and .Release.IsInstall (eq .Release.Name "iori") (eq .Release.Namespace "prt-iori")
                (eq .Values.installationId "iori-mvp") (not .Values.postgresql.enabled) (not .Values.walAdmission.enabled)
                (not .Values.api.enabled) (not .Values.proxy.enabled) (empty .Values.components)) -}}
  {{- fail "the Kind application profile owns the installation switches for database and workloads" -}}
{{- end -}}
{{- $bindings := include "iori.kindApplicationBindings" . | mustFromJson -}}
{{- $nativeDatabaseOrders := include "iori.kindNativeDatabaseOrders" . -}}
{{- $nativeEnrollment := dict -}}
{{- if $nativeDatabaseOrders -}}
  {{- $nativeEnrollment = include "iori.kindNativeDatabaseEnrollment" (dict "root" . "bindings" $bindings) | mustFromJson -}}
  {{- $_ := set $bindings "database.kubernetesSPKI" $nativeEnrollment.kubernetes.serverSpkiSha256 -}}
{{- end -}}
{{- $configs := dict -}}
{{- range $name := list "api" "controller-profiles" "assignment-controller" "workload-delivery" "workload-guard"
                        "workload-observation" "vault-projection-proof" "vault-projection-reconcile" "vault-projection-catalog" "vault-route" -}}
  {{- $node := required (printf "missing Kind configuration %s" $name) ($.Files.Get (printf "files/kind/%s.yaml" $name)) | fromYaml -}}
  {{- if eq $name "assignment-controller" -}}
    {{- $nativeProfile := get $node "nativeDatabaseProfile" -}}
    {{- $_ := unset $node "nativeDatabaseProfile" -}}
    {{- if $nativeDatabaseOrders -}}
      {{- $_ := mergeOverwrite $node (required "missing Kind native database profile" $nativeProfile) -}}
      {{- $_ := set $node "databaseOrderAudit" (include "iori.kindCNPGOrderAudit" $ | mustFromJson) -}}
    {{- end -}}
  {{- else if and $nativeDatabaseOrders (eq $name "api") -}}
    {{- $_ := set $node.platform.references "databases" (include "iori.kindNativeDatabaseMetadata" $ | mustFromJson) -}}
    {{- $_ := set $node.vaultProjectionAuthority.nativeWorkloads "qualificationCallerUri" "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-capture" -}}
  {{- end -}}
  {{- if eq $name "api" -}}
    {{- $_ := set $node.runtime.victoria "configMapUid" (include "iori.observationRegistryUID" $) -}}
  {{- end -}}
  {{- if and (eq $name "assignment-controller") (include "iori.kindUnifiedWALInstallation" $) -}}
    {{- $registry := (get $configs "api" | mustFromJson).platform.registry -}}
    {{- $profile := get $registry.profiles $registry.defaultProfileId -}}
    {{- $infraNamespaceUID := include "iori.kindCNPGInfrastructureNamespaceUID" $ -}}
    {{- $_ := set $node.accountTemplate.installationWorkload "databaseOrderRegistry"
          (dict "infraNamespaceUid" $infraNamespaceUID
                "requiredPlatforms" (required "database registration requires the workload platform profile" $profile.platforms)) -}}
  {{- end -}}
  {{- $config := include "iori.kindInstallResolve" (dict "node" $node "bindings" $bindings "configs" (dict)) -}}
  {{- $_ := set $configs $name $config -}}
{{- end -}}
{{- $values := required "missing public Kind values" (.Files.Get "files/kind/helm-values.yaml") | fromYaml -}}
{{- $overlay := include "iori.kindInstallResolve" (dict "node" $values "bindings" $bindings "configs" $configs) | mustFromJson -}}
{{- $result := mergeOverwrite (deepCopy .Values) $overlay -}}
{{- $_ := unset $result.admin "notesImage" -}}
{{- if hasKey .Values.kindApplication "notesDigest" -}}
  {{- $digest := .Values.kindApplication.notesDigest -}}
  {{- if not (and (include "iori.kindUnifiedWALInstallation" .) (kindIs "string" $digest)
                  (regexMatch "^sha256:[0-9a-f]{64}$" $digest)) -}}
    {{- fail "kindApplication.notesDigest requires the pinned Notes SHA-256 and the installed application publisher" -}}
  {{- end -}}
  {{- $_ := set $result.admin "notesImage" (printf "%s/iori/imports/notes@%s" (get $bindings "network.importRegistry") $digest) -}}
{{- end -}}
{{- if include "iori.kindUnifiedWALInstallation" . -}}
  {{- if and ($result.openBaoBindingLease | default dict).enabled (ne .Values.certificateProfile "iori-database") -}}
    {{- fail "openBaoBindingLease requires certificateProfile=iori-database in the unified installation" -}}
  {{- end -}}
  {{- if and (eq .Values.certificateProfile "iori-database") (not ($result.openBaoBindingLease | default dict).enabled) -}}
    {{- fail "certificateProfile=iori-database requires openBaoBindingLease.enabled" -}}
  {{- end -}}
  {{- if or (ne .Values.adapterImage .Values.kindApplication.images.adapter) (not (has .Values.certificateProfile (list "iori-base" "iori-database"))) -}}
    {{- fail "Iori requires the same pinned adapter for its platform Jobs and the application" -}}
  {{- end -}}
  {{- $_ := set $result.kindApplication "deliveryProfile" (get $bindings "workload.profileDigest") -}}
  {{- $profile := required "missing Kind CNPG profile" (.Files.Get "files/kind/database.yaml") | fromYaml -}}
  {{- $db := mergeOverwrite $result.postgresql $profile.postgresql -}}
  {{- $_ := set $result "databaseOrder" (mergeOverwrite ($result.databaseOrder | default dict) $profile.databaseOrder) -}}
  {{- if $nativeDatabaseOrders -}}
    {{- $_ := set $result.databaseOrder "nativeEnrollment" $nativeEnrollment -}}
    {{- $capture := dict "walClientSpkiSha256" (get $nativeEnrollment.verification "wal-client.spki.sha256") -}}
    {{- if and (hasKey $result.databaseOrder "qualificationCapture") (not (deepEqual $result.databaseOrder.qualificationCapture $capture)) -}}
      {{- fail "databaseOrder.qualificationCapture must match the verified CNPG WAL client" -}}
    {{- end -}}
    {{- $_ := set $result.databaseOrder "qualificationCapture" $capture -}}
    {{- $_ := set $result.proxy "databaseWorkload" (dict "enabled" true "componentId" "app") -}}
  {{- end -}}
  {{- $_ := set $result.walAdmission "enabled" true -}}
  {{- $_ := set $db "vaultWorkloadGuardCredentials" true -}}
  {{- range $key := list "walObservationSQL" "walGenesisSQL" "vaultRouteAttemptSQL" "vaultProjectionJournalSQL"
                         "workloadFenceSQL" "workloadPlansSQL" "workloadReadbackSQL" -}}
    {{- $_ := set $db $key (required (printf "missing CNPG SQL contract %s" $key) ($.Files.Get (printf "files/kind/sql/%s.sql" $key))) -}}
  {{- end -}}
{{- end -}}
{{- $_ := set $result.imageAdmission "base" (dict "enabled" true "registryCredentialHelper" true "registrySecrets" (list)
      "publicKey" (get $bindings "signing.carrier") "carrierReference" (get $bindings "images.carrier")
      "applicationPublicKey" (get $bindings "signing.application")) -}}
{{- range $component, $image := dict "api" "api" "assignmentController" "controller" "admin" "admin" "proxy" "adapter"
      "vaultProjection" "projection" "walOwner" "wal" "vaultRoute" "adapter" "registryOwner" "adapter" -}}
  {{- $profile := get $result $component -}}
  {{- $_ := set $profile "sourceRevision" $.Values.kindApplication.sourceRevision -}}
  {{- $_ := set $profile "image" (get $bindings (printf "images.%s" $image)) -}}
{{- end -}}
{{- $_ := set $result.proxy.fence "sourceRevision" .Values.kindApplication.sourceRevision -}}
{{- $result | mustToJson -}}
{{- end -}}

{{- define "iori.kindInstallResolve" -}}
{{- $node := .node -}}
{{- if kindIs "map" $node -}}
  {{- if hasKey $node "Error" -}}
    {{- fail "invalid YAML in the embedded Kind configuration" -}}
  {{- else if hasKey $node "$ref" -}}
    {{- $key := get $node "$ref" -}}
    {{- if not (and (eq (len $node) 1) (hasKey .bindings $key)) -}}
      {{- fail (printf "invalid reference %s in the embedded Kind configuration" $key) -}}
    {{- end -}}
    {{- get .bindings $key | mustToJson -}}
  {{- else if hasKey $node "$config" -}}
    {{- $key := get $node "$config" -}}
    {{- if not (and (eq (len $node) 1) (hasKey .configs $key)) -}}
      {{- fail (printf "unknown configuration %s in the embedded Kind values" $key) -}}
    {{- end -}}
    {{- get .configs $key | mustToJson -}}
  {{- else -}}
    {{- $object := dict -}}
    {{- range $key, $value := $node -}}
      {{- $entry := include "iori.kindInstallResolve" (dict "node" $value "bindings" $.bindings "configs" $.configs) -}}
      {{- $_ := set $object $key (mustFromJson $entry) -}}
    {{- end -}}
    {{- $object | mustToJson -}}
  {{- end -}}
{{- else if kindIs "slice" $node -}}
  {{- $array := list -}}
  {{- range $value := $node -}}
    {{- $entry := include "iori.kindInstallResolve" (dict "node" $value "bindings" $.bindings "configs" $.configs) -}}
    {{- $array = append $array (mustFromJson $entry) -}}
  {{- end -}}
  {{- $array | mustToJson -}}
{{- else -}}
  {{- $node | mustToJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.observationRegistryUID" -}}
  {{- $registry := include "iori.observationRegistry" . | mustFromJson -}}
  {{- $registry.metadata.uid -}}
{{- end -}}

{{- define "iori.observationRegistry" -}}
  {{- $uidPattern := "^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$" -}}
  {{- $registry := lookup "v1" "ConfigMap" "prt-observability" "iori-observation-registry" | default dict -}}
  {{- $meta := $registry.metadata | default dict -}}
  {{- $annotations := $meta.annotations | default dict -}}
  {{- if not (and (eq $registry.apiVersion "v1") (eq $registry.kind "ConfigMap")
          (eq $meta.namespace "prt-observability") (eq $meta.name "iori-observation-registry")
          (regexMatch $uidPattern ($meta.uid | default "")) (ne $meta.uid "00000000-0000-0000-0000-000000000000")
          $meta.resourceVersion (not $meta.deletionTimestamp) (empty $meta.ownerReferences)
          (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")
          (eq (get $annotations "meta.helm.sh/release-name") "iori-observability")
          (eq (get $annotations "meta.helm.sh/release-namespace") "prt-observability")
          (eq (get $annotations "helm.sh/resource-policy") "keep")
          (not $registry.immutable) (empty $registry.binaryData)
          (kindIs "map" $registry.data) (eq (len $registry.data) 1) (get $registry.data "registry.json")) -}}
    {{- $profile := ternary "Kind managed HTTPS" "runtime.victoria" (not (empty (.Values.kindApplication | default dict).enabled)) -}}
    {{- fail (printf "%s requires the installed observation registry from iori-observability" $profile) -}}
  {{- end -}}
  {{- $registry | mustToJson -}}
{{- end -}}
