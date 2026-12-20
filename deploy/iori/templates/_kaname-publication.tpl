{{- define "iori.kanamePublicationPublicInput" -}}
{{- $namespace := "prt-kaname" -}}
{{- $record := lookup "v1" "ConfigMap" $namespace . | default dict -}}
{{- $metadata := $record.metadata | default dict -}}
{{- if not (and (eq $record.apiVersion "v1") (eq $record.kind "ConfigMap")
                $record.immutable (empty $record.binaryData) (empty $metadata.ownerReferences)
                (eq $metadata.name .) (eq $metadata.namespace $namespace)
                $metadata.uid $metadata.resourceVersion (not $metadata.deletionTimestamp)
                (eq (dig "labels" "app.kubernetes.io/managed-by" "" $metadata) "Helm")
                (eq (dig "annotations" "meta.helm.sh/release-name" "" $metadata) "kaname")
                (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $metadata) $namespace)) -}}
  {{- fail (printf "Kaname publication requires immutable ConfigMap prt-kaname/%s owned by the kaname release" .) -}}
{{- end -}}
{{- $record.data | default dict | mustToJson -}}
{{- end -}}

{{- define "iori.kanameProjectedPublicationFingerprint" -}}
{{- $bootstrap := include "iori.kanamePublicationPublicInput" "bao-certificates-public" | mustFromJson -}}
{{- $identity := include "iori.kanamePublicationPublicInput" "iori-kind-identity" | mustFromJson -}}
{{- $bootSHA := get $bootstrap "bootstrap-public.sha256" -}}
{{- $federationSHA := get $identity "initial-federation.sha256" -}}
{{- $federation := get $identity "initial-federation.json" -}}
{{- if not (and (eq (len $bootstrap) 1) (eq (len $identity) 3)
                (regexMatch `^[a-f0-9]{64}$` $bootSHA) (regexMatch `^[a-f0-9]{64}$` $federationSHA)
                (regexMatch `^[A-Za-z0-9_-]{43}$` (get $identity "signer.kid"))
                $federation (le (len $federation) 16384) (eq (sha256sum $federation) $federationSHA)) -}}
  {{- fail "Kaname publication requires the verified bootstrap and initial federation SHA-256 inputs" -}}
{{- end -}}
{{- printf "sha256:%s" (join "\n" (list "initial-full-pod-v2" . $bootSHA $federationSHA) | sha256sum) -}}
{{- end -}}

{{- define "iori.kanameCheckProjectedPublicationEnv" -}}
{{- $env := dict -}}
{{- $refs := dict "BOOTSTRAP_PUBLIC_KEY_SHA256" (dict "name" "bao-certificates-public" "key" "bootstrap-public.sha256")
                 "INITIAL_FEDERATION_SHA256" (dict "name" "iori-kind-identity" "key" "initial-federation.sha256") -}}
{{- $names := keys $refs -}}
{{- $receipt := has .name (list "claim-receipt" "publish-receipt") -}}
{{- if $receipt -}}
  {{- $names = concat $names (list "PUBLICATION_RECEIPT_PROFILE" "DELIVERY_FINGERPRINT") -}}
{{- end -}}
{{- range .env -}}
  {{- if has .name $names -}}
    {{- if hasKey $env .name -}}{{- fail (printf "duplicate Kaname publication input %s" .name) -}}{{- end -}}
    {{- $_ := set $env .name . -}}
  {{- end -}}
{{- end -}}
{{- range $key, $ref := $refs -}}
  {{- if not (deepEqual (get $env $key) (dict "name" $key "valueFrom" (dict "configMapKeyRef" $ref))) -}}
    {{- fail (printf "Kaname publication stage %s requires the exact projected %s" $.name $key) -}}
  {{- end -}}
{{- end -}}
{{- if $receipt -}}
  {{- $fingerprint := get $env "DELIVERY_FINGERPRINT" | default dict -}}
  {{- $fieldRef := dig "valueFrom" "fieldRef" (dict) $fingerprint -}}
  {{- if not (and (deepEqual (get $env "PUBLICATION_RECEIPT_PROFILE") (dict "name" "PUBLICATION_RECEIPT_PROFILE" "value" "initial-full-pod-v2"))
                  (not (hasKey $fingerprint "value")) (eq (get $fieldRef "apiVersion" | default "v1") "v1")
                  (eq (get $fieldRef "fieldPath") "metadata.annotations['kaname.cloud/publication-delivery-fingerprint']")) -}}
    {{- fail (printf "Kaname receipt stage %s must use its projected publication profile and fingerprint" .name) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "iori.kanamePublicationPins" -}}
{{- if eq (dig "metadata" "annotations" "kaname.cloud/publication-profile" "" (.deployment | default dict)) "kaname-model-installation/v1" -}}
  {{- include "iori.kanameNativePublicationPins" . -}}
{{- else -}}
  {{- include "iori.kanameLegacyPublicationPins" . -}}
{{- end -}}
{{- end -}}

{{- define "iori.kanameLegacyPublicationPins" -}}
{{- $receipt := .receipt | default dict -}}
{{- $deployment := .deployment | default dict -}}
{{- $receiptMeta := dig "metadata" (dict) $receipt -}}
{{- $deploymentMeta := dig "metadata" (dict) $deployment -}}
{{- $profile := dig "annotations" "kaname.cloud/publication-profile" "" $deploymentMeta -}}
{{- if not (has $profile (list "initial-full-pod-v1" "initial-full-pod-v2")) -}}
  {{- fail "Kaname publication requires a recognized deployment profile" -}}
{{- end -}}
{{- if not (and $receipt.immutable (empty $receipt.binaryData) (regexMatch `^[^@[:space:]]+@sha256:[a-f0-9]{64}$` .image)) -}}
  {{- fail "API requires the immutable Kaname publication receipt and a digest-pinned Kaname image" -}}
{{- end -}}
{{- range $metadata := list $receiptMeta $deploymentMeta -}}
  {{- if not (and $metadata.uid (not $metadata.deletionTimestamp)
                   (eq (dig "labels" "app.kubernetes.io/managed-by" "" $metadata) "Helm")
                   (eq (dig "annotations" "meta.helm.sh/release-name" "" $metadata) "kaname")
                   (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $metadata) "prt-kaname")
                   (eq (dig "annotations" "kaname.cloud/publication-profile" "" $metadata) $profile)) -}}
    {{- fail "Kaname publication receipt and Deployment must belong to the current kaname release in prt-kaname" -}}
  {{- end -}}
{{- end -}}
{{- $fingerprint := dig "annotations" "kaname.cloud/publication-delivery-fingerprint" "" $deploymentMeta -}}
{{- $podAnnotations := dig "spec" "template" "metadata" "annotations" (dict) $deployment -}}
{{- $data := $receipt.data | default dict -}}
{{- $boundFingerprint := $fingerprint -}}
{{- if eq $profile "initial-full-pod-v2" -}}
  {{- if not (regexMatch `^[^@[:space:]]+@sha256:[a-f0-9]{64}$` (.adapter | default "")) -}}
    {{- fail "Projected Kaname publication requires a digest-pinned Iori adapter" -}}
  {{- end -}}
  {{- $boundFingerprint = include "iori.kanameProjectedPublicationFingerprint" $fingerprint -}}
{{- end -}}
{{- if not (and (regexMatch `^sha256:[a-f0-9]{64}$` $fingerprint)
                 (eq (dig "annotations" "kaname.cloud/publication-delivery-fingerprint" "" $receiptMeta) $fingerprint)
                 (eq (get $podAnnotations "kaname.cloud/publication-delivery-fingerprint") $fingerprint)
                 (eq (get $podAnnotations "kaname.cloud/publication-profile") $profile)
                 (eq (len $data) 6) (eq (get $data "deliveryFingerprint") $boundFingerprint)
                 (eq (get $data "revision") "1")
                 (regexMatch `^sha256:[a-f0-9]{64}$` (get $data "digest"))
                 (regexMatch `^[a-f0-9]{64}$` (get $data "catalogId"))
                 (regexMatch `^-?[1-9][0-9]{0,18}$` (get $data "systemIdentifier"))
                 (regexMatch `^[1-9][0-9]{0,9}$` (get $data "databaseOID"))) -}}
  {{- fail "Kaname publication receipt must bind the initial revision and digests to the verified delivery and database" -}}
{{- end -}}
{{- $podSpec := dig "spec" "template" "spec" (dict) $deployment -}}
{{- $initNames := list -}}
{{- range $container := dig "initContainers" (list) $podSpec -}}
  {{- $initNames = append $initNames $container.name -}}
  {{- if and (has $container.name (list "migrate" "publish-catalog" "complete-publication")) (ne $container.image $.image) -}}
    {{- fail "Kaname publication must run on the expected Kaname image" -}}
  {{- end -}}
  {{- if and (eq $profile "initial-full-pod-v2") (has $container.name (list "claim-receipt" "complete-publication" "publish-receipt")) -}}
    {{- include "iori.kanameCheckProjectedPublicationEnv" $container -}}
  {{- end -}}
  {{- $privateAgent := and $.adapter (eq $container.name "openbao-private-agent") -}}
  {{- if and (ne $container.name "migrate") (not $privateAgent) (not (empty $container.restartPolicy)) -}}
    {{- fail "Kaname publication must complete before the service starts" -}}
  {{- end -}}
{{- end -}}
{{- $lifecycle := list "migrate" "inspect-database" "claim-receipt" "prepare-database" "publish-catalog"
                       "enroll-writer-seats" "complete-publication" "confirm-database" "publish-receipt" -}}
{{- if .adapter -}}
  {{- $lifecycle = concat (list "openbao-agent" "install-kaname-hook" "openbao-private-agent") $lifecycle -}}
  {{- $agentImage := include "iori.kindOpenBaoImage" . -}}
  {{- $stages := dict
        "install-kaname-hook" (list "install-kaname-hook")
        "migrate" (list "kaname-migrate")
        "inspect-database" (list "kaname-publication-database" "inspect")
        "claim-receipt" (list "kaname-publication-receipt" "claim")
        "prepare-database" (list "kaname-publication-database" "prepare")
        "publish-catalog" (list "kaname-publication-catalog" "publish")
        "enroll-writer-seats" (list "kaname-publication-database" "seats")
        "complete-publication" (list "kaname-publication-catalog" "complete")
        "confirm-database" (list "kaname-publication-database" "confirm")
        "publish-receipt" (list "kaname-publication-receipt" "seal") -}}
  {{- range $container := $podSpec.initContainers -}}
    {{- if has $container.name (list "openbao-agent" "openbao-private-agent") -}}
      {{- $sidecar := eq $container.name "openbao-private-agent" -}}
      {{- $config := ternary "bao-private-agent" "bao-agent" $sidecar -}}
      {{- if not (and (eq $container.image $agentImage)
                       (deepEqual $container.command (list "/usr/bin/bao"))
                       (deepEqual $container.args (list "agent" (printf "-config=/etc/iori/%s/agent.hcl" $config)))
                       (eq ($container.restartPolicy | default "") (ternary "Always" "" $sidecar))) -}}
        {{- fail (printf "Kaname requires the pinned OpenBao image, command and lifecycle for %s" $container.name) -}}
      {{- end -}}
    {{- else if hasKey $stages $container.name -}}
      {{- if and (eq $container.name "migrate") (ne ($container.restartPolicy | default "") "Always") -}}
        {{- fail "Kaname requires the migration sidecar" -}}
      {{- end -}}
      {{- $native := has $container.name (list "migrate" "publish-catalog" "complete-publication") -}}
      {{- $command := ternary (list "/var/run/iori/hook/iori-adapter") (list) $native -}}
      {{- if not (and (eq $container.image (ternary $.image $.adapter $native))
                       (deepEqual ($container.command | default list) $command)
                       (deepEqual $container.args (get $stages $container.name))) -}}
        {{- fail (printf "Kaname requires the pinned binary and arguments for %s" $container.name) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if not (deepEqual $initNames $lifecycle) -}}
  {{- fail "Kaname Deployment must run the complete initial publication lifecycle" -}}
{{- end -}}
{{- $generation := int (dig "generation" 0 $deploymentMeta) -}}
{{- $replicas := int (dig "spec" "replicas" 0 $deployment) -}}
{{- $observed := dig "status" (dict) $deployment -}}
{{- $servingImage := "" -}}
{{- range (dig "containers" (list) $podSpec) -}}
  {{- if eq .name "kaname" -}}
    {{- $servingImage = .image -}}
  {{- end -}}
{{- end -}}
{{- if not (and (eq $servingImage .image) (gt $generation 0) (eq $replicas 1)
                 (eq (dig "spec" "strategy" "type" "" $deployment) "Recreate")
                 (eq (int (get $observed "observedGeneration")) $generation)
                 (eq (int (get $observed "replicas")) $replicas)
                 (eq (int (get $observed "updatedReplicas")) $replicas)
                 (eq (int (get $observed "readyReplicas")) $replicas)
                 (eq (int (get $observed "availableReplicas")) $replicas)) -}}
  {{- fail "Kaname Deployment must be ready on the same pinned image as the publication" -}}
{{- end -}}
{{- dict "modelRevision" $data.revision "modelDigest" $data.digest "catalogRevision" $data.catalogId | toJson -}}
{{- end -}}

{{- define "iori.kanameNativePublicationPins" -}}
{{- $profile := "kaname-model-installation/v1" -}}
{{- $sha := "^[a-f0-9]{64}$" -}}
{{- $digest := "^sha256:[a-f0-9]{64}$" -}}
{{- $digestImage := "^[^@[:space:]]+@sha256:[a-f0-9]{64}$" -}}
{{- $pub := .receipt | default dict -}}
{{- $deployment := .deployment | default dict -}}
{{- $data := $pub.data | default dict -}}
{{- if not (and (eq $pub.apiVersion "v1") (eq $pub.kind "ConfigMap") $pub.immutable
                (eq $deployment.apiVersion "apps/v1") (eq $deployment.kind "Deployment")
                (empty $pub.binaryData) (eq (len $data) 2) (get $data "state.json") (get $data "receipt.json")
                (regexMatch $digestImage .image)) -}}
  {{- fail "Kaname requires its sealed native model receipt and digest-pinned Deployment" -}}
{{- end -}}
{{- $owner := include "iori.kanamePublicationPublicInput" "kaname-publication-owner" | mustFromJson -}}
{{- $descriptorRaw := get $owner "delivery.json" -}}
{{- $descriptor := $descriptorRaw | mustFromJson -}}
{{- $hash := get $descriptor "manifestSha256" -}}
{{- $head := int64 (get $descriptor "migrationHead") -}}
{{- $manifests := include "iori.kanamePublicationPublicInput" "kaname-authority-delivery" | mustFromJson -}}
{{- if not (and (eq (len $owner) 2) (eq (len $descriptor) 5)
                (eq (get $descriptor "profile") $profile) (eq (get $descriptor "kanameImage") .image)
                (regexMatch $digestImage (get $descriptor "databaseImage")) (regexMatch $sha $hash)
                (eq $head (int64 (trim (get $owner "migration-version")))) (gt $head (int64 0))
                (deepEqual (keys $manifests | sortAlpha) (list "iori-controller.iam.yaml" "iori-installation.iam.yaml" "iori.iam.yaml" | sortAlpha))
                (eq (sha256sum ($manifests | mustToJson)) $hash)) -}}
  {{- fail "Kaname model delivery differs from its immutable owner descriptor" -}}
{{- end -}}
{{- $fingerprint := printf "sha256:%s" ($descriptorRaw | sha256sum) -}}
{{- $dbRecord := lookup "v1" "ConfigMap" "prt-kaname" "kaname-model-database" | default dict -}}
{{- $ownerRecord := lookup "v1" "ConfigMap" "prt-kaname" "kaname-publication-owner" | default dict -}}
{{- $bindings := dict "kaname-publication-receipt" $pub "kaname" $deployment "kaname-model-database" $dbRecord "kaname-publication-owner" $ownerRecord -}}
{{- range $name, $object := $bindings -}}
  {{- $meta := $object.metadata | default dict -}}
  {{- if not (and (eq $meta.name $name) (eq $meta.namespace "prt-kaname") $meta.uid $meta.resourceVersion
                   (not $meta.deletionTimestamp) (empty $meta.ownerReferences)
                   (eq (dig "labels" "app.kubernetes.io/managed-by" "" $meta) "Helm")
                   (eq (dig "annotations" "meta.helm.sh/release-name" "" $meta) "kaname")
                   (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $meta) "prt-kaname")
                   (eq (dig "annotations" "kaname.cloud/publication-profile" "" $meta) $profile)
                   (eq (dig "annotations" "kaname.cloud/publication-delivery-fingerprint" "" $meta) $fingerprint)) -}}
    {{- fail (printf "Kaname model object %s does not bind to the current Helm delivery" $name) -}}
  {{- end -}}
{{- end -}}
{{- $pinData := include "iori.kanamePublicationPublicInput" "kaname-model-database" | mustFromJson -}}
{{- $pin := get $pinData "database.json" | mustFromJson -}}
{{- $state := get $data "state.json" | mustFromJson -}}
{{- $receipt := get $data "receipt.json" | mustFromJson -}}
{{- $cluster := lookup "postgresql.cnpg.io/v1" "Cluster" "prt-kaname" "kaname-postgres" | default dict -}}
{{- if not (and (eq (len $pinData) 1) (eq (len $pin) 3)
                 (regexMatch "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$" (get $pin "clusterUID"))
                 (regexMatch "^-?[1-9][0-9]{0,18}$" (get $pin "systemIdentifier"))
                 (regexMatch "^[1-9][0-9]{0,9}$" (get $pin "databaseOID"))
                 (eq $cluster.apiVersion "postgresql.cnpg.io/v1") (eq $cluster.kind "Cluster")
                 (eq (dig "metadata" "name" "" $cluster) "kaname-postgres")
                 (eq (dig "metadata" "namespace" "" $cluster) "prt-kaname") (dig "metadata" "resourceVersion" "" $cluster)
                 (eq (dig "metadata" "uid" "" $cluster) (get $pin "clusterUID"))
                 (not (dig "metadata" "deletionTimestamp" "" $cluster))
                 (eq (dig "metadata" "labels" "app.kubernetes.io/managed-by" "" $cluster) "Helm")
                 (eq (dig "metadata" "annotations" "meta.helm.sh/release-name" "" $cluster) "kaname")
                 (eq (dig "metadata" "annotations" "meta.helm.sh/release-namespace" "" $cluster) "prt-kaname")
                 (eq (dig "spec" "imageName" "" $cluster) (get $descriptor "databaseImage"))
                 (eq (len $state) 2) (eq (get $state "phase") "sealed") (deepEqual $state.database $pin)
                 (eq (len $receipt) 7) (eq $receipt.profile $profile) (deepEqual $receipt.database $pin)
                 (eq (int64 $receipt.migrationHead) $head)) -}}
  {{- fail "Kaname sealed model receipt differs from its independent primary database pin" -}}
{{- end -}}
{{- $bootstrap := include "iori.kanamePublicationPublicInput" "bao-certificates-public" | mustFromJson -}}
{{- $identity := include "iori.kanamePublicationPublicInput" "iori-kind-identity" | mustFromJson -}}
{{- $boot := get $bootstrap "bootstrap-public.sha256" -}}
{{- $federation := get $identity "initial-federation.sha256" -}}
{{- $rawFederation := get $identity "initial-federation.json" -}}
{{- $expectedDelivery := dict "profile" $profile "manifestSha256" $hash "bootstrapPemSha256" $boot "initialFederationSha256" $federation -}}
{{- $fingerprintWire := printf "{\"profile\":%s,\"manifestSha256\":%s,\"bootstrapPemSha256\":%s,\"initialFederationSha256\":%s}"
                            ($profile | mustToJson) ($hash | mustToJson) ($boot | mustToJson) ($federation | mustToJson) -}}
{{- if not (and (eq (len $bootstrap) 1) (eq (len $identity) 3) (regexMatch $sha $boot) (regexMatch $sha $federation)
                (regexMatch "^[A-Za-z0-9_-]{43}$" (get $identity "signer.kid")) $rawFederation
                (le (len $rawFederation) 16384) (eq (sha256sum $rawFederation) $federation)
                (deepEqual $receipt.delivery $expectedDelivery)
                (eq $receipt.deliveryDigest (printf "sha256:%s" (sha256sum $fingerprintWire)))) -}}
  {{- fail "Kaname sealed native delivery does not bind the exact bootstrap and federation inputs" -}}
{{- end -}}
{{- $origin := $receipt.origin | default dict -}}
{{- $active := $receipt.active | default dict -}}
{{- if not (and (eq (len $origin) 3) (eq (int64 $origin.revision) (int64 1))
                (regexMatch $digest (get $origin "digest")) (regexMatch $sha (get $origin "catalogId"))
                (eq (len $active) 4) (ge (int64 $active.revision) (int64 1))
                (regexMatch $digest (get $active "digest")) (regexMatch $sha (get $active "catalogId"))
                (eq (get $active "projectorVersion") "granteffect/v2")
                (or (gt (int64 $active.revision) (int64 1))
                    (and (eq $active.digest $origin.digest) (eq $active.catalogId $origin.catalogId)))) -}}
  {{- fail "Kaname sealed native publication requires an exact revision 1 origin and a compatible active model" -}}
{{- end -}}
{{- include "iori.kanameNativePublicationPod" (dict "deployment" $deployment "image" .image "profile" $profile
              "fingerprint" $fingerprint "manifestSHA256" $hash "values" .Values) -}}
{{- dict "modelRevision" "1" "modelDigest" $origin.digest "catalogRevision" $origin.catalogId | toJson -}}
{{- end -}}

{{- define "iori.kanameNativePublicationPod" -}}
{{- $deployment := .deployment -}}
{{- $annotations := dig "spec" "template" "metadata" "annotations" (dict) $deployment -}}
{{- $spec := dig "spec" "template" "spec" (dict) $deployment -}}
{{- $init := get $spec "initContainers" | default list -}}
{{- $containers := get $spec "containers" | default list -}}
{{- if not (and (eq (get $annotations "kaname.cloud/publication-profile") .profile)
                (eq (get $annotations "kaname.cloud/publication-delivery-fingerprint") .fingerprint)
                (eq (len $init) 3) (eq (len $containers) 1)
                (eq (get $spec "serviceAccountName") "kaname") (eq (toString (get $spec "automountServiceAccountToken")) "false")) -}}
  {{- fail "Kaname must run the pinned native publication Pod layout" -}}
{{- end -}}
{{- $agent := index $init 0 -}}
{{- $goose := index $init 1 -}}
{{- $model := index $init 2 -}}
{{- $serve := index $containers 0 -}}
{{- $command := "/usr/local/bin/kaname-migrator" -}}
{{- $publishArgs := list "model" "startup" "--installation-state-file" "/etc/kaname/publication/state.json"
                     "--database-pin-file" "/etc/kaname/database/database.json" "--manifest-dir" "/etc/kaname/manifests"
                     "--manifest-sha256" .manifestSHA256 "--bootstrap-pem-sha256" "$(BOOTSTRAP_PUBLIC_KEY_SHA256)"
                     "--initial-federation-file" "/etc/kaname/publication-input/initial-federation.json"
                     "--initial-federation-sha256" "$(INITIAL_FEDERATION_SHA256)" -}}
{{- if not (and (eq $agent.name "openbao-private-agent") (eq $agent.image (include "iori.kindOpenBaoImage" .))
                (deepEqual $agent.command (list "/usr/bin/bao")) (deepEqual $agent.args (list "agent" "-config=/etc/iori/bao-private-agent/agent.hcl"))
                (eq $agent.restartPolicy "Always") (not (empty $agent.startupProbe))
                (eq $goose.name "migrate") (eq $goose.image .image)
                (deepEqual $goose.command (list $command "up")) (empty $goose.args) (empty $goose.restartPolicy)
                (eq $model.name "publish-model") (eq $model.image .image)
                (deepEqual $model.command (list $command)) (deepEqual $model.args $publishArgs) (empty $model.restartPolicy)
                (eq $serve.name "kaname") (eq $serve.image .image)
                (deepEqual $serve.command (list "/usr/local/bin/kaname" "serve")) (empty $serve.args)) -}}
  {{- fail "Kaname requires its pinned native serve, finite Goose, model startup and single private Agent" -}}
{{- end -}}
{{- include "iori.kanameCheckProjectedPublicationEnv" $model -}}
{{- $volumes := dict -}}
{{- $mounts := dict -}}
{{- range $volume := get $spec "volumes" | default list -}}
  {{- if hasKey $volumes $volume.name -}}{{- fail "duplicate Kaname volume" -}}{{- end -}}
  {{- $_ := set $volumes $volume.name $volume -}}
{{- end -}}
{{- range $mount := $model.volumeMounts | default list -}}
  {{- if hasKey $mounts $mount.name -}}{{- fail "duplicate Kaname model mount" -}}{{- end -}}
  {{- $_ := set $mounts $mount.name $mount -}}
{{- end -}}
{{- $required := dict "publication-state" (list "kaname-publication-receipt" "/etc/kaname/publication")
                        "publication-database" (list "kaname-model-database" "/etc/kaname/database")
                        "publication-input" (list "iori-kind-identity" "/etc/kaname/publication-input") -}}
{{- range $name, $binding := $required -}}
  {{- if not (and (eq (dig $name "configMap" "name" "" $volumes) (index $binding 0))
                   (eq (dig $name "mountPath" "" $mounts) (index $binding 1))
                   (dig $name "readOnly" false $mounts)) -}}
    {{- fail (printf "Kaname requires the exact read-only model projection %s" $name) -}}
  {{- end -}}
{{- end -}}
{{- $generation := int (dig "metadata" "generation" 0 $deployment) -}}
{{- $status := get $deployment "status" | default dict -}}
{{- if not (and (gt $generation 0) (eq (int (dig "spec" "replicas" 0 $deployment)) 1)
                (eq (dig "spec" "strategy" "type" "" $deployment) "Recreate")
                (eq (int (get $status "observedGeneration")) $generation)
                (eq (int (get $status "replicas")) 1) (eq (int (get $status "updatedReplicas")) 1)
                (eq (int (get $status "readyReplicas")) 1) (eq (int (get $status "availableReplicas")) 1)) -}}
  {{- fail "Kaname Deployment must be ready on the same pinned image as the sealed native publication" -}}
{{- end -}}
{{- end -}}
