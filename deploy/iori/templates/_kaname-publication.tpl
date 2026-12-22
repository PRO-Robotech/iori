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

{{- define "iori.kanameCheckProjectedPublicationEnv" -}}
{{- $env := dict -}}
{{- $refs := dict "BOOTSTRAP_PUBLIC_KEY_SHA256" (dict "name" "bao-certificates-public" "key" "bootstrap-public.sha256")
                 "INITIAL_FEDERATION_SHA256" (dict "name" "iori-kind-identity" "key" "initial-federation.sha256")
                 "ACL_INITIAL_FEDERATION_SHA256" (dict "name" "iori-kind-identity" "key" "acl-initial-federation.sha256") -}}
{{- $names := keys $refs -}}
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
{{- end -}}

{{- define "iori.kanamePublicationPins" -}}
{{- $profile := "kaname-model-installation/v1" -}}
{{- $sha := "^[a-f0-9]{64}$" -}}
{{- $digest := "^sha256:[a-f0-9]{64}$" -}}
{{- $digestImage := "^[^@[:space:]]+@sha256:[a-f0-9]{64}$" -}}
{{- $pub := .receipt | default dict -}}
{{- $deployment := .deployment | default dict -}}
{{- $data := $pub.data | default dict -}}
{{- if ne (dig "metadata" "annotations" "kaname.cloud/publication-profile" "" $deployment) $profile -}}
  {{- fail "Kaname requires its native kaname-model-installation/v1 Deployment" -}}
{{- end -}}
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
                (deepEqual (keys $manifests | sortAlpha) (list "iori-acl-controller.iam.yaml" "iori-controller.iam.yaml" "iori-installation.iam.yaml" "iori.iam.yaml" | sortAlpha))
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
{{- $aclFederation := get $identity "acl-initial-federation.sha256" -}}
{{- $rawACLFederation := get $identity "acl-initial-federation.json" -}}
{{- $expectedDelivery := dict "profile" $profile "manifestSha256" $hash "bootstrapPemSha256" $boot
                                  "initialFederationSha256" $federation "aclInitialFederationSha256" $aclFederation -}}
{{- $fingerprintWire := printf "{\"profile\":%s,\"manifestSha256\":%s,\"bootstrapPemSha256\":%s,\"initialFederationSha256\":%s,\"aclInitialFederationSha256\":%s}"
                            ($profile | mustToJson) ($hash | mustToJson) ($boot | mustToJson) ($federation | mustToJson) ($aclFederation | mustToJson) -}}
{{- if not (and (eq (len $bootstrap) 1) (eq (len $identity) 5) (regexMatch $sha $boot) (regexMatch $sha $federation)
                (regexMatch $sha $aclFederation) $rawACLFederation (le (len $rawACLFederation) 16384)
                (eq (sha256sum $rawACLFederation) $aclFederation) (ne $aclFederation $federation)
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
              "fingerprint" $fingerprint "manifestSHA256" $hash) -}}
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
                     "--initial-federation-sha256" "$(INITIAL_FEDERATION_SHA256)"
                     "--acl-initial-federation-file" "/etc/kaname/publication-input/acl-initial-federation.json"
                     "--acl-initial-federation-sha256" "$(ACL_INITIAL_FEDERATION_SHA256)" -}}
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
{{- $gates := dict "kaname" (list "IORI_MODEL_PUBLICATION_RECEIPT" "receipt.json") -}}
{{- range $stage := list $agent $goose $model $serve -}}
  {{- $found := list -}}
  {{- range $source := $stage.envFrom | default list -}}
    {{- if eq (dig "configMapRef" "name" "" $source) "kaname-publication-receipt" -}}
      {{- fail "Kaname publication requires individual ConfigMap keys" -}}
    {{- end -}}
  {{- end -}}
  {{- range $env := $stage.env | default list -}}
    {{- $ref := dig "valueFrom" "configMapKeyRef" (dict) $env -}}
    {{- if or (has $env.name (list "IORI_MODEL_INSTALLATION_STATE" "IORI_MODEL_PUBLICATION_RECEIPT")) (eq $ref.name "kaname-publication-receipt") -}}
      {{- if or $ref.optional (ne $ref.name "kaname-publication-receipt") (not (empty $env.value)) -}}
        {{- fail "Kaname publication key must be mandatory" -}}
      {{- end -}}
      {{- $found = append (append $found $env.name) $ref.key -}}
    {{- end -}}
  {{- end -}}
  {{- if not (deepEqual $found (get $gates $stage.name | default list)) -}}
    {{- fail (printf "Kaname publication keys do not match stage %s" $stage.name) -}}
  {{- end -}}
{{- end -}}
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
{{- $stateProjection := dig "publication-state" "projected" (dict) $volumes -}}
{{- $keys := get $stateProjection "sources" | default list -}}
{{- if not (and (eq (toString $stateProjection.defaultMode) "288") (eq (len $keys) 2)) -}}
  {{- fail "Kaname needs the initial state and optional receipt in one projected volume" -}}
{{- end -}}
{{- range $i, $key := list "state.json" "receipt.json" -}}
  {{- $entry := index $keys $i -}}
  {{- $cm := get $entry "configMap" | default dict -}}
  {{- if not (and (eq (len $entry) 1) (eq $cm.name "kaname-publication-receipt")
                   (eq (dig "optional" false $cm) (eq $i 1))
                   (deepEqual $cm.items (list (dict "key" $key "path" $key)))) -}}
    {{- fail (printf "Kaname requires the exact publication projection of %s" $key) -}}
  {{- end -}}
{{- end -}}
{{- $mount := get $mounts "publication-state" | default dict -}}
{{- if not (and (eq $mount.mountPath "/etc/kaname/publication") $mount.readOnly (empty $mount.subPath) (empty $mount.subPathExpr)) -}}
  {{- fail "Kaname requires the exact read-only model projection publication-state" -}}
{{- end -}}
{{- $required := dict "publication-database" (list "kaname-model-database" "/etc/kaname/database")
                        "publication-input" (list "iori-kind-identity" "/etc/kaname/publication-input") -}}
{{- range $name, $binding := $required -}}
  {{- if not (and (eq (dig $name "configMap" "name" "" $volumes) (index $binding 0))
                   (not (dig $name "configMap" "optional" false $volumes))
                   (eq (dig $name "mountPath" "" $mounts) (index $binding 1))
                   (dig $name "readOnly" false $mounts)
                   (empty (dig $name "subPath" "" $mounts)) (empty (dig $name "subPathExpr" "" $mounts))) -}}
    {{- fail (printf "Kaname requires the exact read-only model projection %s" $name) -}}
  {{- end -}}
{{- end -}}
{{- $identityItems := dig "publication-input" "configMap" "items" (list) $volumes -}}
{{- if not (deepEqual $identityItems (list (dict "key" "initial-federation.json" "path" "initial-federation.json")
                                          (dict "key" "acl-initial-federation.json" "path" "acl-initial-federation.json"))) -}}
  {{- fail "Kaname model requires the exact projected federation intents" -}}
{{- end -}}
{{- $sources := dig "module-manifests" "projected" "sources" (list) $volumes -}}
{{- $source := first $sources | default dict -}}
{{- $items := dig "configMap" "items" (list) $source -}}
{{- if not (and (eq (len $sources) 1) (eq (len $source) 1)
                 (eq (dig "configMap" "name" "" $source) "kaname-authority-delivery")
                 (eq (toString (dig "configMap" "optional" "" $source)) "false") (eq (len $items) 4)
                 (eq (dig "module-manifests" "mountPath" "" $mounts) "/etc/kaname/manifests")
                 (dig "module-manifests" "readOnly" false $mounts)
                 (empty (dig "module-manifests" "subPath" "" $mounts)) (empty (dig "module-manifests" "subPathExpr" "" $mounts))) -}}
  {{- fail "Kaname requires the read-only kaname-authority-delivery manifest projection" -}}
{{- end -}}
{{- range $name := list "iori.iam.yaml" "iori-installation.iam.yaml" "iori-controller.iam.yaml" "iori-acl-controller.iam.yaml" -}}
  {{- if not (has (dict "key" $name "path" $name) $items) -}}
    {{- fail (printf "Kaname model requires the projected manifest %s" $name) -}}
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
