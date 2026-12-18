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
