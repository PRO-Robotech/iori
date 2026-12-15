{{- define "iori.kanamePublicationPins" -}}
{{- $receipt := .receipt | default dict -}}
{{- $job := .job | default dict -}}
{{- $deployment := .deployment | default dict -}}
{{- $installMetadata := list (dig "metadata" (dict) $receipt) (dig "metadata" (dict) $job) -}}
{{- if or (not $receipt.immutable) (not (regexMatch `^[^@[:space:]]+@sha256:[a-f0-9]{64}$` .image)) -}}
  {{- fail "API requires the immutable Kaname publication receipt and a digest-pinned Kaname image" -}}
{{- end -}}
{{- range $metadata := $installMetadata -}}
  {{- if not (and $metadata.uid (not $metadata.deletionTimestamp)
                   (eq (dig "labels" "app.kubernetes.io/managed-by" "" $metadata) "Helm")
                   (eq (dig "annotations" "meta.helm.sh/release-name" "" $metadata) "kaname")
                   (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $metadata) "prt-kaname")
                   (eq (dig "annotations" "kaname.cloud/publication-profile" "" $metadata) "initial-full-v1")) -}}
    {{- fail "Kaname publication receipt and Job must belong to the current kaname release in prt-kaname" -}}
  {{- end -}}
{{- end -}}
{{- $fingerprint := dig "metadata" "annotations" "kaname.cloud/publication-delivery-fingerprint" "" $job -}}
{{- $data := $receipt.data | default dict -}}
{{- if not (and (regexMatch `^sha256:[a-f0-9]{64}$` $fingerprint)
                 (eq (dig "metadata" "annotations" "kaname.cloud/publication-delivery-fingerprint" "" $receipt) $fingerprint)
                 (eq (dig "spec" "template" "metadata" "annotations" "kaname.cloud/publication-delivery-fingerprint" "" $job) $fingerprint)
                 (eq (len $data) 4) (eq (get $data "deliveryFingerprint") $fingerprint)
                 (eq (get $data "revision") "1")
                 (regexMatch `^sha256:[a-f0-9]{64}$` (get $data "digest"))
                 (regexMatch `^[a-f0-9]{64}$` (get $data "catalogId"))) -}}
  {{- fail "Kaname publication receipt must bind the initial revision and digests to the verified delivery" -}}
{{- end -}}
{{- $complete := false -}}
{{- range (dig "status" "conditions" (list) $job) -}}
  {{- if and (eq .type "Complete") (eq .status "True") -}}
    {{- $complete = true -}}
  {{- end -}}
{{- end -}}
{{- $verified := 0 -}}
{{- range (dig "spec" "template" "spec" "initContainers" (list) $job) -}}
  {{- if and (eq .name "complete-publication") (eq .image $.image) -}}
    {{- $verified = add1 $verified -}}
  {{- end -}}
{{- end -}}
{{- if not (and $complete (eq (toString (dig "status" "succeeded" "" $job)) "1") (eq $verified 1)) -}}
  {{- fail "Kaname publication Job must complete with the expected Kaname image" -}}
{{- end -}}
{{- $deploymentMeta := dig "metadata" (dict) $deployment -}}
{{- $generation := int (dig "generation" 0 $deploymentMeta) -}}
{{- $replicas := int (dig "spec" "replicas" 0 $deployment) -}}
{{- $observed := dig "status" (dict) $deployment -}}
{{- $servingImage := "" -}}
{{- range (dig "spec" "template" "spec" "containers" (list) $deployment) -}}
  {{- if eq .name "kaname" -}}
    {{- $servingImage = .image -}}
  {{- end -}}
{{- end -}}
{{- if not (and $deploymentMeta.uid (not $deploymentMeta.deletionTimestamp)
                 (eq (dig "annotations" "meta.helm.sh/release-name" "" $deploymentMeta) "kaname")
                 (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $deploymentMeta) "prt-kaname")
                 (eq $servingImage .image) (gt $generation 0) (gt $replicas 0)
                 (eq (int (get $observed "observedGeneration")) $generation)
                 (eq (int (get $observed "updatedReplicas")) $replicas)
                 (eq (int (get $observed "availableReplicas")) $replicas)) -}}
  {{- fail "Kaname Deployment must be ready on the same pinned image as the publication Job" -}}
{{- end -}}
{{- dict "modelRevision" $data.revision "modelDigest" $data.digest "catalogRevision" $data.catalogId | toJson -}}
{{- end -}}
