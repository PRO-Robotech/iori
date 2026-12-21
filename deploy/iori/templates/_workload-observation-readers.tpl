{{- define "iori.workloadObservationReaders" -}}
{{- $entries := list -}}
{{- if hasKey .Values.api "workloadObservationReaders" -}}
  {{- $entries = .Values.api.workloadObservationReaders -}}
{{- end -}}
{{- if not (kindIs "slice" $entries) -}}
  {{- fail "api.workloadObservationReaders must be a list of exact delivery observation grants" -}}
{{- end -}}
{{- $grants := list -}}
{{- $peers := list -}}
{{- $identityReaders := list "iori-workload-readback" "iori-workload-profile-owner" -}}
{{- $guardService := "iori-scoped-workload-guard" -}}
{{- $allowedServices := concat $identityReaders (list "iori-workload-plan-owner" "iori-vault-projection-owner" $guardService) -}}
{{- $prefix := "spiffe://iori-kind.local/ns/prt-iori/sa/" -}}
{{- $required := list "callerUri" "spkiSha256" "targetId" "accountId" "applicationId" "namespaceUid" "serviceAccountUid" "podInstance" -}}
{{- $uid := `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` -}}
{{- $uuid := `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$` -}}
{{- $dnsSubdomain := `^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$` -}}
{{- $grantKeys := dict -}}
{{- $callerPins := dict -}}
{{- $pinCallers := dict -}}
{{- $guard := false -}}
{{- range $entry := $entries -}}
  {{- if not (kindIs "map" $entry) -}}
    {{- fail "api.workloadObservationReaders entries must be exact delivery observation grants" -}}
  {{- end -}}
  {{- range $key := keys $entry -}}
    {{- if not (or (has $key $required) (has $key (list "configMaps" "deployment"))) -}}
      {{- fail "api.workloadObservationReaders accepts only grant fields and podInstance" -}}
    {{- end -}}
  {{- end -}}
  {{- range $key := $required -}}
    {{- if not (and (kindIs "string" (get $entry $key)) (get $entry $key)) -}}
      {{- fail (printf "api.workloadObservationReaders requires an exact %s" $key) -}}
    {{- end -}}
  {{- end -}}
  {{- $caller := $entry.callerUri -}}
  {{- $service := trimPrefix $prefix $caller -}}
  {{- $pin := $entry.spkiSha256 -}}
  {{- if not (and (hasPrefix $prefix $caller) (has $service $allowedServices)
                  (regexMatch `^[0-9a-f]{64}$` $pin) (ne $pin (repeat 64 "0"))
                  (regexMatch `^acc[0-9abcdefghjkmnpqrstvwxyz]{17}$` $entry.accountId)
                  (regexMatch `^iap-[0-9a-hjkmnp-tv-z]{17}$` $entry.applicationId)
                  (regexMatch $uid $entry.namespaceUid) (regexMatch $uid $entry.serviceAccountUid)
                  (ne $entry.namespaceUid $entry.serviceAccountUid)
                  (regexMatch `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$` $entry.podInstance)) -}}
    {{- fail "api.workloadObservationReaders requires an exact delivery service SPIFFE URI, SPKI, workload identity and podInstance" -}}
  {{- end -}}
  {{- $key := printf "%s/%s/%s/%s" $caller $entry.targetId $entry.accountId $entry.applicationId -}}
  {{- if eq $service $guardService -}}
    {{- $deployment := get $entry "deployment" -}}
    {{- if not (and (eq $entry.targetId "initial-workload") (not (hasKey $entry "configMaps"))) -}}
      {{- fail "api.workloadObservationReaders Guard requires initial-workload and forbids configMaps" -}}
    {{- end -}}
    {{- if not (and (kindIs "map" $deployment) (eq (len $deployment) 6)) -}}
      {{- fail "api.workloadObservationReaders Guard requires an exact deployment object" -}}
    {{- end -}}
    {{- range $field := list "projectId" "environmentId" "componentId" "deploymentName" "deploymentUid" -}}
      {{- if not (kindIs "string" (get $deployment $field)) -}}
        {{- fail (printf "api.workloadObservationReaders Guard deployment requires an exact %s" $field) -}}
      {{- end -}}
    {{- end -}}
    {{- if not (and (regexMatch `^prj[0-9abcdefghjkmnpqrstvwxyz]{17}$` $deployment.projectId)
                    (regexMatch `^ien-[0-9a-hjkmnp-tv-z]{17}$` $deployment.environmentId)
                    (regexMatch $uid $deployment.componentId)
                    (le (len $deployment.deploymentName) 253) (regexMatch $dnsSubdomain $deployment.deploymentName)
                    (regexMatch $uuid $deployment.deploymentUid) (regexMatch $uuid $entry.namespaceUid) (regexMatch $uuid $entry.serviceAccountUid)
                    (ne $deployment.deploymentUid $entry.namespaceUid) (ne $deployment.deploymentUid $entry.serviceAccountUid)) -}}
      {{- fail "api.workloadObservationReaders Guard requires an exact deployment identity" -}}
    {{- end -}}
    {{- if not (and (kindIs "map" $deployment.selectorLabels) $deployment.selectorLabels) -}}
      {{- fail "api.workloadObservationReaders Guard deployment requires a nonempty selectorLabels map of strings" -}}
    {{- end -}}
    {{- range $label, $value := $deployment.selectorLabels -}}
      {{- if not (and $label (kindIs "string" $value)) -}}
        {{- fail "api.workloadObservationReaders Guard deployment requires a nonempty selectorLabels map of strings" -}}
      {{- end -}}
    {{- end -}}
    {{- $key = printf "%s/%s" $key $deployment.environmentId -}}
    {{- $guard = true -}}
  {{- else if hasKey $entry "deployment" -}}
    {{- fail "api.workloadObservationReaders deployment is reserved for the scoped workload Guard" -}}
  {{- end -}}
  {{- if or (hasKey $grantKeys $key) (and (hasKey $callerPins $caller) (ne (get $callerPins $caller) $pin))
            (and (hasKey $pinCallers $pin) (ne (get $pinCallers $pin) $caller)) -}}
    {{- fail "api.workloadObservationReaders requires unique grants and a separate SPKI per delivery service" -}}
  {{- end -}}
  {{- $_ := set $grantKeys $key true -}}
  {{- $_ := set $callerPins $caller $pin -}}
  {{- $_ := set $pinCallers $pin $caller -}}
  {{- if hasKey $entry "configMaps" -}}
    {{- if not (and (kindIs "slice" $entry.configMaps)
                    (or (not (has $service $identityReaders)) (empty $entry.configMaps))) -}}
      {{- fail "api.workloadObservationReaders configMaps must be a list for a material reader" -}}
    {{- end -}}
    {{- $names := dict -}}
    {{- range $name := $entry.configMaps -}}
      {{- if not (and (kindIs "string" $name) (le (len $name) 253)
                      (regexMatch $dnsSubdomain $name)
                      (not (hasKey $names $name))) -}}
        {{- fail "api.workloadObservationReaders configMaps requires distinct exact ConfigMap names" -}}
      {{- end -}}
      {{- $_ := set $names $name true -}}
    {{- end -}}
  {{- end -}}
  {{- $grants = append $grants (omit $entry "podInstance") -}}
  {{- $peers = append $peers (dict "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" "prt-iori"))
         "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" $service "app.kubernetes.io/instance" $entry.podInstance))) -}}
{{- end -}}
{{- $podAudit := dict -}}
{{- if $guard -}}
  {{- $podAudit = get .Values.api "workloadPodAudit" -}}
  {{- if not (and (kindIs "map" $podAudit) (eq (len $podAudit) 3)) -}}
    {{- fail "api.workloadPodAudit requires exactly claimName, webhookName and podCreator for the scoped workload Guard" -}}
  {{- end -}}
  {{- range $field := list "claimName" "webhookName" "podCreator" -}}
    {{- if not (kindIs "string" (get $podAudit $field)) -}}
      {{- fail "api.workloadPodAudit requires exactly claimName, webhookName and podCreator for the scoped workload Guard" -}}
    {{- end -}}
  {{- end -}}
  {{- if not (and (le (len $podAudit.claimName) 253) (regexMatch $dnsSubdomain $podAudit.claimName)
                 (le (len $podAudit.webhookName) 253) (regexMatch $dnsSubdomain $podAudit.webhookName)
                 (regexMatch `^[!-~]{1,512}$` $podAudit.podCreator)) -}}
    {{- fail "api.workloadPodAudit requires an exact PVC name, authorizing webhook and Pod creator" -}}
  {{- end -}}
{{- else if hasKey .Values.api "workloadPodAudit" -}}
  {{- fail "api.workloadPodAudit requires a scoped workload Guard grant" -}}
{{- end -}}
{{- dict "grants" $grants "peers" (uniq $peers) "podAudit" $podAudit | mustToJson -}}
{{- end -}}
