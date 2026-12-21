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
{{- $allowedServices := concat $identityReaders (list "iori-workload-plan-owner" "iori-vault-projection-owner") -}}
{{- $prefix := "spiffe://iori-kind.local/ns/prt-iori/sa/" -}}
{{- $required := list "callerUri" "spkiSha256" "targetId" "accountId" "applicationId" "namespaceUid" "serviceAccountUid" "podInstance" -}}
{{- $uid := `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` -}}
{{- $grantKeys := dict -}}
{{- $callerPins := dict -}}
{{- $pinCallers := dict -}}
{{- range $entry := $entries -}}
  {{- if not (kindIs "map" $entry) -}}
    {{- fail "api.workloadObservationReaders entries must be exact delivery observation grants" -}}
  {{- end -}}
  {{- range $key := keys $entry -}}
    {{- if not (or (has $key $required) (eq $key "configMaps")) -}}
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
                      (regexMatch `^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$` $name)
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
{{- dict "grants" $grants "peers" (uniq $peers) | mustToJson -}}
{{- end -}}
