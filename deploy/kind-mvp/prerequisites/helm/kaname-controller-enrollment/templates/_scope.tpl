{{- define "iori.controllerEnrollment.scope" -}}
{{- $v := .Values -}}
{{- if not (and .Release.IsInstall (eq .Release.Namespace "prt-iori") (has $v.phase (list "seed" "prepare"))) -}}
  {{- fail "controller enrollment requires a separate Helm install in prt-iori with phase seed or prepare" -}}
{{- end -}}
{{- $dns := `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` -}}
{{- range $key, $value := dict "installationId" $v.installationId "secretName" $v.secretName "controller.keyName" $v.controller.keyName -}}
  {{- if not (and (kindIs "string" $value) (regexMatch $dns $value)) -}}
    {{- fail (printf "controller enrollment requires a DNS label for %s" $key) -}}
  {{- end -}}
{{- end -}}
{{- if not (and (regexMatch `^acc[0-9a-hjkmnp-tv-z]{17}$` $v.controller.accountId)
                 (regexMatch `^sva[0-9a-hjkmnp-tv-z]{17}$` $v.controller.serviceAccountId)
                 (regexMatch `^spiffe://[a-z0-9._-]{1,255}/ns/prt-iori/sa/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` $v.controller.peerUri)) -}}
  {{- fail "controller enrollment requires the exact Kaname account, service account and controller SPIFFE identity" -}}
{{- end -}}
{{- if not (and (eq $v.kaname.issuer "https://kaname.prt-kaname.svc.cluster.local:9096")
                 (regexMatch `^[!-~]{1,512}$` $v.kaname.audience) (ne $v.kaname.issuer $v.kaname.audience)) -}}
  {{- fail "controller enrollment requires the canonical Kind Kaname issuer and exact private audience" -}}
{{- end -}}
{{- dict "iori.pro-robotech.io/kaname-issuer" $v.kaname.issuer
         "iori.pro-robotech.io/kaname-audience" $v.kaname.audience
         "iori.pro-robotech.io/controller-account-id" $v.controller.accountId
         "iori.pro-robotech.io/controller-service-account-id" $v.controller.serviceAccountId
         "iori.pro-robotech.io/controller-peer-uri" $v.controller.peerUri
         "iori.pro-robotech.io/controller-key-name" $v.controller.keyName | mustToJson -}}
{{- end -}}
