{{- define "iori.apiCLILogin" -}}
{{- $api := .Values.api -}}
{{- $option := $api.cliLogin | default dict -}}
{{- if or (not (kindIs "map" $option)) (and (hasKey $option "enabled") (not (kindIs "bool" $option.enabled))) -}}
  {{- fail "api.cliLogin requires a boolean enabled flag" -}}
{{- end -}}
{{- if not $option.enabled -}}
  {{- dict | toJson -}}
{{- else -}}
{{- if not (and (eq .Release.Name "iori") (eq .Release.Namespace "prt-iori")) -}}
  {{- fail "the OpenBao CLI login profile requires Helm release iori in prt-iori" -}}
{{- end -}}
{{- $edge := .Values.portalEdge | default dict -}}
{{- $external := .Values.portal | default dict -}}
{{- $postgres := $option.postgres | default dict -}}
{{- if or (not (kindIs "map" $postgres)) (and (hasKey $postgres "enabled") (not (kindIs "bool" $postgres.enabled)))
          (gt (len $postgres) 1) (and $postgres (not (hasKey $postgres "enabled"))) -}}
  {{- fail "api.cliLogin.postgres accepts only its boolean enabled flag" -}}
{{- end -}}
{{- if not (and .Release.IsInstall $api.enabled (or $postgres.enabled (eq (toString $api.replicas) "1")) .Values.vaultRoute.enabled
                 $edge.enabled (not $external.enabled) (not .Values.vaultRoute.portalEnrollment)) -}}
  {{- fail "api.cliLogin requires a fresh install, the protected Vault route and its public Gateway. Multiple replicas require api.cliLogin.postgres.enabled" -}}
{{- end -}}
{{- $runtimeJSON := mustFromJson (required "api.cliLogin requires api.materialFiles.config.json" (get $api.materialFiles "config.json")) -}}
{{- $cfg := get $runtimeJSON "cliLogin" | default dict -}}
{{- $runtime := get $runtimeJSON "runtime" | default dict -}}
{{- $protected := dig "platform" "vault" "protected" (dict) $runtimeJSON -}}
{{- if not (and (kindIs "map" $cfg) (kindIs "map" $cfg.primary) (kindIs "map" $cfg.vault) (kindIs "map" $runtime)
                 (kindIs "map" $protected) (kindIs "map" $protected.kaname)
                 (eq (dig "platform" "vault" "authMode" "" $runtimeJSON) "protected-oauth")
                 (not (hasKey $runtime "publicPortalClientIdFile")) (not (dig "publicKaname" "portalClientId" "" $runtime))
                 (not (hasKey $protected "cliClientBindingFiles")) (not $protected.kaname.portalClientId)) -}}
  {{- fail "api.cliLogin requires primary and Vault JSON profiles with protected OAuth and Helm-owned client projections" -}}
{{- end -}}
{{- range $key := keys $option -}}
  {{- if not (has $key (list "enabled" "primary" "vault" "registration" "postgres")) -}}
    {{- fail "api.cliLogin has an unsupported option" -}}
  {{- end -}}
{{- end -}}
{{- if hasKey $cfg "postgres" -}}
  {{- fail "omit cliLogin.postgres from config.json because the OpenBao reader provides the durable session key" -}}
{{- end -}}
{{- $modes := list "primary" "vault" -}}
{{- if ne (hasKey $cfg "registration") (hasKey $option "registration") -}}
  {{- fail "registration CLI login requires both a config.json profile and Helm enrollment values" -}}
{{- end -}}
{{- if hasKey $cfg "registration" -}}
  {{- $modes = append $modes "registration" -}}
{{- end -}}
{{- if not (has "registration" $modes) -}}
  {{- fail "the OpenBao CLI login profile requires registration enrollment" -}}
{{- end -}}
{{- $profiles := dict "postgres" ($postgres.enabled | default false) "modes" $modes -}}
{{- $owned := list "iori-oauth-initializer" "kacho-iori-gateway" "iori-gateway" -}}
{{- $expectedOrigins := dict "primary" "https://iori-api.prt-iori.svc.cluster.local"
                            "registration" "https://iori-registration-login.prt-iori.svc.cluster.local"
                            "vault" "https://iori-vault-portal.prt-iori.svc.cluster.local" -}}
{{- $expectedIssuer := "https://kaname.prt-kaname.svc.cluster.local:9096" -}}
{{- $expectedAudiences := dict "primary" $expectedOrigins.primary "registration" $expectedIssuer
                              "vault" "https://openbao.prt-openbao.svc.cluster.local:8200" -}}
{{- $ownedKinds := list "Service" "StatefulSet" "Deployment" "Secret" "ServiceAccount" "Role" "RoleBinding" "ConfigMap" "Job" "NetworkPolicy" -}}
{{- $origins := list -}}
{{- $audiences := list -}}
{{- $clients := list -}}
{{- range $mode := $modes -}}
  {{- $values := get $option $mode -}}
  {{- $profile := get $cfg $mode -}}
  {{- if not (kindIs "map" $profile) -}}
    {{- fail (printf "cliLogin.%s must be a configuration map" $mode) -}}
  {{- end -}}
  {{- $kaname := $profile.kaname -}}
  {{- $name := printf "iori-api-oauth-%s" $mode -}}
  {{- $receiptName := printf "%s-receipt" $name -}}
  {{- if not (and (kindIs "map" $values) (eq (len $values) 1) (kindIs "map" $values.enrollment)) -}}
    {{- fail (printf "api.cliLogin.%s accepts only enrollment values when OpenBao is enabled" $mode) -}}
  {{- end -}}
  {{- $owned = concat $owned (list $name $receiptName) -}}
  {{- if not (and (kindIs "string" $values.enrollment.image)
                  (regexMatch `^([^@[:space:]]+/)?iori-adapter@sha256:[a-f0-9]{64}$` $values.enrollment.image)) -}}
    {{- fail (printf "api.cliLogin.%s.enrollment.image must pin the iori-adapter image by digest" $mode) -}}
  {{- end -}}
  {{- $_ := include "iori.publicGatewayHostname" (dict "origin" $profile.origin "field" (printf "cliLogin.%s.origin" $mode)) -}}
  {{- $audience := dig "publicKaname" "audience" "" $runtime -}}
  {{- if eq $mode "vault" -}}{{- $audience = $protected.kaname.audience -}}{{- end -}}
  {{- if eq $mode "registration" -}}{{- $audience = $runtime.kanameIssuer -}}{{- end -}}
  {{- if not (and (kindIs "map" $kaname) (eq $kaname.issuer $runtime.kanameIssuer) (eq $kaname.origin $runtime.kanameIssuer)
                  (kindIs "string" $audience) $audience (eq $kaname.audience $audience) (kindIs "slice" $profile.allowedAcrs) $profile.allowedAcrs) -}}
    {{- fail (printf "cliLogin.%s must use its installed Kaname issuer, admission audience and allowed ACRs" $mode) -}}
  {{- end -}}
  {{- if and (eq $mode "registration") (or (not (has "2" $profile.allowedAcrs)) (without $profile.allowedAcrs "2" "3")) -}}
    {{- fail "cliLogin.registration requires ACR 2 or higher" -}}
  {{- end -}}
  {{- if or (has $profile.origin $origins) (has $audience $audiences) (has $values.enrollment.clientName $clients) -}}
    {{- fail "api.cliLogin requires different origins, audiences and Kaname client names" -}}
  {{- end -}}
  {{- if not (and (eq $.Values.installationId "iori-mvp") (eq $profile.origin (get $expectedOrigins $mode))
                  (eq $kaname.issuer $expectedIssuer) (eq $kaname.audience (get $expectedAudiences $mode))
                  (eq $values.enrollment.bootstrapAudience $expectedIssuer)
                  (eq $values.enrollment.clientName (printf "iori-cli-%s" $mode))
                  (eq $values.enrollment.kanameNamespace "prt-kaname") (eq $values.enrollment.kanameTrustDomain "kaname.local")
                  (has "2" $profile.allowedAcrs) (not (without $profile.allowedAcrs "2" "3"))) -}}
    {{- fail (printf "cliLogin.%s does not match the installed Kind application gateway" $mode) -}}
  {{- end -}}
  {{- $origins = append $origins $profile.origin -}}
  {{- $audiences = append $audiences $audience -}}
  {{- $clients = append $clients $values.enrollment.clientName -}}
  {{- range $field := list "clientId" "clientIdFile" "clientSecretFile" "enrollmentReceipt" -}}
    {{- if hasKey $kaname $field -}}
      {{- fail (printf "omit cliLogin.%s.kaname.%s because Helm projects the native enrollment" $mode $field) -}}
    {{- end -}}
  {{- end -}}
  {{- $mount := printf "/var/run/iori/api-oauth-%s" $mode -}}
  {{- $enrollment := dict "name" $name "origin" $profile.origin "enrollment" $values.enrollment "kaname" $kaname
       "loginOnly" (ne $mode "primary") "mount" $mount "receiptMount" (printf "%s-receipt" $mount) "receiptName" $receiptName -}}
  {{- $_ := set $profiles $mode $enrollment -}}
{{- end -}}
{{- range .Values.components -}}
  {{- if and (has .kind $ownedKinds) (has .metadata.name $owned) -}}
    {{- fail "native API OAuth enrollment and prepackaged enrollment resources cannot be enabled together" -}}
  {{- end -}}
{{- end -}}
{{- $profiles | toJson -}}
{{- end -}}
{{- end -}}
