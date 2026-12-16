{{- define "iori.apiCLILogin" -}}
{{- $api := .Values.api -}}
{{- $openBao := dig "baoCertificates" "enabled" false $api -}}
{{- $option := $api.cliLogin | default dict -}}
{{- if or (not (kindIs "map" $option)) (and (hasKey $option "enabled") (not (kindIs "bool" $option.enabled))) -}}
  {{- fail "api.cliLogin requires a boolean enabled flag" -}}
{{- end -}}
{{- if not $option.enabled -}}
  {{- dict | toJson -}}
{{- else -}}
{{- if and $openBao (not (and (eq .Release.Name "iori") (eq .Release.Namespace "prt-iori"))) -}}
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
{{- if and $openBao (not (has "registration" $modes)) -}}
  {{- fail "the OpenBao CLI login profile requires registration enrollment" -}}
{{- end -}}
{{- $profiles := dict "postgres" ($postgres.enabled | default false) "modes" $modes "openBao" $openBao -}}
{{- $resources := concat (list $api.materialSecret $api.migrationSecret $api.migrationCASecret $api.database.connectionSecret $api.database.caSecret
                             "tls-iori-postgres-vault-route") $api.controllerEnrollmentSecrets -}}
{{- $owned := list "iori-api-oauth-enrollment" -}}
{{- $ownedKinds := list "Secret" "ServiceAccount" "Role" "RoleBinding" -}}
{{- if $openBao -}}
  {{- $owned = list "iori-oauth-initializer" -}}
  {{- $ownedKinds = concat $ownedKinds (list "ConfigMap" "Job" "NetworkPolicy") -}}
{{- end -}}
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
  {{- $installSecret := printf "%s-install" $name -}}
  {{- $receiptName := printf "%s-receipt" $name -}}
  {{- if $openBao -}}
    {{- if not (and (kindIs "map" $values) (eq (len $values) 1) (kindIs "map" $values.enrollment)) -}}
      {{- fail (printf "api.cliLogin.%s accepts only enrollment values when OpenBao is enabled" $mode) -}}
    {{- end -}}
    {{- $owned = concat $owned (list $name $receiptName) -}}
  {{- else -}}
    {{- if not (and (kindIs "map" $values) (eq (len $values) 2) (kindIs "map" $values.enrollment)
                     (regexMatch `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` ($values.secretName | default ""))
                     (not (has $values.secretName $resources)) (not (has $installSecret $resources)) (ne $values.secretName $installSecret)) -}}
      {{- fail (printf "api.cliLogin.%s requires a distinct Secret name and its own enrollment profile" $mode) -}}
    {{- end -}}
    {{- $resources = concat $resources (list $values.secretName $installSecret) -}}
    {{- $owned = concat $owned (list $values.secretName $installSecret) -}}
  {{- end -}}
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
       "loginOnly" (ne $mode "primary") "mount" $mount "receiptMount" (printf "%s-receipt" $mount) -}}
  {{- if $openBao -}}
    {{- $_ := set $enrollment "receiptName" $receiptName -}}
  {{- else -}}
    {{- $_ := set $enrollment "secretName" $values.secretName -}}
    {{- $_ := set $enrollment "installSecret" $installSecret -}}
  {{- end -}}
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

{{- define "iori.apiCLILoginResources" -}}
{{- $namespace := .root.Release.Namespace -}}
{{- $profiles := .profiles -}}
{{- $names := list -}}
{{- range $mode := $profiles.modes -}}
{{- $profile := get $profiles $mode -}}
{{- $names = append $names $profile.secretName -}}
{{ printf "\n---\n" -}}
apiVersion: v1
kind: Secret
metadata:
  name: {{ $profile.secretName | quote }}
  namespace: {{ $namespace | quote }}
  labels:
    iori.pro-robotech.io/installation-id: {{ $.root.Values.installationId | quote }}
  annotations:
    iori.pro-robotech.io/portal-client-name: {{ $profile.enrollment.clientName | quote }}
    iori.pro-robotech.io/kaname-issuer: {{ $profile.kaname.issuer | quote }}
    iori.pro-robotech.io/kaname-audience: {{ $profile.kaname.audience | quote }}
    iori.pro-robotech.io/portal-oauth-callback: {{ printf "%s/cli/v1/oauth/callback" $profile.origin | quote }}
    iori.pro-robotech.io/portal-api-origin: {{ $profiles.primary.origin | quote }}
type: Opaque
---
apiVersion: v1
kind: Secret
metadata:
  name: {{ $profile.installSecret | quote }}
  namespace: {{ $namespace | quote }}
type: Opaque
immutable: true
data:
  enrollment.json: {{ (get $.init $profile.name).config | b64enc | quote }}
  {{- range $file, $value := $profile.enrollment.materialFiles }}
  {{ $file | quote }}: {{ $value | b64enc | quote }}
  {{- end }}
{{- end }}
{{- if eq .serviceAccount "iori-api-oauth-enrollment" }}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: iori-api-oauth-enrollment
  namespace: {{ $namespace | quote }}
automountServiceAccountToken: false
{{- end }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: iori-api-oauth-enrollment
  namespace: {{ $namespace | quote }}
rules:
  - apiGroups: [""]
    resources: [secrets]
    resourceNames: {{ $names | toJson }}
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: iori-api-oauth-enrollment
  namespace: {{ $namespace | quote }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: iori-api-oauth-enrollment}
subjects:
  - {kind: ServiceAccount, name: {{ .serviceAccount | quote }}, namespace: {{ $namespace | quote }}}
{{ printf "\n---\n" -}}
{{- end -}}
