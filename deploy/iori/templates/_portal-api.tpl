{{- define "iori.apiCLILogin" -}}
{{- $api := .Values.api -}}
{{- $option := $api.cliLogin | default dict -}}
{{- if or (not (kindIs "map" $option)) (and (hasKey $option "enabled") (not (kindIs "bool" $option.enabled))) -}}
  {{- fail "api.cliLogin requires a boolean enabled flag" -}}
{{- end -}}
{{- if not $option.enabled -}}
  {{- dict | toJson -}}
{{- else -}}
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
  {{- if not (has $key (list "enabled" "primary" "vault" "postgres")) -}}
    {{- fail "api.cliLogin has an unsupported option" -}}
  {{- end -}}
{{- end -}}
{{- if hasKey $cfg "postgres" -}}
  {{- fail "omit cliLogin.postgres from config.json because Helm provisions a dedicated session key" -}}
{{- end -}}
{{- $profiles := dict "postgres" ($postgres.enabled | default false) -}}
{{- $resources := concat (list $api.materialSecret $api.migrationSecret $api.migrationCASecret $api.database.connectionSecret $api.database.caSecret
                             "iori-vault-route-connection") $api.controllerEnrollmentSecrets -}}
{{- range $mode := list "primary" "vault" -}}
  {{- $values := get $option $mode -}}
  {{- $profile := get $cfg $mode -}}
  {{- $kaname := $profile.kaname -}}
  {{- $name := printf "iori-api-oauth-%s" $mode -}}
  {{- $installSecret := printf "%s-install" $name -}}
  {{- if not (and (kindIs "map" $values) (eq (len $values) 2) (kindIs "map" $values.enrollment)
                   (regexMatch `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` ($values.secretName | default ""))
                   (not (has $values.secretName $resources)) (not (has $installSecret $resources)) (ne $values.secretName $installSecret)) -}}
    {{- fail (printf "api.cliLogin.%s requires a distinct Secret name and its own enrollment profile" $mode) -}}
  {{- end -}}
  {{- if not (and (kindIs "string" $values.enrollment.image)
                  (regexMatch `^([^@[:space:]]+/)?iori-adapter@sha256:[a-f0-9]{64}$` $values.enrollment.image)) -}}
    {{- fail (printf "api.cliLogin.%s.enrollment.image must pin the iori-adapter image by digest" $mode) -}}
  {{- end -}}
  {{- $resources = concat $resources (list $values.secretName $installSecret) -}}
  {{- $_ := include "iori.portalEdgeOrigin" (dict "origin" $profile.origin "field" (printf "cliLogin.%s.origin" $mode)) -}}
  {{- $audience := dig "publicKaname" "audience" "" $runtime -}}
  {{- if eq $mode "vault" -}}{{- $audience = $protected.kaname.audience -}}{{- end -}}
  {{- if not (and (kindIs "map" $kaname) (eq $kaname.issuer $runtime.kanameIssuer) (eq $kaname.origin $runtime.kanameIssuer)
                  (kindIs "string" $audience) $audience (eq $kaname.audience $audience) (kindIs "slice" $profile.allowedAcrs) $profile.allowedAcrs) -}}
    {{- fail (printf "cliLogin.%s must use its installed Kaname issuer, admission audience and allowed ACRs" $mode) -}}
  {{- end -}}
  {{- range $field := list "clientId" "clientIdFile" "clientSecretFile" "enrollmentReceipt" -}}
    {{- if hasKey $kaname $field -}}
      {{- fail (printf "omit cliLogin.%s.kaname.%s because Helm projects the native enrollment" $mode $field) -}}
    {{- end -}}
  {{- end -}}
  {{- $mount := printf "/var/run/iori/api-oauth-%s" $mode -}}
  {{- $_ := set $profiles $mode (dict "name" $name "origin" $profile.origin "secretName" $values.secretName "installSecret" $installSecret
       "enrollment" $values.enrollment "kaname" $kaname "loginOnly" (eq $mode "vault") "mount" $mount "receiptMount" (printf "%s-receipt" $mount)) -}}
{{- end -}}
{{- if or (eq $profiles.primary.origin $profiles.vault.origin) (eq $profiles.primary.kaname.audience $profiles.vault.kaname.audience)
          (eq $profiles.primary.enrollment.clientName $profiles.vault.enrollment.clientName) -}}
  {{- fail "api.cliLogin requires different origins, audiences and Kaname client names" -}}
{{- end -}}
{{- range .Values.components -}}
  {{- if and (has .kind (list "Secret" "ServiceAccount" "Role" "RoleBinding"))
             (has .metadata.name (list "iori-api-oauth-enrollment" $profiles.primary.secretName $profiles.vault.secretName
                                       $profiles.primary.installSecret $profiles.vault.installSecret)) -}}
    {{- fail "native API OAuth enrollment and prepackaged enrollment resources cannot be enabled together" -}}
  {{- end -}}
{{- end -}}
{{- $profiles | toJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.apiCLILoginResources" -}}
{{- $namespace := .root.Release.Namespace -}}
{{- $profiles := .profiles -}}
{{- range $profile := list $profiles.primary $profiles.vault -}}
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
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: iori-api-oauth-enrollment
  namespace: {{ $namespace | quote }}
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: iori-api-oauth-enrollment
  namespace: {{ $namespace | quote }}
rules:
  - apiGroups: [""]
    resources: [secrets]
    resourceNames: [{{ $profiles.primary.secretName | quote }}, {{ $profiles.vault.secretName | quote }}]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: iori-api-oauth-enrollment
  namespace: {{ $namespace | quote }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: iori-api-oauth-enrollment}
subjects:
  - {kind: ServiceAccount, name: iori-api-oauth-enrollment, namespace: {{ $namespace | quote }}}
{{ printf "\n---\n" -}}
{{- end -}}
