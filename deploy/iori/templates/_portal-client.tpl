{{- define "iori.portalNames" -}}
{{- if hasKey . "loginOnlyPurpose" -}}
  {{- if not (and .loginOnly (kindIs "string" .loginOnlyPurpose) (has .loginOnlyPurpose (list "vault" "kaname-catalog"))) -}}
    {{- fail "portal.loginOnlyPurpose requires loginOnly and must be vault or kaname-catalog" -}}
  {{- end -}}
{{- end -}}
{{- if not .loginOnly -}}
  {{- dict "service" "iori-portal" "gateway" "iori-public-edge" | toJson -}}
{{- else if eq (.loginOnlyPurpose | default "vault") "kaname-catalog" -}}
  {{- dict "service" "iori-kaname-portal" "gateway" "iori-kaname-login-edge" | toJson -}}
{{- else -}}
  {{- dict "service" "iori-vault-portal" "gateway" "iori-vault-login-edge" | toJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.portalClientID" -}}
{{- $root := index . 0 -}}
{{- $name := index . 1 -}}
{{- $issuer := index . 2 -}}
{{- $audience := index . 3 -}}
{{- $origin := index . 4 -}}
{{- $namespace := $root.Release.Namespace -}}
{{- $dns := `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$` -}}
{{- if not (and (kindIs "string" $name) (regexMatch $dns $name) (le (len $name) 253)) -}}
{{- fail "portal OAuth enrollment lookup requires one exact Secret name in the release namespace" -}}
{{- end -}}
{{- if not (and (kindIs "string" $issuer) $issuer (kindIs "string" $audience) $audience
                (kindIs "string" $origin) $origin $root.Values.installationId) -}}
{{- fail "portal OAuth enrollment lookup requires the installed issuer, audience and portal origin" -}}
{{- end -}}
{{- /* The bootstrap release owns enrollment and Secret publication. Read only the exact projected Secret. */ -}}
{{- $enrollment := lookup "v1" "Secret" $namespace $name -}}
{{- if not $enrollment -}}
{{- fail "portal OAuth enrollment Secret is missing: install the bootstrap release first and enable server lookup, or provide the explicit confidential client ID" -}}
{{- end -}}
{{- $metadata := $enrollment.metadata | default dict -}}
{{- $annotations := $metadata.annotations | default dict -}}
{{- $labels := $metadata.labels | default dict -}}
{{- $data := $enrollment.data | default dict -}}
{{- if not (and (eq $enrollment.apiVersion "v1") (eq $enrollment.kind "Secret") (eq $enrollment.type "Opaque")
  (kindIs "bool" $enrollment.immutable) $enrollment.immutable
  (eq $metadata.name $name) (eq $metadata.namespace $namespace) (not $metadata.deletionTimestamp)
  (eq (get $labels "iori.pro-robotech.io/portal-client-ready") "true")
  (eq (get $labels "iori.pro-robotech.io/installation-id") $root.Values.installationId)
  (eq (get $annotations "iori.pro-robotech.io/kaname-issuer") $issuer)
  (eq (get $annotations "iori.pro-robotech.io/kaname-audience") $audience)
  (eq (get $annotations "iori.pro-robotech.io/portal-oauth-callback") (printf "%s/cli/v1/oauth/callback" $origin))
  (eq (len $data) 2) (kindIs "string" (get $data "client-id")) (not (empty (get $data "client-id")))
  (kindIs "string" (get $data "oauth-client-secret")) (not (empty (get $data "oauth-client-secret")))) -}}
{{- fail "portal OAuth enrollment Secret must be ready, immutable and scoped to this installation, issuer, audience and callback" -}}
{{- end -}}
{{- $encoded := get $data "client-id" -}}
{{- $clientID := $encoded | b64dec -}}
{{- if not (and (regexMatch `^oic-[0-9a-hjkmnp-tv-z]{17}$` $clientID) (eq ($clientID | b64enc) $encoded)) -}}
{{- fail "portal OAuth enrollment Secret contains an invalid confidential client ID" -}}
{{- end -}}
{{- $clientID -}}
{{- end -}}

{{- define "iori.vaultPortalClientIDs" -}}
{{- $root := .root -}}
{{- $enrollment := $root.Values.vaultRoute.portalEnrollment -}}
{{- $portal := $root.Values.portal | default dict -}}
{{- if not (and $root.Values.vaultRoute.enabled (kindIs "map" $enrollment) (eq (len $enrollment) 2)
                (hasKey $enrollment "secretName") (hasKey $enrollment "portalOrigin")
                $portal.enabled (not $portal.loginOnly) (not $portal.kaname.clientId)) -}}
  {{- fail "vaultRoute.portalEnrollment requires the primary portal with an enrolled client and the distinct Vault portal Secret and origin" -}}
{{- end -}}
{{- $publicSecret := (index $portal.materialFiles "oauth-client-secret").secretName -}}
{{- if not (and (eq $portal.kaname.issuer .issuer) (ne $portal.kaname.audience .audience)
                (ne $portal.origin $enrollment.portalOrigin) (ne $publicSecret $enrollment.secretName)) -}}
  {{- fail "the two portal enrollments must use the same issuer with distinct origins, audiences and Secrets" -}}
{{- end -}}
{{- $public := include "iori.portalClientID" (list $root $publicSecret .issuer $portal.kaname.audience $portal.origin) -}}
{{- $vault := include "iori.portalClientID" (list $root $enrollment.secretName .issuer .audience $enrollment.portalOrigin) -}}
{{- if eq $public $vault -}}
  {{- fail "the two enrollments must have independent OAuth client IDs" -}}
{{- end -}}
{{- dict "public" $public "vault" $vault | toJson -}}
{{- end -}}

{{- define "iori.bindVaultPortalClient" -}}
{{- if and .kaname.portalClientId (ne .kaname.portalClientId .clientIDs.vault) -}}
  {{- fail "the configured Vault OAuth client differs from its enrollment" -}}
{{- end -}}
{{- $bindings := .bindings.clientBindings | default dict -}}
{{- if not (kindIs "map" $bindings) -}}
  {{- fail "Vault clientBindings must be a map" -}}
{{- end -}}
{{- if and (hasKey $bindings .clientIDs.public) (ne (get $bindings .clientIDs.public) .clientIDs.vault) -}}
  {{- fail "the configured public OAuth client binding differs from its enrollment" -}}
{{- end -}}
{{- $_ := set .kaname "portalClientId" .clientIDs.vault -}}
{{- $_ := set $bindings .clientIDs.public .clientIDs.vault -}}
{{- $_ := set .bindings "clientBindings" $bindings -}}
{{- end -}}
