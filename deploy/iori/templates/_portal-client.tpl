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
