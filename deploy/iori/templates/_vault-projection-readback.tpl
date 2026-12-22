{{- define "iori.vaultProjectionReadbackSource" -}}
{{- if ne .kind "ConfigMap" -}}{{- fail "vaultProjection accepts only public ConfigMap inputs" -}}{{- end -}}
{{- $namespace := .namespace | default "prt-openbao" -}}
{{- $source := lookup "v1" "ConfigMap" $namespace .name -}}
{{- $meta := $source.metadata | default dict -}}
{{- $labels := $meta.labels | default dict -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- if not (and $source $source.immutable (eq $meta.name .name) (eq $meta.namespace $namespace)
                 (regexMatch `^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$` ($meta.uid | default ""))
                 (ne $meta.uid "00000000-0000-0000-0000-000000000000") $meta.resourceVersion
                 (not $meta.deletionTimestamp) (eq (get $labels "app.kubernetes.io/managed-by") "Helm")
                 (eq (get $annotations "meta.helm.sh/release-name") .release)
                 (eq (get $annotations "meta.helm.sh/release-namespace") $namespace) (not $source.binaryData)) -}}
  {{- fail (printf "vaultProjection requires the immutable Helm-owned OpenBao %s %s" .kind .name) -}}
{{- end -}}
{{- $data := $source.data | default dict -}}
{{- $selected := dict -}}
{{- range $key := .keys -}}
  {{- if not (get $data $key) -}}
    {{- fail (printf "vaultProjection OpenBao source %s is missing %s" $.name $key) -}}
  {{- end -}}
  {{- $_ := set $selected $key (get $data $key) -}}
{{- end -}}
{{- range $key := .optionalKeys -}}
  {{- if hasKey $data $key -}}
    {{- $_ := set $selected $key (get $data $key) -}}
  {{- end -}}
{{- end -}}
{{- dict "uid" $meta.uid "data" $selected "annotations" $annotations | toJson -}}
{{- end -}}

{{- define "iori.baoJWTBootstrap" -}}
{{- $projected := include "iori.useProjectedPins" .root -}}
{{- $keys := .keys | default list -}}
{{- if $projected -}}
  {{- $keys = concat $keys (list "jwt-config.sha256" "kaname-ca.sha256" "openbao-pki.uid") -}}
{{- else -}}
  {{- $keys = concat $keys (list "jwt-config.json" "kaname-ca.crt") -}}
{{- end -}}
{{- $jwt := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-iori-jwt-bootstrap"
                "release" "openbao" "keys" $keys "optionalKeys" (list "openbao-pki.uid")) | mustFromJson -}}
{{- if $projected -}}
  {{- $source := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "namespace" "prt-trust-manager"
          "name" "openbao-trust-source" "release" "trust-manager") | mustFromJson -}}
  {{- $ca := include "iori.trust.pem" "kaname-server.ca.crt" -}}
  {{- $config := dict "bound_issuer" "https://kaname.prt-kaname.svc.cluster.local:9096" "default_role" ""
                "jwks_ca_pem" $ca "jwks_url" "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json"
                "jwt_supported_algs" "ES256" | mustToJson -}}
  {{- if not (and (eq (get $jwt.data "openbao-pki.uid") $source.uid)
                  (eq (get $jwt.data "kaname-ca.sha256") (sha256sum $ca))
                  (eq (get $jwt.data "jwt-config.sha256") (sha256sum $config))) -}}
    {{- fail "OpenBao JWT profile does not match its immutable trust source and configuration digests" -}}
  {{- end -}}
  {{- $_ := set $jwt.data "jwt-config.json" $config -}}
  {{- $_ := set $jwt.data "kaname-ca.crt" $ca -}}
{{- else if include "iori.kindUnifiedWALInstallation" .root -}}
  {{- $pki := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-pki"
                 "release" "openbao" "keys" (list "kaname-server.ca.crt")) | mustFromJson -}}
  {{- if not (and (eq (get $jwt.data "openbao-pki.uid") $pki.uid)
                  (eq (get $jwt.data "kaname-ca.crt") (get $pki.data "kaname-server.ca.crt"))) -}}
    {{- fail "OpenBao JWT profile does not match the immutable platform PKI" -}}
  {{- end -}}
{{- end -}}
{{- $jwt | mustToJson -}}
{{- end -}}

{{- define "iori.baoLoginProfile" -}}
{{- $jwt := include "iori.baoJWTBootstrap" (dict "root" . "keys"
            (list "jwt-role.json" "jwt-workload-role.json" "jwt-human-token-policies.json")) | mustFromJson -}}
{{- $config := get $jwt.data "jwt-config.json" -}}
{{- $role := get $jwt.data "jwt-role.json" -}}
{{- $workload := get $jwt.data "jwt-workload-role.json" -}}
{{- $human := get $jwt.data "jwt-human-token-policies.json" -}}
{{- $identity := mustFromJson $config -}}
{{- $rule := mustFromJson $role -}}
{{- $service := mustFromJson $workload -}}
{{- $ca := get (include "iori.apiBaoTrust" . | fromJson) "kaname-ca.crt" -}}
{{- $origin := "https://openbao.prt-openbao.svc.cluster.local:8200" -}}
{{- $issuer := "https://kaname.prt-kaname.svc.cluster.local:9096" -}}
{{- $jwks := "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json" -}}
{{- if not (and (eq $ca (get $jwt.data "kaname-ca.crt")) (eq $identity.jwks_ca_pem $ca) (eq $identity.bound_issuer $issuer)
                (eq $identity.jwks_url $jwks) (eq $identity.jwt_supported_algs "ES256") (eq $identity.default_role "")
                (eq $rule.bound_audiences $origin) (eq $rule.user_claim "sub") $rule.token_no_default_policy
                (not $rule.token_policies) (not $rule.token_policies_template_claims) (not $rule.bound_claims)
                (eq $service.bound_audiences (printf "%s/workload" $origin)) (eq $service.user_claim "kaname_sa_key_id")
                $service.token_policies_template_claims $service.token_no_default_policy
                (eq $service.bound_claims.kaname_principal_type "service_account")
                (deepEqual (mustFromJson $human) (dict "installationId" .Values.installationId "deferred" true))) -}}
  {{- fail "OpenBao requires the installed Kaname issuer, exact service audience and deferred user binding" -}}
{{- end -}}
{{- range list $rule $service -}}
  {{- if not (and (eq .role_type "jwt") (eq .token_type "service") (eq .token_ttl "5s")
                  (eq .token_max_ttl "5s") (eq .token_explicit_max_ttl "5s") (eq .token_period "0s")) -}}
    {{- fail "OpenBao requires short, non-periodic Kaname login roles" -}}
  {{- end -}}
{{- end -}}
{{- $annotations := $jwt.annotations -}}
{{- $digests := dict -}}
{{- range $mode, $auth := dict "human" "iori-kind" "workload" "iori-workload" -}}
  {{- $user := eq $mode "human" -}}
  {{- $revision := printf "sha256:%s" (printf "iori-openbao-jwt-profile-input-v1\x00%s\x00%s\x00%s\x00%s" $auth $config
                     (ternary $role $workload $user) (ternary $human "" $user) | sha256sum) -}}
  {{- $profile := printf "sha256:%s" (printf "iori-openbao-profile-v1\x00%s\x00\x00%s\x00kaname\x00%s" $origin $auth $revision | sha256sum) -}}
  {{- if or (ne $revision (get $annotations (ternary "iori.pro-robotech.io/jwt-revision-digest" "iori.pro-robotech.io/workload-jwt-revision-digest" $user)))
            (ne $profile (get $annotations (ternary "iori.pro-robotech.io/openbao-profile-digest" "iori.pro-robotech.io/openbao-workload-profile-digest" $user))) -}}
    {{- fail (printf "the observed %s JWT configuration differs from its published digests" $mode) -}}
  {{- end -}}
  {{- $_ := set $digests (printf "%sRevisionDigest" $mode) $revision -}}
  {{- $_ := set $digests (printf "%sProfileDigest" $mode) $profile -}}
{{- end -}}
{{- $jwtProfile := dict "namespaceId" "root" "issuer" $issuer "jwksUrl" $jwks "audiences" (list $origin)
                        "supportedAlgorithms" (list "ES256") "tokenTtlSeconds" 5 "local" false
                        "humanTokenPolicies" (dict "installationId" .Values.installationId "clientId" "") -}}
{{- if include "iori.useProjectedPins" . -}}
  {{- $_ := set $jwtProfile "jwksCaSha256" (sha256sum $ca) -}}
{{- else -}}
  {{- $_ := set $jwtProfile "jwksCaPem" $ca -}}
{{- end -}}
{{- dict "digests" $digests "jwtProfile" $jwtProfile | mustToJson -}}
{{- end -}}

{{- define "iori.projectionOpenBaoCA" -}}
{{- if include "iori.useProjectedPins" . -}}
  {{- include "iori.trust.pem" "openbao-server.ca.crt" -}}
{{- else -}}
  {{- $ca := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-ca"
                "release" "openbao" "keys" (list "ca.crt")) | mustFromJson -}}
  {{- get $ca.data "ca.crt" -}}
{{- end -}}
{{- end -}}

{{- define "iori.baoProjectionReadback" -}}
{{- $login := include "iori.baoLoginProfile" . | fromJson -}}
{{- $ca := include "iori.projectionOpenBaoCA" . -}}
{{- $workloads := dict -}}
{{- range $mode := list "proof" "reconcile" -}}
  {{- $pair := dict -}}
  {{- range $use, $suffix := dict "metadata" "metadata" "profileRead" "profile" -}}
    {{- $role := printf "iori-projection-%s-%s" $mode $suffix -}}
    {{- $_ := set $pair $use (dict "role" $role "policy" $role "namespace" "prt-iori"
         "serviceAccount" (ternary "iori-api" "iori-vault-projection-reconcile" (eq $mode "proof"))
         "audience" (printf "vault://prt-iori/%s" $role)) -}}
  {{- end -}}
  {{- $_ := set $workloads $mode $pair -}}
{{- end -}}
{{- $expected := dict "version" 3 "installationId" .Values.installationId "profileDigest" $login.digests.humanProfileDigest
      "closedBootstrap" true "authMount" "k8s-kind" "humanIdentityLookup" true "humanRoleActivation" true
      "subjects" (dict) "workloads" $workloads -}}
{{- dict "expected" $expected "subjects" (list) "trust" (dict "openbao-ca.crt" $ca)
         "jwtProfile" $login.jwtProfile "deferredHuman" true | mustToJson -}}
{{- end -}}

{{- define "iori.vaultProjectionReadbackInputs" -}}
{{- if not .Values.api.baoCertificates.enabled -}}
  {{- fail "vaultProjection requires OpenBao PKI, the platform controller and cert-manager" -}}
{{- end -}}
{{- include "iori.baoProjectionReadback" . -}}
{{- end -}}
