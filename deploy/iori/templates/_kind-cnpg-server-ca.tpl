{{/* Bind the same public server trust to all three order readers. Only the
     fixed, immutable CA is looked up. Tenant private keys are never read. */}}
{{- define "iori.cnpgServerWriter" -}}
{{- $sa := lookup "v1" "ServiceAccount" .ns .name | default dict -}}
{{- $m := get $sa "metadata" | default dict -}}
{{- if not (and (eq $sa.kind "ServiceAccount") (eq $sa.apiVersion "v1")
                (eq $m.namespace .ns) (eq $m.name .name) (regexMatch .uid ($m.uid | default ""))
                $m.resourceVersion (empty $m.deletionTimestamp)) -}}
  {{- fail (printf "missing live CNPG certificate writer %s/%s" .ns .name) -}}
{{- end -}}
{{- dict "username" (printf "system:serviceaccount:%s:%s" .ns .name) "uid" $m.uid | mustToJson -}}
{{- end -}}

{{- define "iori.cnpgServerCA" -}}
{{- $name := "iori-cnpg-server-ca" -}}
{{- $ns := "prt-cnpg" -}}
{{- $root := include "iori.trust.pem" "root.crt" -}}
{{- $cert := $root | trimPrefix "-----BEGIN CERTIFICATE-----" | trimSuffix "-----END CERTIFICATE-----" | replace "\n" "" | b64dec -}}
{{- $public := lookup "v1" "Secret" $ns $name | default dict -}}
{{- $m := get $public "metadata" | default dict -}}
{{- if not (and (eq $public.kind "Secret") (eq $public.apiVersion "v1") (eq $public.type "Opaque")
                (eq $m.namespace $ns) (eq $m.name $name) (regexMatch .uid ($m.uid | default ""))
                $m.resourceVersion (empty $m.deletionTimestamp) (empty $m.ownerReferences) (empty $m.finalizers)
                (eq (dig "labels" "app.kubernetes.io/managed-by" "" $m) "openbao-platform-controller")
                (eq $public.immutable true) (empty $public.stringData) (deepEqual $public.data (dict "ca.crt" ($root | b64enc)))) -}}
  {{- fail "missing immutable prt-cnpg/iori-cnpg-server-ca matching the trust-manager root" -}}
{{- end -}}
{{- $signer := "bao-iori-cnpg-tenant-server" -}}
{{- $issuer := lookup "cert-manager.io/v1" "Issuer" $ns $signer | default dict -}}
{{- $i := get $issuer "metadata" | default dict -}}
{{- $auth := dict "mountPath" "/v1/auth/k8s-kind" "role" $signer "serviceAccountRef" (dict "name" $signer) -}}
{{- $vault := dict "server" "https://openbao.prt-openbao.svc.cluster.local:8200" "path" "pki-iori-postgres/sign/iori-cnpg-tenant-server"
      "auth" (dict "kubernetes" $auth) "caBundle" (include "iori.trust.pem" "openbao-server.ca.crt" | b64enc) -}}
{{- $ready := false -}}
{{- range $condition := dig "status" "conditions" list $issuer -}}
  {{- if and (eq $condition.type "Ready") (eq $condition.status "True")
             (eq (toString $condition.observedGeneration) (toString $i.generation)) -}}
    {{- $ready = true -}}
  {{- end -}}
{{- end -}}
{{- if not (and (eq $issuer.kind "Issuer") (eq $issuer.apiVersion "cert-manager.io/v1")
                (eq $i.namespace $ns) (eq $i.name $signer) (regexMatch .uid ($i.uid | default ""))
                $i.resourceVersion $i.generation $ready (empty $i.deletionTimestamp) (empty $i.ownerReferences)
                (eq (dig "annotations" "meta.helm.sh/release-name" "" $i) "cnpg")
                (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $i) $ns)
                (deepEqual $issuer.spec (dict "vault" $vault))) -}}
  {{- fail "missing ready CNPG tenant server Issuer with the installed OpenBao authority" -}}
{{- end -}}
{{- $caWriter := include "iori.cnpgServerWriter" (dict "uid" .uid "ns" "prt-openbao" "name" "openbao-platform-controller") | mustFromJson -}}
{{- $tlsWriter := include "iori.cnpgServerWriter" (dict "uid" .uid "ns" "prt-cert-manager" "name" "cert-manager") | mustFromJson -}}
{{- if ne (len (uniq (list $caWriter.uid $tlsWriter.uid $i.uid $m.uid))) 4 -}}
  {{- fail "CNPG CA, Issuer and certificate writer identities must be distinct" -}}
{{- end -}}
{{- dict "secretName" $name "secretUid" $m.uid "rootDerSha256" (printf "sha256:%s" (sha256sum $cert))
         "issuerName" $signer "issuerUid" $i.uid "caSecretWriter" $caWriter "tlsSecretWriter" $tlsWriter | mustToJson -}}
{{- end -}}
