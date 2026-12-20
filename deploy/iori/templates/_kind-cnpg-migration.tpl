{{- define "iori.kindCNPGMigrationProfile" -}}
{{- if and .Values.nativeJobs.enabled (include "iori.kindNativeDatabaseOrders" .) -}}
  {{- include "iori.cnpgMigrationEnrollment" (dict "uid" "^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$") -}}
{{- else -}}
  {}
{{- end -}}
{{- end -}}

{{/* A missing bootstrap is allowed for installations with original V1/V2
     clusters. A present bootstrap must enroll the exact issuer contracts. */}}
{{- define "iori.cnpgMigrationEnrollment" -}}
{{- $ns := "prt-cnpg" -}}
{{- $name := "iori-cnpg-migration-bootstrap-v1" -}}
{{- $bootstrap := lookup "v1" "ConfigMap" $ns $name | default dict -}}
{{- $enrollment := dict -}}
{{- if $bootstrap -}}
  {{- $record := include "iori.kindNativeDatabasePublic" $name | mustFromJson -}}
  {{- $m := $record.metadata -}}
  {{- if not (and (regexMatch .uid $m.uid) (eq (len $record.data) 1) (get $record.data "bootstrap.sql")
                  (eq (dig "annotations" "meta.helm.sh/release-name" "" $m) "cnpg")
                  (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $m) $ns)
                  (eq (dig "labels" "app.kubernetes.io/managed-by" "" $m) "Helm")) -}}
    {{- fail "invalid managed CNPG migration bootstrap enrollment" -}}
  {{- end -}}
  {{- $_ := set $enrollment "bootstrapUid" $m.uid -}}
  {{- range $field, $role := dict "replicationIssuer" "iori-cnpg-replication-client" "brokerIssuer" "iori-cnpg-migration-broker-client" -}}
    {{- $name := printf "bao-%s" $role -}}
    {{- $issuer := lookup "cert-manager.io/v1" "Issuer" $ns $name | default dict -}}
    {{- $m := get $issuer "metadata" | default dict -}}
    {{- $auth := dict "mountPath" "/v1/auth/k8s-kind" "role" $name "serviceAccountRef" (dict "name" $name) -}}
    {{- $vault := dict "server" "https://openbao.prt-openbao.svc.cluster.local:8200"
          "path" (printf "pki-iori-postgres/sign/%s" $role) "auth" (dict "kubernetes" $auth)
          "caBundle" (include "iori.trust.pem" "openbao-server.ca.crt" | b64enc) -}}
    {{- $spec := dict "vault" $vault -}}
    {{- if not (and (eq $issuer.kind "Issuer") (eq $issuer.apiVersion "cert-manager.io/v1")
                    (eq $m.namespace $ns) (eq $m.name $name) (regexMatch $.uid ($m.uid | default ""))
                    $m.resourceVersion $m.generation (empty $m.deletionTimestamp) (empty $m.ownerReferences)
                    (eq (dig "annotations" "meta.helm.sh/release-name" "" $m) "cnpg")
                    (eq (dig "annotations" "meta.helm.sh/release-namespace" "" $m) $ns)
                    (eq (dig "labels" "app.kubernetes.io/managed-by" "" $m) "Helm")
                    (deepEqual $issuer.spec $spec)) -}}
      {{- fail (printf "missing CNPG migration Issuer prt-cnpg/%s with the installed OpenBao authority" $name) -}}
    {{- end -}}
    {{- $_ := set $enrollment $field (dict "uid" $m.uid "specSha256" (printf "sha256:%s" ($spec | mustToJson | sha256sum))) -}}
  {{- end -}}
{{- end -}}
{{- $enrollment | mustToJson -}}
{{- end -}}

{{- define "iori.cnpgMigrationMaterialGrantPolicy" -}}
{{- $policy := . | replace "(tls|material)-read-" "(tls|material|migration|broker|replica)-read-"
                | replace "g.metadata.name.startsWith('iori-cnpg-tls-read-')" "variables.purpose in ['tls','broker','replica']"
                | replace "variables.order + '-server-tls'" "variables.order + (variables.purpose == 'tls' ? '-server-tls' : (variables.purpose == 'broker' ? '-migration-broker-tls' : '-replication-tls'))"
                | replace "variables.order + '-runtime-password'" "variables.order + (variables.purpose == 'migration' ? '-migration-broker-tls' : '-runtime-password')"
                | mustFromJson -}}
{{- $_ := set $policy "variables" (append $policy.variables (dict "name" "purpose" "expression" "variables.grant.metadata.name.split('-')[2]")) -}}
{{- $policy | mustToJson -}}
{{- end -}}
