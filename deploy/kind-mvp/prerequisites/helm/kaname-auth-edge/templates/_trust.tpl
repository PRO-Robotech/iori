{{- define "kaname-auth-edge.serverCA" -}}
{{- $trust := lookup "v1" "ConfigMap" "prt-kaname" "bao-certificates-trust" | default dict -}}
{{- $metadata := $trust.metadata | default dict -}}
{{- $labels := $metadata.labels | default dict -}}
{{- $annotations := $metadata.annotations | default dict -}}
{{- if not (and $trust.immutable (eq $metadata.name "bao-certificates-trust") (eq $metadata.namespace "prt-kaname")
                $metadata.uid (not $metadata.deletionTimestamp) (empty $metadata.ownerReferences) (empty $trust.binaryData)
                (eq (get $labels "app.kubernetes.io/managed-by") "Helm")
                (eq (get $annotations "meta.helm.sh/release-name") "bao-certificates")
                (eq (get $annotations "meta.helm.sh/release-namespace") "prt-kaname")) -}}
  {{- fail "Auth Edge trust requires the immutable ConfigMap prt-kaname/bao-certificates-trust from Helm release bao-certificates." -}}
{{- end -}}
{{- $ca := get ($trust.data | default dict) "kaname-server.ca.crt" | trim -}}
{{- if not (regexMatch `^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----$` $ca) -}}
  {{- fail "Auth Edge trust requires a single public PEM certificate in bao-certificates-trust/kaname-server.ca.crt." -}}
{{- end -}}
{{- printf "%s\n" $ca -}}
{{- end -}}

{{- define "kaname-auth-edge.checkCertificate" -}}
{{- $secretName := printf "tls-%s" .role -}}
{{- $name := default $secretName .certificateName -}}
{{- $issuer := printf "bao-%s" .role -}}
{{- $certificate := lookup "cert-manager.io/v1" "Certificate" "prt-kaname" $name | default dict -}}
{{- $meta := $certificate.metadata | default dict -}}
{{- $labels := $meta.labels | default dict -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- $spec := $certificate.spec | default dict -}}
{{- $issuerRef := $spec.issuerRef | default dict -}}
{{- if not (and (eq $meta.name $name) (eq $meta.namespace "prt-kaname")
                $meta.uid $meta.generation (not $meta.deletionTimestamp) (empty $meta.ownerReferences)
                (eq (get $labels "app.kubernetes.io/managed-by") "Helm")
                (eq (get $annotations "meta.helm.sh/release-name") "bao-certificates")
                (eq (get $annotations "meta.helm.sh/release-namespace") "prt-kaname")
                (eq $spec.secretName $secretName) (eq $issuerRef.name $issuer)
                (eq $issuerRef.kind "Issuer") (eq $issuerRef.group "cert-manager.io")
                (has .usage ($spec.usages | default list))) -}}
  {{- fail (printf "Auth Edge requires the bao-certificates Certificate prt-kaname/%s for its exact Secret, Issuer and usage." $name) -}}
{{- end -}}
{{- range .dnsNames -}}
  {{- if not (has . ($spec.dnsNames | default list)) -}}
    {{- fail (printf "Auth Edge Certificate prt-kaname/%s is missing Service DNS SAN %s." $name .) -}}
  {{- end -}}
{{- end -}}
{{- with .clientURI -}}
  {{- if not (and (deepEqual (list .) ($spec.uris | default list)) (not (has "server auth" $spec.usages))) -}}
    {{- fail (printf "Auth Edge Certificate prt-kaname/%s must be dedicated to the login client's SPIFFE identity." $name) -}}
  {{- end -}}
{{- end -}}
{{- $status := $certificate.status | default dict -}}
{{- $ready := false -}}
{{- range $condition := $status.conditions | default list -}}
  {{- if and (eq $condition.type "Ready") (eq $condition.status "True")
             (eq (int64 $condition.observedGeneration) (int64 $meta.generation)) -}}
    {{- $ready = true -}}
  {{- end -}}
{{- end -}}
{{- $format := "2006-01-02T15:04:05Z07:00" -}}
{{- $now := now | unixEpoch | int64 -}}
{{- $notBefore := toDate $format ($status.notBefore | default "") | unixEpoch | int64 -}}
{{- $notAfter := toDate $format ($status.notAfter | default "") | unixEpoch | int64 -}}
{{- if not (and $ready (gt $notBefore 0) (le $notBefore $now) (gt $notAfter $now)) -}}
  {{- fail (printf "Auth Edge Certificate prt-kaname/%s must be Ready at its current generation with a valid lifetime." $name) -}}
{{- end -}}
{{- end -}}
