{{- define "iori.kindCNPGMigrationProof" -}}
{{- $root := .root -}}
{{- $orders := $root.Values.databaseOrder | default dict -}}
{{- $enrollment := $orders.nativeEnrollment | default dict -}}
{{- if and (include "iori.nativeJobsEnabled" $root) (include "iori.kindNativeDatabaseOrders" $root) $enrollment.migration -}}
  {{- if not (and .status .publication.useActiveAssignment (include "iori.useProjectedPins" $root)
                  (eq $root.Release.Name "iori") (eq $root.Release.Namespace "prt-iori")) -}}
    {{- fail "CNPG migration proof requires the native database status listener and active publication peer" -}}
  {{- end -}}
  {{- $api := mustFromJson (get $root.Values.api.materialFiles "config.json") -}}
  {{- $authority := dig "runtime" "kanameAuthorities" (dict) $api -}}
  {{- $revision := get $authority "sourceRevision" -}}
  {{- $descriptor := get $authority "descriptorSha256" -}}
  {{- if not (and (regexMatch "^[a-f0-9]{40}$" $revision) (regexMatch "^[a-f0-9]{64}$" $descriptor)
                  (eq $authority.descriptorFile "/var/run/iori/api/kaname-api.pb")) -}}
    {{- fail "CNPG migration proof requires the installed API Kaname registration descriptors" -}}
  {{- end -}}
  {{- $pins := include "iori.kanamePublicationPins" (dict "image" $root.Values.api.kanamePublicationImage
        "adapter" $root.Values.kindApplication.images.adapter "receipt" (lookup "v1" "ConfigMap" "prt-kaname" "kaname-publication-receipt")
        "deployment" (lookup "apps/v1" "Deployment" "prt-kaname" "kaname")) | mustFromJson -}}
  {{- $mount := .mount -}}
  {{- $ca := printf "%s/migration-kaname-ca.crt" $mount -}}
  {{- $sources := include "iori.baoProxyTLS" (dict "root" $root
        "leaves" (dict "migration-registration" "kaname-registration-reader" "migration-iam" "d5-reference-kaname")
        "authorities" (dict "migration-kaname-ca.crt" "kaname-server")) | fromJsonArray -}}
  {{- $sources = append $sources (dict "configMap" (dict "name" "iori-api-config"
        "items" (list (dict "key" "kaname-api.pb" "path" "migration-kaname-api.pb")))) -}}
  {{- $address := "kaname-internal.prt-kaname.svc.cluster.local:9091" -}}
  {{- $uri := "spiffe://kaname.local/ns/prt-kaname/sa/kaname" -}}
  {{- $registration := dict "address" $address "peerUri" $uri "tls" (dict
        "caFile" $ca "certificateFile" (printf "%s/migration-registration.crt" $mount) "keyFile" (printf "%s/migration-registration.key" $mount)) -}}
  {{- $iam := dict "address" $address "peerUri" $uri "tls" (dict
        "caFile" $ca "certificateFile" (printf "%s/migration-iam.crt" $mount) "keyFile" (printf "%s/migration-iam.key" $mount)) -}}
  {{- $peer := dict "peerUri" "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal"
        "peerSpkiSha256File" "/var/run/iori/public-pins/iori-proxy-internal-client.spki.sha256" -}}
  {{- $approval := dict "peerUri" .status.peer.peerUri "peerSpkiSha256File" "/var/run/iori/public-pins/iori-api-to-proxy-client.spki.sha256" -}}
  {{- $config := dict "peer" $peer "approvalPeer" $approval
        "kaname" (dict "descriptorFile" (printf "%s/migration-kaname-api.pb" $mount)
                       "sourceRevision" $revision "descriptorSha256" $descriptor "registration" $registration)
        "iam" $iam "model" (dict "Revision" $pins.modelRevision "Digest" $pins.modelDigest) -}}
  {{- $egress := dict "to" (list (dict
        "namespaceSelector" (dict "matchLabels" (dict "kubernetes.io/metadata.name" "prt-kaname"))
        "podSelector" (dict "matchLabels" (dict "app" "kaname")))) "ports" (list (dict "protocol" "TCP" "port" 9091)) -}}
  {{- dict "config" $config "sources" $sources "egress" $egress | mustToJson -}}
{{- else -}}
  {}
{{- end -}}
{{- end -}}
