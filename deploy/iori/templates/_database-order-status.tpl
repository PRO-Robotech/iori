{{- define "iori.databaseProviderPort" -}}20443{{- end -}}

{{- define "iori.databaseProviderOrigin" -}}
{{- printf "https://iori-controller-native-create.prt-iori.svc.cluster.local:%s" (include "iori.databaseProviderPort" .) -}}
{{- end -}}

{{- define "iori.databaseProviderURI" -}}spiffe://iori-kind.local/owners/iori-database-provider{{- end -}}

{{- define "iori.databaseProviderStatusPin" -}}iori-controller-database-provider-server.spki.sha256{{- end -}}

{{- define "iori.databaseOrderStatusTransport" -}}
{{- $transport := dict -}}
{{- if and (include "iori.useProjectedPins" .) (eq .Values.certificateProfile "iori-database")
           .Values.api.enabled .Values.api.baoCertificates.enabled .Values.assignmentController.enabled
           (.Values.databaseOrder | default dict).bootstrap (.Values.proxy.databaseWorkload | default dict).enabled -}}
  {{- $controller := mustFromJson (get .Values.assignmentController.materialFiles "config.json") -}}
  {{- $directory := get $controller "databaseOrderDirectory" | default dict -}}
  {{- $api := mustFromJson (get .Values.api.materialFiles "config.json") -}}
  {{- $catalog := dig "platform" "references" "databases" (dict) $api -}}
  {{- $owner := get $catalog "owner" | default dict -}}
  {{- if and $directory.listen $directory.publicationPeer $owner (not $catalog.emptyCatalog) -}}
    {{- $tls := get $owner "tls" | default dict -}}
    {{- $apiMount := "/var/run/iori/api/" -}}
    {{- $ca := printf "%sbackend-servers-ca.crt" $apiMount -}}
    {{- $stem := trimSuffix ".crt" (trimPrefix $apiMount ($tls.certificateFile | default "")) -}}
    {{- $leaf := get (include "iori.apiBaoLeaves" . | fromJson) $stem -}}
    {{- if not (and (eq $owner.origin (include "iori.databaseMetadataOrigin" .))
                    (eq $owner.peerUri "spiffe://iori-kind.local/owners/iori-proxy")
                    (eq $leaf "iori-api-to-proxy-client")
                    (deepEqual $tls (dict "caFile" $ca "certificateFile" (printf "%s%s.crt" $apiMount $stem)
                                         "keyFile" (printf "%s%s.key" $apiMount $stem)))) -}}
      {{- fail "database order status requires the installed API database metadata owner's TLS pair" -}}
    {{- end -}}
    {{- $listen := dict "address" (printf ":%s" (include "iori.databaseProviderPort" .))
          "certificateFile" "/var/run/iori/controller/database-provider.crt"
          "keyFile" "/var/run/iori/controller/database-provider.key"
          "clientCAFile" "/var/run/iori/controller/database-provider-client-ca.crt" -}}
    {{- if ne $directory.listen.address $listen.address -}}
      {{- fail "database order status requires the installed controller directory on :20443" -}}
    {{- end -}}
    {{- range $key, $value := $directory.listen -}}
      {{- if not (and (hasKey $listen $key) (deepEqual $value (get $listen $key))) -}}
        {{- fail "database order status requires the installed controller directory certificate and proxy client CA" -}}
      {{- end -}}
    {{- end -}}
    {{- $transport = dict "listen" $listen
          "api" (dict "origin" (include "iori.databaseProviderOrigin" .) "peerUri" (include "iori.databaseProviderURI" .)
                      "peerSpkiSha256" (printf "@iori-public:%s" (include "iori.databaseProviderStatusPin" .))
                      "caFile" $ca "timeout" "2s")
          "peer" (dict "peerUri" "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"
                       "peerSpkiSha256" "@iori-public:iori-api-to-proxy-client.spki.sha256") -}}
  {{- end -}}
{{- end -}}
{{- $transport | mustToJson -}}
{{- end -}}

{{- define "iori.databaseOrderStatusPublicPinsVolume" -}}
{{- $base := include "iori.projectedPinVolume" . | fromYamlArray | first -}}
{{- $key := include "iori.databaseProviderStatusPin" . -}}
- name: {{ $base.name }}
  projected:
    sources:
      - configMap: {{- $base.configMap | toYaml | nindent 10 }}
      - configMap:
          name: iori-d5-certificates-public
          items: [{key: {{ $key }}, path: {{ $key }}}]
{{- end -}}

{{- define "iori.databaseOrderStatusControllerSources" -}}
{{- $sources := include "iori.caIssuerSources" (dict "database-provider-client-ca.crt" "proxy-client") | fromJsonArray -}}
{{- $secret := include "iori.baoCertificateSecret" "iori-controller-database-provider-server" -}}
{{- append $sources (dict "secret" (dict "name" $secret "items" (list
      (dict "key" "tls.crt" "path" "database-provider.crt") (dict "key" "tls.key" "path" "database-provider.key")))) | mustToJson -}}
{{- end -}}
