{{- define "iori.workloadFenceObservationNode" -}}
{{- if and (.Values.kindApplication | default dict).enabled (include "iori.kindUnifiedWALInstallation" .)
            (include "iori.singleReleaseKindDatabase" .) .Values.api.baoCertificates.enabled .Values.proxy.workloadObservation.enabled -}}
  {{- if not (and .Values.proxy.fence.enabled .Values.vaultProjection.enabled) -}}
    {{- fail "the unified Kind workload fence requires the API projection and proxy fence listeners" -}}
  {{- end -}}
  {{- required "the unified Kind workload fence requires kindApplication.nodeName" .Values.kindApplication.nodeName -}}
{{- end -}}
{{- end -}}

{{- define "iori.workloadObservationProfile" -}}
{{- $root := .root -}}
{{- $values := $root.Values.proxy.workloadObservation -}}
{{- if not (and .fence .guard (include "iori.singleReleaseKindDatabase" $root)) -}}
  {{- fail "proxy.workloadObservation requires the native workload guard and installation fence in the Kind Iori release" -}}
{{- end -}}
{{- $cfg := mustFromJson (required "proxy.workloadObservation.configurationJSON is required" $values.configurationJSON) -}}
{{- if not (and (kindIs "map" $cfg) (eq (len $cfg) 3) (eq (toString $cfg.version) "1")
                (kindIs "map" $cfg.sampler) (eq (len $cfg.sampler) 1)
                (kindIs "map" $cfg.readback) (eq (len $cfg.readback) 1)
                (kindIs "slice" $cfg.sampler.callerUris) (eq (len $cfg.sampler.callerUris) 1)
                (kindIs "slice" $cfg.readback.callerUris) (eq (len $cfg.readback.callerUris) 2)) -}}
  {{- fail "proxy.workloadObservation configuration requires version 1, one sampler caller and two readback callers" -}}
{{- end -}}
{{- $peers := concat $cfg.sampler.callerUris $cfg.readback.callerUris -}}
{{- $peerPattern := `^spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+$` -}}
{{- range $uri := $peers -}}
  {{- if not (and (kindIs "string" $uri) (le (len $uri) 2048) (regexMatch $peerPattern $uri)
                  (not (regexMatch `/\.{1,2}(/|$)` $uri))) -}}
    {{- fail "proxy.workloadObservation requires exact SPIFFE caller identities" -}}
  {{- end -}}
{{- end -}}
{{- $bao := $root.Values.api.baoCertificates.enabled -}}
{{- if $bao -}}
  {{- $controller := "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy" -}}
  {{- $api := "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy" -}}
  {{- if not (and (eq (index $cfg.sampler.callerUris 0) $controller) (has $controller $cfg.readback.callerUris)
                  (has $api $cfg.readback.callerUris)) -}}
    {{- fail "OpenBao workload observation requires the installed controller sampler and API and controller readback callers" -}}
  {{- end -}}
{{- else if ne (len ($peers | uniq)) 3 -}}
  {{- fail "proxy.workloadObservation requires distinct sampler and readback identities" -}}
{{- end -}}
{{- $files := deepCopy $values.materialFiles -}}
{{- $binary := deepCopy $values.materialBinaryFiles -}}
{{- if not (and (kindIs "map" $files) (kindIs "map" $binary)) -}}
  {{- fail "proxy.workloadObservation materialFiles and materialBinaryFiles must map filenames to contents" -}}
{{- end -}}
{{- $filename := `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` -}}
{{- $reserved := list "config.json" "readback.dsn" "postgres-ca.crt" "postgres-client.crt" "postgres-client.key" "kube-token" "kube-ca.crt" -}}
{{- range $key, $value := $files -}}
  {{- if not (and (regexMatch $filename $key) (not (has $key $reserved)) (kindIs "string" $value) (not (empty (trim $value)))) -}}
    {{- fail "proxy.workloadObservation.materialFiles requires nonempty text in simple non-reserved files" -}}
  {{- end -}}
{{- end -}}
{{- range $key, $value := $binary -}}
  {{- if not (and (regexMatch $filename $key) (not (has $key $reserved)) (not (hasKey $files $key))
                   (kindIs "string" $value) (not (empty $value)) (eq $value (b64enc (b64dec $value)))) -}}
    {{- fail "proxy.workloadObservation.materialBinaryFiles requires canonical base64 in distinct non-reserved files" -}}
  {{- end -}}
{{- end -}}
{{- $mount := "/var/run/iori/workload-observation" -}}
{{- $samplePort := include "iori.workloadObservationPort" $root | int -}}
{{- $readbackPort := include "iori.workloadStatusReadbackPort" $root | int -}}
{{- range $role, $port := dict "sampler" $samplePort "readback" $readbackPort -}}
  {{- $cert := printf "%s.crt" $role -}}
  {{- $key := printf "%s.key" $role -}}
  {{- $ca := printf "%s-client-ca.crt" $role -}}
  {{- range list $cert $key $ca -}}
    {{- if and (not $bao) (not (hasKey $files .)) -}}
      {{- fail (printf "proxy.workloadObservation.materialFiles requires %s" .) -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := set (get $cfg $role) "listen" (dict "address" (printf ":%d" $port)
      "certificateFile" (printf "%s/%s" $mount $cert) "keyFile" (printf "%s/%s" $mount $key)
      "clientCAFile" (printf "%s/%s" $mount $ca)) -}}
{{- end -}}
{{- $sources := list -}}
{{- $public := dict -}}
{{- $database := $values.database | default dict -}}
{{- if or (hasKey $database "connectionSecret") (hasKey $database "caSecret") -}}
  {{- fail "proxy.workloadObservation uses installed PostgreSQL certificates; remove connectionSecret and caSecret" -}}
{{- end -}}
{{- if $bao -}}
  {{- if or $files $binary -}}
    {{- fail "the OpenBao observation profile accepts only installed cert-manager identities" -}}
  {{- end -}}
  {{- $db := include "iori.baoAdapterDatabase" (dict "root" $root "role" "workload-readback" "mount" $mount) | fromJson -}}
  {{- $_ := set $files "readback.dsn" $db.dsn -}}
  {{- $sources = concat $db.sources (include "iori.baoProxyTLS" (dict "root" $root
       "leaves" (dict "sampler" "iori-proxy-server" "readback" "iori-proxy-server")
       "authorities" (dict "sampler-client-ca.crt" "proxy-client" "readback-client-ca.crt" "proxy-client")) | fromJsonArray) -}}
  {{- $_ := set $public "materialKind" "ConfigMap" -}}
{{- else -}}
{{- range $ext := list "crt" "key" -}}
  {{- $sampler := get $files (printf "sampler.%s" $ext) | trim -}}
  {{- $reader := get $files (printf "readback.%s" $ext) | trim -}}
  {{- if eq $sampler $reader -}}
    {{- fail "proxy.workloadObservation requires independent sampler and readback TLS material" -}}
  {{- end -}}
  {{- range $profile := $.providers -}}
    {{- $original := get $profile.files (printf "tls.%s" $ext) | trim -}}
    {{- if or (eq $original $sampler) (eq $original $reader) -}}
      {{- fail "proxy.workloadObservation requires TLS material separate from the other proxy listeners" -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $sources = include "iori.adapterPostgresProjection" (dict "root" $root "connection" "readback" "mount" $mount) | fromJsonArray -}}
{{- end -}}
{{- $_ := set $cfg "database" (dict "dsnFile" (printf "%s/readback.dsn" $mount) "caFile" (printf "%s/postgres-ca.crt" $mount)) -}}
{{- $_ := set $cfg "fenceConfigFile" (printf "%s/config.json" .fence.mount) -}}
{{- $_ := set $cfg "workloadGuardConfigFile" (printf "%s/config.json" .guard.mount) -}}
{{- $sampleService := "iori-workload-observer" -}}
{{- $readbackService := "iori-workload-readback" -}}
{{- $services := list (dict "name" $sampleService "portName" "workload-sample" "port" $samplePort)
                      (dict "name" $readbackService "portName" "workload-status" "port" $readbackPort) -}}
{{- merge $public (dict "name" $sampleService "mode" "installation-observation" "mount" $mount "config" $cfg
          "files" $files "binaryFiles" $binary "projectedSources" $sources "services" $services) | toJson -}}
{{- end -}}
