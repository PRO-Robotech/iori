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
{{- if ne (len ($peers | uniq)) 3 -}}
  {{- fail "proxy.workloadObservation requires distinct sampler and readback identities" -}}
{{- end -}}
{{- $peerPattern := `^spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)+$` -}}
{{- range $uri := $peers -}}
  {{- if not (and (kindIs "string" $uri) (le (len $uri) 2048) (regexMatch $peerPattern $uri)
                  (not (regexMatch `/\.{1,2}(/|$)` $uri))) -}}
    {{- fail "proxy.workloadObservation requires exact SPIFFE caller identities" -}}
  {{- end -}}
{{- end -}}
{{- $bao := $root.Values.api.baoCertificates.enabled -}}
{{- $files := deepCopy $values.materialFiles -}}
{{- $binary := deepCopy $values.materialBinaryFiles -}}
{{- if not (and (kindIs "map" $files) (kindIs "map" $binary)) -}}
  {{- fail "proxy.workloadObservation materialFiles and materialBinaryFiles must map filenames to contents" -}}
{{- end -}}
{{- $filename := `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` -}}
{{- $reserved := list "config.json" "readback.dsn" "postgres-ca.crt" -}}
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
{{- if $bao -}}
  {{- if or $files $binary $values.database.connectionSecret $values.database.caSecret -}}
    {{- fail "the OpenBao observation profile accepts only installed cert-manager identities" -}}
  {{- end -}}
  {{- $db := include "iori.baoAdapterDatabase" (dict "root" $root "role" "workload-readback" "mount" $mount) | fromJson -}}
  {{- $_ := set $files "readback.dsn" $db.dsn -}}
  {{- $sources = concat $db.sources (include "iori.baoProxyTLS" (dict "root" $root
       "leaves" (dict "sampler" "workload-observer" "readback" "workload-readback")
       "authorities" (dict "sampler-client-ca.crt" "workload-observer-client" "readback-client-ca.crt" "workload-readback-client")) | fromJsonArray) -}}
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
{{- $db := $values.database | default dict -}}
{{- $dsn := required "proxy.workloadObservation.database.connectionSecret is required" $db.connectionSecret -}}
{{- $pgCA := required "proxy.workloadObservation.database.caSecret is required" $db.caSecret -}}
{{- if not (and (eq $dsn "iori-workload-readback-connection") (eq $pgCA "iori-postgres-ca")) -}}
  {{- fail "proxy.workloadObservation requires the installation workload readback connection Secret and PostgreSQL CA" -}}
{{- end -}}
{{- $namespace := $root.Release.Namespace -}}
{{- $connection := lookup "v1" "Secret" $namespace $dsn -}}
{{- $ca := lookup "v1" "Secret" $namespace $pgCA -}}
{{- if not (and $connection $connection.immutable (not $connection.metadata.deletionTimestamp) (get ($connection.data | default dict) "dsn")
               $ca (not $ca.metadata.deletionTimestamp) (get ($ca.data | default dict) "ca.crt")) -}}
  {{- fail "proxy.workloadObservation requires the installed immutable readback DSN and PostgreSQL CA" -}}
{{- end -}}
{{- $sources = list (dict "secret" (dict "name" $dsn "items" (list (dict "key" "dsn" "path" "readback.dsn"))))
                     (dict "secret" (dict "name" $pgCA "items" (list (dict "key" "ca.crt" "path" "postgres-ca.crt")))) -}}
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
