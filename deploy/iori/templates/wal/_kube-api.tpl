{{- define "iori.walKubernetesAPI" -}}
{{- $address := required "walAdmission.bootstrap.apiServerIP is required" .apiServerIP -}}
{{- $port := 443 -}}
{{- if hasKey . "apiServerPort" -}}
  {{- $port = .apiServerPort -}}
{{- end -}}
{{- $destinations := prepend (.apiServerEndpoints | default list) (dict "ip" $address "port" $port) -}}
{{- $egress := list -}}
{{- range $destinations -}}
  {{- $ip := toString .ip -}}
  {{- $bits := 32 -}}
  {{- if and (contains ":" $ip) (regexMatch `^[0-9a-fA-F:]+$` $ip) -}}
    {{- $bits = 128 -}}
  {{- else if not (regexMatch `^([0-9]{1,3}\.){3}[0-9]{1,3}$` $ip) -}}
    {{- fail "WAL Kubernetes API destinations must be literal IP addresses" -}}
  {{- end -}}
  {{- if or (not (regexMatch `^[0-9]{1,5}$` (toString .port))) (lt (int .port) 1) (gt (int .port) 65535) -}}
    {{- fail "WAL Kubernetes API destination port must be between 1 and 65535" -}}
  {{- end -}}
  {{- $to := list (dict "ipBlock" (dict "cidr" (printf "%s/%d" $ip $bits))) -}}
  {{- $ports := list (dict "protocol" "TCP" "port" (int .port)) -}}
  {{- $egress = append $egress (dict "to" $to "ports" $ports) -}}
{{- end -}}
{{- $host := ternary (printf "[%s]" $address) $address (contains ":" $address) -}}
{{- dict "origin" (printf "https://%s:%d" $host (int $port)) "egress" $egress | toJson -}}
{{- end -}}
