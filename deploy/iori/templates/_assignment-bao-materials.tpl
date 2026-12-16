{{- define "iori.assignmentBaoMaterials" -}}
{{- $root := .root -}}
{{- $profile := .profile -}}
{{- $config := .config -}}
{{- $mount := .mount -}}
{{- $prefix := printf "%s/" $mount -}}
{{- if not (and (eq $root.Release.Name "iori") (eq $root.Release.Namespace "prt-iori") $root.Values.api.enabled
                 (eq (len $profile.materialFiles) 1) (kindIs "map" $config)
                 (not $profile.enrollmentRelease) (not $profile.enrollmentSecret)) -}}
  {{- fail "OpenBao assignmentController requires the iori release, config.json only and Kubernetes federation" -}}
{{- end -}}
{{- if regexMatch `(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"(password|secret|client[_-]?secret|private[_-]?key|seed|token|bearer|access[_-]?token|refresh[_-]?token|dsn)"[[:space:]]*:|://[^/[:space:]"]+:[^/[:space:]"]+@)` ($config | mustToJson) -}}
  {{- fail "inline credentials are forbidden in OpenBao assignmentController config.json" -}}
{{- end -}}
{{- $iori := get $config "iori" | default dict -}}
{{- $federation := get $iori "federatedCredential" | default dict -}}
{{- $kube := get $federation "kubernetes" | default dict -}}
{{- if not (and $federation (not (hasKey $iori "enrolledCredential")) (not (hasKey $iori "bearerFile"))
                 (get $iori "accountId") (get $iori "controllerId") (get $iori "privateAudience")
                 (kindIs "string" (get $config "pollInterval")) (get $config "pollInterval")
                 (kindIs "string" (get $config "timeout")) (get $config "timeout")
                 (kindIs "string" (get $federation "trustExpiresAt")) (get $federation "trustExpiresAt")
                 (kindIs "string" (get $federation "maxTokenTtl")) (get $federation "maxTokenTtl")
                 (kindIs "string" (get $kube "timeout")) (get $kube "timeout")) -}}
  {{- fail "OpenBao assignmentController requires a complete federated runtime profile" -}}
{{- end -}}
{{- $_ := mustToDate "2006-01-02T15:04:05Z07:00" $federation.trustExpiresAt -}}
{{- $serverSPKI := get (include "iori.kanameServerPins" $root | fromJson) "kaname-server.spki.sha256" -}}
{{- if not (and (regexMatch `^[a-f0-9]{64}$` $serverSPKI) (ne $serverSPKI (repeat 64 "0"))) -}}
  {{- fail "OpenBao assignmentController requires the published Kaname server SPKI" -}}
{{- end -}}
{{- range $field, $origin := dict "issuance" "https://kaname.prt-kaname.svc.cluster.local:9096"
                                  "jwks" "https://kaname-internal.prt-kaname.svc.cluster.local:9097" -}}
  {{- $peer := get $federation $field | default dict -}}
  {{- $fixed := dict "origin" $origin "caFile" (printf "%skaname-ca.crt" $prefix) "spkiSha256" $serverSPKI -}}
  {{- range $name, $provided := $peer -}}
    {{- if not (and (hasKey $fixed $name) (deepEqual $provided (get $fixed $name))) -}}
      {{- fail (printf "OpenBao assignmentController %s must use the published Kaname origin, CA and SPKI" $field) -}}
    {{- end -}}
  {{- end -}}
  {{- $_ := set $federation $field $fixed -}}
{{- end -}}
{{- include "iori.assignmentBaoPinPeer" (dict "peer" $iori.connection "name" "Iori private API"
      "origin" "https://iori-api-private.prt-iori.svc.cluster.local:9443" "uri" "spiffe://iori-kind.local/owners/iori-api-private"
      "prefix" $prefix "ca" "backend-servers-ca.crt" "leaf" "controller") -}}
{{- $authorities := dict "backend-servers-ca.crt" "backend-servers" "kaname-ca.crt" "kaname-server" -}}
{{- $leaves := dict "controller" "controller" -}}
{{- $public := dict -}}
{{- $registry := dict -}}
{{- $signer := dict -}}
{{- $account := get $config "accountTemplate" | default dict -}}
{{- if and (not (get $config "coldStart")) (not (get $account "installationWorkload")) -}}
  {{- fail "OpenBao assignmentController requires coldStart or the native installation workload profile" -}}
{{- end -}}
{{- if $account.installationWorkload -}}
  {{- $owners := get $account "owners" | default list -}}
  {{- if not (and (kindIs "slice" $owners) (eq (len $owners) 1) (kindIs "map" (index $owners 0))) -}}
    {{- fail "OpenBao assignmentController requires one installation workload owner" -}}
  {{- end -}}
  {{- $owner := index $owners 0 -}}
  {{- $embedded := get $owner "embeddedWorkload" | default dict -}}
  {{- $preparation := dig "localPlan" "preparation" (dict) $embedded -}}
  {{- if not (and $profile.workloadJournal.enabled $preparation (not (hasKey $embedded "planOwner"))) -}}
    {{- fail "OpenBao assignmentController requires the CNPG workload journal and installed local plan preparation" -}}
  {{- end -}}
  {{- include "iori.assignmentBaoPinPeer" (dict "peer" (dig "wal" "owner" (dict) $embedded) "name" "WAL owner"
        "origin" "https://iori-wal-owner.prt-iori.svc.cluster.local:443" "uri" "spiffe://iori-kind.local/owners/iori-wal-owner"
        "prefix" $prefix "ca" "backend-servers-ca.crt" "leaf" "controller-wal") -}}
  {{- include "iori.assignmentBaoPinPeer" (dict "peer" (get $preparation "policyOwner") "name" "plan policy"
        "origin" "https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443" "uri" "spiffe://iori-kind.local/owners/iori-vault-projection-proof"
        "prefix" $prefix "ca" "backend-servers-ca.crt" "leaf" "controller-plan-policy") -}}
  {{- if or (ne (get $preparation "protectedOwnerCaFile") (printf "%sbackend-servers-ca.crt" $prefix))
            (hasKey (dig "localPlan" "material" "kubernetes" (dict) $embedded) "readTokenFile") -}}
    {{- fail "OpenBao assignmentController plan preparation requires the issued backend CA and its runtime Kubernetes credential" -}}
  {{- end -}}
  {{- $_ := set $leaves "controller-wal" "controller-wal" -}}
  {{- $_ := set $leaves "controller-plan-policy" "controller-plan-policy" -}}
  {{- $registry = include "iori.nativeZotRegistry" (dict "namespace" $root.Release.Namespace "mount" $mount) | fromJson -}}
  {{- $oldRegistry := get $embedded "registry" | default dict -}}
  {{- range $key, $value := $oldRegistry -}}
    {{- if not (and (hasKey $registry.config $key) (deepEqual (get $registry.config $key) $value)) -}}
      {{- fail "OpenBao assignmentController requires the exact installed Zot reader without inline credentials" -}}
    {{- end -}}
  {{- end -}}
  {{- include "iori.checkNativeZotMaterialPath" (dict "value" (omit $config "accountTemplate") "tokenFile" $registry.config.bearerTokenFile) -}}
  {{- include "iori.checkNativeZotMaterialPath" (dict "value" (omit $account "owners") "tokenFile" $registry.config.bearerTokenFile) -}}
  {{- include "iori.checkNativeZotMaterialPath" (dict "value" (omit $embedded "registry") "tokenFile" $registry.config.bearerTokenFile) -}}
  {{- $_ := set $embedded "registry" $registry.config -}}
  {{- $public = merge $public $registry.files -}}
  {{- $signer = get $embedded "signer" | default dict -}}
  {{- $pins := include "iori.baoPublicPins" $root | fromJson -}}
  {{- $walCaller := dig "allowedCallers" "assignmentController" (dict) $root.Values.walOwner -}}
  {{- if not (and $root.Values.walOwner.enabled (eq $walCaller.uri "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-wal")
                   (eq $walCaller.spkiSha256 (get $pins "controller-wal.spki.sha256"))) -}}
    {{- fail "OpenBao assignmentController requires the installed WAL owner and issued controller-wal caller pin" -}}
  {{- end -}}
  {{- $pin := get $pins "workload-owner.ed25519" -}}
  {{- if not (and (regexMatch `^[A-Za-z0-9_-]{43}$` $pin) (get $signer "issuer") (get $signer "keyId")
                   (or (not (hasKey $signer "seedFile")) (eq $signer.seedFile (printf "%sworkload-owner.seed" $prefix)))) -}}
    {{- fail "OpenBao assignmentController requires the issued Ed25519 workload-owner signing profile" -}}
  {{- end -}}
  {{- $_ := set $signer "seedFile" (printf "%sworkload-owner.seed" $prefix) -}}
  {{- $found := false -}}
  {{- $scope := dict "kind" "workloads" "targetId" $owner.targetId "mechanism" "fenced_at_owner" -}}
  {{- range $key := dig "proofs" "keys" (list) $config -}}
    {{- if and (eq $key.issuer $signer.issuer) (eq $key.keyId $signer.keyId) (has $scope $key.scopes) -}}
      {{- if and (hasKey $key "publicKey") (ne $key.publicKey $pin) -}}
        {{- fail "OpenBao assignmentController workload-owner verification key must match the issued signing key" -}}
      {{- end -}}
      {{- $_ := set $key "publicKey" $pin -}}
      {{- $found = true -}}
    {{- end -}}
  {{- end -}}
  {{- if not $found -}}
    {{- fail "OpenBao assignmentController requires the installed workload-owner fence proof scope" -}}
  {{- end -}}
  {{- $workload := $account.installationWorkload -}}
  {{- with $workload.ordinaryStatus -}}
    {{- $_ := set $authorities "workload-status-ca.crt" "workload-status" -}}
    {{- range $role := list "observer" "readback" -}}
      {{- $leaf := printf "workload-%s-client" $role -}}
      {{- include "iori.assignmentBaoPinPeer" (dict "peer" (get $workload.ordinaryStatus $role) "name" $role
        "origin" (printf "https://iori-workload-%s.prt-iori.svc.cluster.local" $role) "uri" (printf "spiffe://iori/workload-%s/server" $role)
        "prefix" $prefix "ca" "workload-status-ca.crt" "leaf" $leaf "defaultPort" true) -}}
      {{- $_ := set $leaves $leaf (printf "controller-%s" $leaf) -}}
    {{- end -}}
  {{- end -}}
  {{- with $workload.nativeAdmission -}}
    {{- $admission := $profile.nativeAdmission | default dict -}}
    {{- $ca := include "iori.assignmentBaoAdmissionTrust" (dict "root" $root "sha" (get $admission "clientCASha256")
          "caller" .callerUri) -}}
    {{- if not (and (eq $admission.caBundleFile "native-admission-server-ca.crt")
                     (eq .listen.certificateFile (printf "%snative-admission.crt" $prefix))
                     (eq .listen.keyFile (printf "%snative-admission.key" $prefix))
                     (eq .listen.clientCAFile (printf "%skube-apiserver-client-ca.crt" $prefix))) -}}
      {{- fail "OpenBao assignmentController nativeAdmission requires the issued listener and exact kube-apiserver client CA paths" -}}
    {{- end -}}
    {{- $_ := set $public "kube-apiserver-client-ca.crt" $ca -}}
    {{- $_ := set $authorities "native-admission-server-ca.crt" "native-admission-server" -}}
    {{- $_ := set $leaves "native-admission" "native-admission" -}}
  {{- end -}}
{{- end -}}
{{- $trust := include "iori.assignmentBaoTrust" (dict "root" $root "authorities" $authorities) | fromJson -}}
{{- $files := merge (deepCopy $public) $trust -}}
{{- $sources := list -}}
{{- $items := list -}}
{{- range $file, $authority := $authorities -}}
  {{- $items = append $items (dict "key" (printf "%s.ca.crt" $authority) "path" $file) -}}
{{- end -}}
{{- $sources = append $sources (dict "configMap" (dict "name" "bao-certificates-trust" "items" $items)) -}}
{{- range $file, $leaf := $leaves -}}
  {{- $items := list -}}
  {{- range $extension := list "crt" "key" -}}
    {{- $path := printf "%s.%s" $file $extension -}}
    {{- $_ := set $files $path (printf "tls-%s/tls.%s" $leaf $extension) -}}
    {{- $items = append $items (dict "key" (printf "tls.%s" $extension) "path" $path) -}}
  {{- end -}}
  {{- $sources = append $sources (dict "secret" (dict "name" (printf "tls-%s" $leaf) "items" $items)) -}}
{{- end -}}
{{- if $signer -}}
  {{- $_ := set $files "workload-owner.seed" "tls-workload-owner/tls.key" -}}
  {{- $sources = append $sources (dict "secret" (dict "name" "tls-workload-owner"
        "items" (list (dict "key" "tls.key" "path" "workload-owner.seed")))) -}}
{{- end -}}
{{- if $registry -}}
  {{- $sources = concat $sources $registry.projectedSources -}}
{{- end -}}
{{- dict "files" $files "public" $public "sources" $sources | mustToJson -}}
{{- end -}}

{{- define "iori.assignmentBaoPinPeer" -}}
{{- $origin := get (.peer | default dict) "origin" -}}
{{- if .defaultPort -}}{{- $origin = trimSuffix ":443" $origin -}}{{- end -}}
{{- $wanted := dict "caFile" (printf "%s%s" .prefix .ca) "certificateFile" (printf "%s%s.crt" .prefix .leaf)
                   "keyFile" (printf "%s%s.key" .prefix .leaf) -}}
{{- if not (and (eq $origin .origin) (eq (get .peer "peerUri") .uri) (deepEqual (get .peer "tls") $wanted)) -}}
  {{- fail (printf "OpenBao assignmentController %s requires its exact installed endpoint, SPIFFE peer and TLS files" .name) -}}
{{- end -}}
{{- end -}}

{{- define "iori.assignmentBaoTrust" -}}
{{- $bundle := lookup "v1" "ConfigMap" .root.Release.Namespace "bao-certificates-trust" | default dict -}}
{{- $meta := $bundle.metadata | default dict -}}
{{- if not (and $bundle.immutable (eq $meta.name "bao-certificates-trust") (eq $meta.namespace .root.Release.Namespace)
                 (not $meta.deletionTimestamp) (empty $meta.ownerReferences) (empty $bundle.binaryData)
                 (eq (get ($meta.labels | default dict) "app.kubernetes.io/managed-by") "Helm")
                 (eq (get ($meta.annotations | default dict) "meta.helm.sh/release-name") "bao-certificates")
                 (eq (get ($meta.annotations | default dict) "meta.helm.sh/release-namespace") .root.Release.Namespace)) -}}
  {{- fail "OpenBao assignmentController requires the immutable Helm-owned bao-certificates-trust" -}}
{{- end -}}
{{- $files := dict -}}
{{- range $path, $authority := .authorities -}}
  {{- $key := printf "%s.ca.crt" $authority -}}
  {{- $pem := get ($bundle.data | default dict) $key -}}
  {{- if not (regexMatch `^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*$` $pem) -}}
    {{- fail (printf "OpenBao assignmentController requires public issuer CA %s in bao-certificates-trust" $key) -}}
  {{- end -}}
  {{- $_ := set $files $path $pem -}}
{{- end -}}
{{- $files | mustToJson -}}
{{- end -}}

{{- define "iori.assignmentBaoAdmissionTrust" -}}
{{- $name := "iori-controller-apiserver-trust" -}}
{{- $receipt := lookup "v1" "ConfigMap" .root.Release.Namespace $name | default dict -}}
{{- $meta := $receipt.metadata | default dict -}}
{{- $data := $receipt.data | default dict -}}
{{- $ca := get $data "ca.crt" -}}
{{- if not (and $receipt.immutable (eq $meta.name $name) (eq $meta.namespace .root.Release.Namespace)
                 (not $meta.deletionTimestamp) (empty $meta.ownerReferences) (empty $receipt.binaryData) (eq (len $data) 2)
                 (eq (get $data "callerUri") .caller)
                 (or (not (hasKey . "sha")) (and (regexMatch `^[a-f0-9]{64}$` .sha) (eq ($ca | sha256sum) .sha)))
                 (regexMatch `^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*$` $ca)) -}}
  {{- fail "OpenBao assignmentController nativeAdmission requires the immutable iori-controller-apiserver-trust receipt with pinned ca.crt and callerUri" -}}
{{- end -}}
{{- if (get (.root.Values.kindApplication | default dict) "enabled") -}}
  {{- $annotations := $meta.annotations | default dict -}}
  {{- if not (and (eq $receipt.apiVersion "v1") (eq $receipt.kind "ConfigMap")
                   $meta.uid $meta.resourceVersion (kindIs "bool" $receipt.immutable)
                   (eq .caller "spiffe://iori-kind.local/kubernetes/kube-apiserver")
                   (eq (get ($meta.labels | default dict) "app.kubernetes.io/managed-by") "Helm")
                   (eq (get $annotations "meta.helm.sh/release-name") "bao-certificates")
                   (eq (get $annotations "meta.helm.sh/release-namespace") .root.Release.Namespace)) -}}
    {{- fail "Kind native admission requires the Helm-owned iori-controller-apiserver-trust record and exact kube-apiserver SPIFFE URI" -}}
  {{- end -}}
  {{- $trust := include "iori.assignmentBaoTrust" (dict "root" .root "authorities" (dict "ca.crt" "native-admission-client")) | mustFromJson -}}
  {{- if ne (get $trust "ca.crt") $ca -}}
    {{- fail "Kind native admission client CA differs from native-admission-client.ca.crt in bao-certificates-trust" -}}
  {{- end -}}
{{- end -}}
{{- $ca -}}
{{- end -}}

{{- define "iori.assignmentBaoJournal" -}}
{{- $root := .root -}}
{{- if not (include "iori.apiPostgresCertificateAuthentication" $root) -}}
  {{- fail "OpenBao assignmentController workload journal requires the installed Kind CNPG certificate profile" -}}
{{- end -}}
{{- $name := $root.Values.postgresql.name -}}
{{- $cluster := lookup "postgresql.cnpg.io/v1" "Cluster" $root.Release.Namespace $name -}}
{{- $roles := dict -}}
{{- range $role := dig "spec" "managed" "roles" (list) $cluster -}}
  {{- $_ := set $roles $role.name $role -}}
{{- end -}}
{{- $required := dict "dsn" (dict "role" "iori_workload_fence" "mount" .fenceMount) -}}
{{- if .localPlan -}}
  {{- $_ := set $required "plan.dsn" (dict "role" "iori_workload_plan" "mount" .planMount) -}}
{{- end -}}
{{- $connections := dict -}}
{{- $host := printf "%s-rw.%s.svc" $name $root.Release.Namespace -}}
{{- range $file, $connection := $required -}}
  {{- $role := get $roles $connection.role | default dict -}}
  {{- if not (and $role.login $role.disablePassword (not $role.passwordSecret)
                   (deepEqual $role.inRoles (list (printf "%s_runtime" $connection.role)))) -}}
    {{- fail (printf "OpenBao assignmentController CNPG requires certificate-only role %s with its installed runtime grant" $connection.role) -}}
  {{- end -}}
  {{- $_ := set $connections $file (include "iori.apiPostgresDSN" (dict "host" $host "user" $connection.role "mount" $connection.mount)) -}}
{{- end -}}
{{- $connections | mustToJson -}}
{{- end -}}

{{- define "iori.assignmentBaoJournalVolume" -}}
- name: {{ .name }}
  projected:
    defaultMode: 0440
    sources:
      - configMap:
          name: iori-controller-postgres-connections
          items: [{key: {{ .dsn }}, path: {{ .dsn }}}]
      - secret:
          name: iori-postgres-ca
          items: [{key: ca.crt, path: ca.crt}]
      - secret:
          name: {{ .leaf }}
          items: [{key: tls.crt, path: postgres-client.crt}, {key: tls.key, path: postgres-client.key}]
{{- end -}}
