{{- define "iori.managedCNPGQualification" -}}
{{- $orders := .Values.databaseOrder | default dict -}}
{{- $enabled := get $orders "managedQualification" -}}
{{- if and (hasKey $orders "managedQualification") (not (kindIs "bool" $enabled)) -}}
  {{- fail "databaseOrder.managedQualification must be a boolean" -}}
{{- end -}}
{{- if $enabled -}}
  {{- if not (and (eq .Release.Name "iori") (eq .Release.Namespace "prt-iori") .Release.IsInstall) -}}
    {{- fail "managed CNPG qualification requires the initial Iori release in prt-iori" -}}
  {{- end -}}
  {{- $ns := "prt-cnpg" -}}
  {{- $actor := "iori-cnpg-qualification-capture" -}}
  {{- $profile := "iori-cnpg-qualification-profile" -}}
  {{- $uid := `^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$` -}}
  {{- $namespace := lookup "v1" "Namespace" "" $ns | default dict -}}
  {{- $namespaceUID := dig "metadata" "uid" "" $namespace -}}
  {{- if not (and (eq $namespace.apiVersion "v1") (eq $namespace.kind "Namespace") (eq $namespace.metadata.name $ns)
                   (eq (dig "metadata" "labels" "kubernetes.io/metadata.name" "" $namespace) $ns)
                   (eq (dig "status" "phase" "" $namespace) "Active") (not $namespace.metadata.deletionTimestamp)
                   (regexMatch $uid $namespaceUID)) -}}
    {{- fail "managed CNPG qualification requires the live Active prt-cnpg namespace lifetime" -}}
  {{- end -}}
  {{- $account := lookup "v1" "ServiceAccount" $ns $actor | default dict -}}
  {{- $config := lookup "v1" "ConfigMap" $ns $profile | default dict -}}
  {{- range $item := list (dict "object" $account "kind" "ServiceAccount" "name" $actor) (dict "object" $config "kind" "ConfigMap" "name" $profile) -}}
    {{- $object := $item.object -}}
    {{- if not (and (eq $object.apiVersion "v1") (eq $object.kind $item.kind) (eq $object.metadata.name $item.name)
                     (eq $object.metadata.namespace $ns) (regexMatch $uid $object.metadata.uid) $object.metadata.resourceVersion
                     (not $object.metadata.deletionTimestamp) (empty $object.metadata.ownerReferences)
                     (eq (dig "metadata" "labels" "app.kubernetes.io/managed-by" "" $object) "Helm")
                     (eq (dig "metadata" "annotations" "meta.helm.sh/release-name" "" $object) "cnpg")
                     (eq (dig "metadata" "annotations" "meta.helm.sh/release-namespace" "" $object) $ns)) -}}
      {{- fail (printf "managed CNPG qualification requires its live Helm-owned %s %s" $item.kind $item.name) -}}
    {{- end -}}
  {{- end -}}
  {{- if not (and (kindIs "bool" $account.automountServiceAccountToken) (not $account.automountServiceAccountToken) (empty $account.secrets)
                   $config.immutable (empty $config.binaryData) (eq (len ($config.data | default dict)) 1)
                   (get ($config.data | default dict) "installation-profile.json")
                   (ne $namespaceUID $account.metadata.uid) (ne $namespaceUID $config.metadata.uid) (ne $account.metadata.uid $config.metadata.uid)) -}}
    {{- fail "managed CNPG qualification requires short-lived actor credentials and the distinct immutable installation profile" -}}
  {{- end -}}
  {{- $guard := printf "iori-cnpg-qualify-%s" (printf "%s/%s" $namespaceUID $account.metadata.uid | sha256sum | trunc 24) -}}
  {{- dict "namespace" $ns "namespaceUid" $namespaceUID "qualifierUsername" (printf "system:serviceaccount:%s:%s" $ns $actor)
           "qualifierUid" $account.metadata.uid "profileConfigMap" $profile "profileConfigMapUid" $config.metadata.uid "guardName" $guard
           "liveWebhookConfig" "iori-controller-cnpg-create" "cnpgValidatingWebhookConfig" "cnpg-validating-webhook-configuration"
           "cnpgMutatingWebhookConfig" "cnpg-mutating-webhook-configuration" "operatorNamespace" $ns "operatorDeployment" "cnpg"
           "operatorContainer" "manager" "managedQualification" true | toJson -}}
{{- end -}}
{{- end -}}

{{- define "iori.managedCNPGQualificationPredicate" -}}
{{- $order := "iori-[0-9a-f]{24}-pg" -}}
{{- $uuid := "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}" -}}
{{- join " && " (list
      "request.operation == 'CREATE'" "has(request.dryRun)" "request.dryRun == true"
      (printf "request.userInfo.username == '%s'" .qualifierUsername) "has(request.userInfo.uid)" (printf "request.userInfo.uid == '%s'" .qualifierUid)
      (printf "request.namespace == '%s'" .namespace) "request.resource.group == 'postgresql.cnpg.io'" "request.resource.version == 'v1'"
      "request.kind.group == 'postgresql.cnpg.io'" "request.kind.version == 'v1'"
      "(!has(request.subResource) || request.subResource == '')" "(!has(request.requestSubResource) || request.requestSubResource == '')"
      "request.requestResource == request.resource" "request.requestKind == request.kind"
      (printf "((request.resource.resource == 'clusters' && request.kind.kind == 'Cluster' && request.name.matches('^%s$')) || (request.resource.resource == 'databases' && request.kind.kind == 'Database' && request.name.matches('^%s-application$')) || (request.resource.resource == 'databaseroles' && request.kind.kind == 'DatabaseRole' && request.name.matches('^%s-(migration|runtime)$')))" $order $order $order)
      "object != null" "object.metadata.name == request.name" "object.metadata.namespace == request.namespace"
      "has(request.options)" "has(request.options.dryRun)" "request.options.dryRun == ['All']"
      "has(request.options.fieldValidation)" "request.options.fieldValidation == 'Strict'" "has(request.options.fieldManager)"
      (printf "request.options.fieldManager.matches('^iori-db-qualify-v1-%s$')" $uuid)) -}}
{{- end -}}

{{- define "iori.managedCNPGQualificationWebhookMatch" -}}
{{- with include "iori.managedCNPGQualification" . -}}
  {{- $enrollment := . | fromJson -}}
  {{- dict "matchConditions" (list (dict "name" (trimPrefix "iori-cnpg-" $enrollment.guardName)
        "expression" (printf "!(%s)" (include "iori.managedCNPGQualificationPredicate" $enrollment)))) | toYaml -}}
{{- end -}}
{{- end -}}
