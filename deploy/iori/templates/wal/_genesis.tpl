{{- define "iori.walOwnerWorkload" -}}
{{- $workload := (.Values.walAdmission | default dict).ownerWorkload | default "iori-wal-owner" -}}
{{- if not (has $workload (list "iori-wal-owner" "iori-proxy")) -}}
  {{- fail "walAdmission.ownerWorkload must be iori-wal-owner or iori-proxy" -}}
{{- end -}}
{{- if and (eq $workload "iori-proxy") (ne .Values.walAdmission.profile "kind-single-node") -}}
  {{- fail "iori-proxy WAL requires the Kind single-node admission profile" -}}
{{- end -}}
{{- $workload -}}
{{- end -}}

{{- /* The full installation reuses the assignment controller. Standalone
      WAL profiles run the same reconciliation loop in their owning process. */ -}}
{{- define "iori.assignmentWALController" -}}
{{- if and (include "iori.kindUnifiedWALInstallation" .) (include "iori.singleReleaseKindDatabase" .) (.Values.assignmentController | default dict).enabled -}}
true
{{- end -}}
{{- end -}}

{{- define "iori.walControllerAccount" -}}
{{- if include "iori.assignmentWALController" . -}}
iori-controller
{{- else -}}
{{- include "iori.walOwnerWorkload" . -}}
{{- end -}}
{{- end -}}

{{- define "iori.walOwnerLabels" -}}
{{- dict "app.kubernetes.io/name" . "app.kubernetes.io/instance" . | toJson -}}
{{- end -}}

{{- define "iori.walOwnerPort" -}}
{{- ternary "10443" "8443" (eq . "iori-proxy") -}}
{{- end -}}

{{- define "iori.walPublisherIdentity" -}}
{{- printf "request.userInfo.username == 'system:serviceaccount:%s:%s'" .namespace .workload -}}
{{- end -}}

{{- define "iori.walGenesisTransition" -}}
{{- printf "request.namespace == %s && request.name == %s && oldObject.metadata.generation == 1 && oldObject.spec.profile == 'kind-single-node' && oldObject.spec.generation == '0' && !oldObject.spec.active && object.spec.generation == '1' && object.spec.active" (.namespace | toJson) (.admission | toJson) -}}
{{- end -}}

{{- define "iori.walGenesisIntake" -}}
{{- $database := .Values.postgresql -}}
{{- $wal := .Values.walAdmission -}}
{{- $cluster := $database.name -}}
{{- $name := $wal.name | default "iori-mvp" -}}
{{- $installation := .Values.installationId -}}
{{- if not (and .Release.IsInstall $database.certificateAuthentication $database.walObservationSQL
                 (eq (toString $database.instances) "2") (eq (default "production" $wal.profile) "kind-single-node")) -}}
  {{- fail "WAL genesis requires a fresh Kind database install, certificate authentication, WAL observation SQL and exactly two instances" -}}
{{- end -}}
{{- if not (and (regexMatch `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` $cluster)
                 (regexMatch `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` $installation)) -}}
  {{- fail "invalid CNPG cluster name or installation ID for WAL genesis" -}}
{{- end -}}
{{- with (lookup "postgresql.cnpg.io/v1" "Cluster" .Release.Namespace $cluster) -}}
  {{- fail "WAL genesis cannot reuse an existing CNPG Cluster" -}}
{{- end -}}
{{- range (lookup "v1" "PersistentVolumeClaim" .Release.Namespace "").items -}}
  {{- if or (hasPrefix (printf "%s-" $cluster) .metadata.name) (eq (get (.metadata.labels | default dict) "cnpg.io/cluster") $cluster) -}}
    {{- fail "WAL genesis cannot reuse existing CNPG claims" -}}
  {{- end -}}
{{- end -}}
{{- $record := lookup "iori.pro-robotech.io/v1alpha1" "WALAdmission" .Release.Namespace $name -}}
{{- if not $record -}}
  {{- fail "install the closed Kind WALAdmission before the genesis database" -}}
{{- end -}}
{{- if not (and (eq (toString $record.metadata.generation) "1") (not $record.metadata.deletionTimestamp)
                 (eq (toString $record.spec.version) "1")
                 (eq $record.spec.generation "0") (eq $record.spec.active false)
                 (eq $record.spec.profile "kind-single-node") (eq $record.spec.installationId $installation)
                 (regexMatch `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` $record.metadata.uid)
                 $record.metadata.resourceVersion) -}}
  {{- fail "WAL genesis requires the original closed Kind WALAdmission for this installation" -}}
{{- end -}}
{{- $intake := dict "version" 1 "profile" "kind-single-node" "installationId" $installation
                    "namespace" .Release.Namespace "cluster" $cluster "admission" $name
                    "admissionUid" $record.metadata.uid "admissionResourceVersion" (toString $record.metadata.resourceVersion)
                    "nonce" (randAlphaNum 48 | sha256sum) -}}
{{- $workload := include "iori.walOwnerWorkload" . -}}
{{- if eq $workload "iori-proxy" -}}
  {{- include "iori.requireWALGenesisPublisher" (dict "namespace" .Release.Namespace "workload" $workload "admission" $name) -}}
  {{- $_ := set $intake "ownerWorkload" $workload -}}
{{- end -}}
{{- $_ := set $intake "identity" ($intake | toJson | sha256sum) -}}
{{- $intake | toJson -}}
{{- end -}}

{{- define "iori.requireWALGenesisPublisher" -}}
{{- $namespace := .namespace -}}
{{- $policy := lookup "admissionregistration.k8s.io/v1" "ValidatingAdmissionPolicy" "" "iori-kind-wal-genesis" -}}
{{- $binding := lookup "admissionregistration.k8s.io/v1" "ValidatingAdmissionPolicyBinding" "" "iori-kind-wal-genesis" -}}
{{- $identity := include "iori.walPublisherIdentity" . -}}
{{- $condition := include "iori.walGenesisTransition" . -}}
{{- if not (and $policy $binding (not $policy.metadata.deletionTimestamp) (not $binding.metadata.deletionTimestamp)
                 (eq $policy.spec.failurePolicy "Fail") (eq $binding.spec.policyName "iori-kind-wal-genesis")
                 (deepEqual $policy.spec.matchConditions (list (dict "name" "wal-owner" "expression" $identity)))
                 (eq (len $policy.spec.validations) 1) (eq (first $policy.spec.validations).expression $condition)
                 (deepEqual $binding.spec.validationActions (list "Deny")) (empty $binding.spec.matchResources)) -}}
  {{- fail "install the exact Kind WAL publication admission policy for the selected owner" -}}
{{- end -}}
{{- $rule := list (dict "apiGroups" (list "iori.pro-robotech.io") "apiVersions" (list "v1alpha1") "operations" (list "UPDATE")
                        "resources" (list "waladmissions") "scope" "Namespaced") -}}
{{- if not (and (deepEqual $policy.spec.matchConstraints.resourceRules $rule)
                 (empty $policy.spec.matchConstraints.excludeResourceRules)
                 (empty $policy.spec.matchConstraints.namespaceSelector)
                 (empty $policy.spec.matchConstraints.objectSelector)) -}}
  {{- fail "the Kind WAL publication policy must cover the selected admission update" -}}
{{- end -}}
{{- $role := lookup "rbac.authorization.k8s.io/v1" "Role" $namespace "iori-wal-admission-publisher" -}}
{{- $roleBinding := lookup "rbac.authorization.k8s.io/v1" "RoleBinding" $namespace "iori-wal-admission-publisher" -}}
{{- $grants := list (dict "apiGroups" (list "iori.pro-robotech.io") "resources" (list "waladmissions")
                         "resourceNames" (list .admission) "verbs" (list "get" "update")) -}}
{{- if not (and $role $roleBinding (not $role.metadata.deletionTimestamp) (not $roleBinding.metadata.deletionTimestamp)
                 (deepEqual $role.rules $grants)
                 (deepEqual $roleBinding.roleRef (dict "apiGroup" "rbac.authorization.k8s.io" "kind" "Role" "name" "iori-wal-admission-publisher"))
                 (deepEqual $roleBinding.subjects (list (dict "kind" "ServiceAccount" "namespace" $namespace "name" .workload)))) -}}
  {{- fail "the selected WAL owner requires the named one-shot admission publisher grant" -}}
{{- end -}}
{{- end -}}

{{- define "iori.requireKindWALGenesis" -}}
{{- $record := .record -}}
{{- $cluster := .cluster -}}
{{- $intakeMap := .intake -}}
{{- if not (and $record $cluster $intakeMap) -}}
  {{- fail "install the Kind database and publish WAL genesis before opening database clients" -}}
{{- end -}}
{{- $intake := (get ($intakeMap.data | default dict) "intake.json") | mustFromJson -}}
{{- $identity := dig "metadata" "annotations" "iori.pro-robotech.io/wal-genesis-intake" "" $cluster -}}
{{- $workload := .workload | default "iori-wal-owner" -}}
{{- if not (and $intakeMap.immutable (not $intakeMap.metadata.deletionTimestamp)
                 (eq (toString $intake.version) "1") (eq $intake.profile "kind-single-node")
                 (eq $intake.namespace .namespace) (eq $intake.cluster $cluster.metadata.name)
                 (eq $intake.admission $record.metadata.name) (eq $intake.installationId .installation)
                 (eq ($intake.ownerWorkload | default "iori-wal-owner") $workload)
                 (regexMatch `^[a-f0-9]{64}$` $identity) (eq $intake.identity $identity)
                 (not $cluster.metadata.deletionTimestamp) (eq (toString $cluster.spec.instances) "2")
                 (not $record.metadata.deletionTimestamp) (eq $record.metadata.uid $intake.admissionUid)
                 (eq (toString $record.metadata.generation) "2")
                 $intake.admissionResourceVersion (ne $record.metadata.resourceVersion $intake.admissionResourceVersion)
                 (eq (toString $record.spec.version) "1") (eq $record.spec.profile "kind-single-node")
                 (eq $record.spec.installationId .installation) (eq $record.spec.generation "1") (eq $record.spec.active true)
                 (eq $record.spec.genesisIntakeIdentity $identity)) -}}
  {{- fail "the Kind database lacks the committed generation-one WAL admission matching its immutable bootstrap intake" -}}
{{- end -}}
{{- end -}}

{{- define "iori.kindUnifiedWALInstallation" -}}
{{- $kind := .Values.kindApplication | default dict -}}
{{- if and (kindIs "bool" $kind.unifiedInstallation) $kind.unifiedInstallation -}}
  {{- if not (and (eq .Release.Namespace "prt-iori") (eq .Release.Name "iori")) -}}
    {{- fail "Kind unifiedInstallation requires the iori release in prt-iori" -}}
  {{- end -}}
  true
{{- end -}}
{{- end -}}

{{- define "iori.kindUnifiedWALTemplateIdentity" -}}
{{- $database := .Values.postgresql -}}
{{- $wal := .Values.walAdmission -}}
{{- $kind := .Values.kindApplication -}}
{{- if not (and $wal.enabled (eq $wal.profile "kind-single-node") (eq (include "iori.walOwnerWorkload" .) "iori-proxy")
                 $database.enabled $database.certificateAuthentication $database.walObservationSQL $database.walGenesisSQL
                 (eq $database.name "iori-postgres") (eq (toString $database.instances) "2") (eq $database.storageClass "standard")
                 (regexMatch `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` ($wal.name | default ""))
                 (regexMatch `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` (default "" $kind.nodeName))
                 (regexMatch `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` .Values.installationId)) -}}
  {{- fail "Kind unifiedInstallation requires the original closed WAL, the iori-proxy owner and the certificate-only Kind Cluster with two instances on the configured node" -}}
{{- end -}}
{{- list "iori.kind-wal-template.v1" .Release.Namespace .Release.Name .Values.installationId $wal.name $database.name $kind.nodeName
         ($database.walObservationSQL | sha256sum) ($database.walGenesisSQL | sha256sum) | toJson | sha256sum -}}
{{- end -}}
