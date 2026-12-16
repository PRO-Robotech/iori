{{- define "iori.vaultProjectionReadbackSource" -}}
{{- $source := lookup "v1" .kind "prt-openbao" .name -}}
{{- $meta := $source.metadata | default dict -}}
{{- $labels := $meta.labels | default dict -}}
{{- $annotations := $meta.annotations | default dict -}}
{{- if not (and $source $source.immutable (eq $meta.name .name) (eq $meta.namespace "prt-openbao")
                 (regexMatch `^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$` ($meta.uid | default ""))
                 (ne $meta.uid "00000000-0000-0000-0000-000000000000") $meta.resourceVersion
                 (not $meta.deletionTimestamp) (eq (get $labels "app.kubernetes.io/managed-by") "Helm")
                 (eq (get $annotations "meta.helm.sh/release-name") .release)
                 (eq (get $annotations "meta.helm.sh/release-namespace") "prt-openbao") (not $source.binaryData)) -}}
  {{- fail (printf "vaultProjection requires the immutable Helm-owned OpenBao %s %s" .kind .name) -}}
{{- end -}}
{{- $data := $source.data | default dict -}}
{{- $selected := dict -}}
{{- range $key := .keys -}}
  {{- if not (get $data $key) -}}
    {{- fail (printf "vaultProjection OpenBao source %s is missing %s" $.name $key) -}}
  {{- end -}}
  {{- $_ := set $selected $key (get $data $key) -}}
{{- end -}}
{{- range $key := .optionalKeys -}}
  {{- if hasKey $data $key -}}
    {{- $_ := set $selected $key (get $data $key) -}}
  {{- end -}}
{{- end -}}
{{- if and (eq .kind "Secret") (ne $source.type "kubernetes.io/tls") -}}
  {{- fail (printf "vaultProjection OpenBao source %s requires a TLS Secret" .name) -}}
{{- end -}}
{{- dict "uid" $meta.uid "data" $selected "annotations" $annotations | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionOpenBaoServing" -}}
{{- $name := "iori-kind-openbao" -}}
{{- $issuer := "iori-kind-openbao-ca" -}}
{{- $secretName := "openbao-tls" -}}
{{- $certificate := lookup "cert-manager.io/v1" "Certificate" "prt-openbao" $name | default dict -}}
{{- $meta := $certificate.metadata | default dict -}}
{{- $spec := $certificate.spec | default dict -}}
{{- $issuerRef := $spec.issuerRef | default dict -}}
{{- if not (and (eq ($meta.name | default "") $name) (eq ($meta.namespace | default "") "prt-openbao")
                $meta.uid $meta.generation (not $meta.deletionTimestamp) (eq ($spec.secretName | default "") $secretName)
                (eq ($issuerRef.name | default "") $issuer) (eq ($issuerRef.kind | default "Issuer") "Issuer")
                (eq ($issuerRef.group | default "cert-manager.io") "cert-manager.io") (not $spec.isCA)
                (has "openbao.prt-openbao.svc.cluster.local" ($spec.dnsNames | default list))
                (has "server auth" ($spec.usages | default list))) -}}
  {{- fail "vaultProjection requires the exact OpenBao serving Certificate and Issuer from cert-manager" -}}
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
  {{- fail "vaultProjection requires a Ready current OpenBao serving Certificate with a valid lifetime" -}}
{{- end -}}
{{- $secret := lookup "v1" "Secret" "prt-openbao" $secretName | default dict -}}
{{- $identity := $secret.metadata | default dict -}}
{{- $annotations := $identity.annotations | default dict -}}
{{- $data := $secret.data | default dict -}}
{{- if not (and (eq ($secret.type | default "") "kubernetes.io/tls") (not $secret.immutable)
                (eq ($identity.name | default "") $secretName) (eq ($identity.namespace | default "") "prt-openbao")
                (regexMatch `^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$` ($identity.uid | default ""))
                (ne $identity.uid "00000000-0000-0000-0000-000000000000") $identity.resourceVersion (not $identity.deletionTimestamp)
                (eq (get $annotations "cert-manager.io/certificate-name") $name)
                (eq (get $annotations "cert-manager.io/issuer-name") $issuer)
                (eq (get $annotations "cert-manager.io/issuer-kind" | default "Issuer") "Issuer")
                (eq (get $annotations "cert-manager.io/issuer-group" | default "cert-manager.io") "cert-manager.io")
                (get $data "tls.crt") (get $data "tls.key") (get $data "ca.crt")) -}}
  {{- fail "vaultProjection requires the matching OpenBao serving Secret from cert-manager" -}}
{{- end -}}
{{- dict "uid" $identity.uid "data" (pick $data "tls.crt" "ca.crt") | toJson -}}
{{- end -}}

{{- define "iori.baoLoginProfile" -}}
{{- $jwt := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-iori-jwt-bootstrap"
                "release" "openbao-jwt-authority" "keys" (list "jwt-config.json" "jwt-role.json"
                "jwt-workload-role.json" "jwt-human-token-policies.json" "kaname-ca.crt")) | fromJson -}}
{{- $config := get $jwt.data "jwt-config.json" -}}
{{- $role := get $jwt.data "jwt-role.json" -}}
{{- $workload := get $jwt.data "jwt-workload-role.json" -}}
{{- $human := get $jwt.data "jwt-human-token-policies.json" -}}
{{- $identity := mustFromJson $config -}}
{{- $rule := mustFromJson $role -}}
{{- $service := mustFromJson $workload -}}
{{- $ca := get (include "iori.apiBaoTrust" . | fromJson) "kaname-ca.crt" -}}
{{- $origin := "https://openbao.prt-openbao.svc.cluster.local:8200" -}}
{{- $issuer := "https://kaname.prt-kaname.svc.cluster.local:9096" -}}
{{- $jwks := "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json" -}}
{{- if not (and (eq $ca (get $jwt.data "kaname-ca.crt")) (eq $identity.jwks_ca_pem $ca) (eq $identity.bound_issuer $issuer)
                (eq $identity.jwks_url $jwks) (eq $identity.jwt_supported_algs "ES256") (eq $identity.default_role "")
                (eq $rule.bound_audiences $origin) (eq $rule.user_claim "sub") $rule.token_no_default_policy
                (not $rule.token_policies) (not $rule.token_policies_template_claims) (not $rule.bound_claims)
                (eq $service.bound_audiences (printf "%s/workload" $origin)) (eq $service.user_claim "kaname_sa_key_id")
                $service.token_policies_template_claims $service.token_no_default_policy
                (eq $service.bound_claims.kaname_principal_type "service_account")
                (deepEqual (mustFromJson $human) (dict "installationId" .Values.installationId "deferred" true))) -}}
  {{- fail "OpenBao requires the installed Kaname issuer, exact service audience and deferred user binding" -}}
{{- end -}}
{{- range list $rule $service -}}
  {{- if not (and (eq .role_type "jwt") (eq .token_type "service") (eq .token_ttl "5s")
                  (eq .token_max_ttl "5s") (eq .token_explicit_max_ttl "5s") (eq .token_period "0s")) -}}
    {{- fail "OpenBao requires short, non-periodic Kaname login roles" -}}
  {{- end -}}
{{- end -}}
{{- $annotations := $jwt.annotations -}}
{{- $digests := dict -}}
{{- range $mode, $auth := dict "human" "iori-kind" "workload" "iori-workload" -}}
  {{- $user := eq $mode "human" -}}
  {{- $revision := printf "sha256:%s" (printf "iori-openbao-jwt-profile-input-v1\x00%s\x00%s\x00%s\x00%s" $auth $config
                     (ternary $role $workload $user) (ternary $human "" $user) | sha256sum) -}}
  {{- $profile := printf "sha256:%s" (printf "iori-openbao-profile-v1\x00%s\x00\x00%s\x00kaname\x00%s" $origin $auth $revision | sha256sum) -}}
  {{- if or (ne $revision (get $annotations (ternary "iori.pro-robotech.io/jwt-revision-digest" "iori.pro-robotech.io/workload-jwt-revision-digest" $user)))
            (ne $profile (get $annotations (ternary "iori.pro-robotech.io/openbao-profile-digest" "iori.pro-robotech.io/openbao-workload-profile-digest" $user))) -}}
    {{- fail (printf "the observed %s JWT configuration differs from its published digests" $mode) -}}
  {{- end -}}
  {{- $_ := set $digests (printf "%sRevisionDigest" $mode) $revision -}}
  {{- $_ := set $digests (printf "%sProfileDigest" $mode) $profile -}}
{{- end -}}
{{- $jwtProfile := dict "namespaceId" "root" "issuer" $issuer "jwksUrl" $jwks "jwksCaPem" $ca "audiences" (list $origin)
                        "supportedAlgorithms" (list "ES256") "tokenTtlSeconds" 5 "local" false
                        "humanTokenPolicies" (dict "installationId" .Values.installationId "clientId" "") -}}
{{- dict "digests" $digests "jwtProfile" $jwtProfile | mustToJson -}}
{{- end -}}

{{- define "iori.baoProjectionReadback" -}}
{{- $login := include "iori.baoLoginProfile" . | fromJson -}}
{{- $ca := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-ca" "release" "openbao-materials"
              "keys" (list "ca.crt")) | fromJson -}}
{{- $workloads := dict -}}
{{- range $mode := list "proof" "reconcile" -}}
  {{- $pair := dict -}}
  {{- range $use, $suffix := dict "metadata" "metadata" "profileRead" "profile" -}}
    {{- $role := printf "iori-projection-%s-%s" $mode $suffix -}}
    {{- $_ := set $pair $use (dict "role" $role "policy" $role "commonName" $role) -}}
  {{- end -}}
  {{- $_ := set $workloads $mode $pair -}}
{{- end -}}
{{- $expected := dict "version" 2 "installationId" .Values.installationId "profileDigest" $login.digests.humanProfileDigest
      "closedBootstrap" true "authMount" "iori-projection-cert" "humanIdentityLookup" true "humanRoleActivation" true
      "subjects" (dict) "workloads" $workloads -}}
{{- dict "expected" $expected "subjects" (list) "trust" (dict "openbao-ca.crt" (get $ca.data "ca.crt"))
         "jwtProfile" $login.jwtProfile "deferredHuman" true | mustToJson -}}
{{- end -}}

{{- define "iori.vaultProjectionReadbackInputs" -}}
{{- if .Values.api.baoCertificates.enabled -}}
  {{- include "iori.baoProjectionReadback" . -}}
{{- else -}}
  {{- include "iori.legacyProjectionReadback" . -}}
{{- end -}}
{{- end -}}

{{- define "iori.legacyProjectionReadback" -}}
{{- if lookup "v1" "ConfigMap" .Release.Namespace "openbao-iori-projection-cert-profile" -}}
  {{- fail "vaultProjection readback destination already exists" -}}
{{- end -}}
{{- $ca := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-ca" "release" "openbao-materials"
              "keys" (list "ca.crt")) | fromJson -}}
{{- $serving := include "iori.vaultProjectionOpenBaoServing" . | fromJson -}}
{{- $verifier := include "iori.vaultProjectionReadbackSource" (dict "kind" "Secret" "name" "openbao-iori-projection-verifier" "release" "openbao-d5-bootstrap"
                    "keys" (list "tls.crt" "tls.key")) | fromJson -}}
{{- $bootstrap := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-iori-d5-bootstrap" "release" "openbao-d5-bootstrap"
                     "keys" (list "projection-cert-auth.json" "verify-projection.py" "verify_jwt_profile.py")) | fromJson -}}
{{- $jwt := include "iori.vaultProjectionReadbackSource" (dict "kind" "ConfigMap" "name" "openbao-iori-jwt-bootstrap" "release" "openbao-jwt-authority"
               "keys" (list "jwt-config.json" "jwt-role.json" "jwt-workload-role.json" "kaname-ca.crt")
               "optionalKeys" (list "jwt-human-token-policies.json")) | fromJson -}}
{{- $jwtConfig := mustFromJson (get $jwt.data "jwt-config.json") -}}
{{- $jwtRole := mustFromJson (get $jwt.data "jwt-role.json") -}}
{{- if not (and (kindIs "map" $jwtConfig) (kindIs "map" $jwtRole)
                 (kindIs "string" $jwtConfig.bound_issuer) $jwtConfig.bound_issuer
                 (kindIs "string" $jwtConfig.jwks_url) $jwtConfig.jwks_url
                 (kindIs "string" $jwtConfig.jwks_ca_pem) (eq $jwtConfig.jwks_ca_pem (get $jwt.data "kaname-ca.crt"))
                 (kindIs "string" $jwtConfig.jwt_supported_algs) $jwtConfig.jwt_supported_algs
                 (kindIs "string" $jwtRole.bound_audiences) $jwtRole.bound_audiences
                 (kindIs "string" $jwtRole.token_ttl) (regexMatch `^[1-9][0-9]?s$` $jwtRole.token_ttl)) -}}
  {{- fail "vaultProjection requires issuer, JWKS trust, audience, signing algorithm and TTL from the installed OpenBao JWT profile" -}}
{{- end -}}
{{- $jwtProfile := dict "namespaceId" "root" "issuer" $jwtConfig.bound_issuer "jwksUrl" $jwtConfig.jwks_url
                  "jwksCaPem" $jwtConfig.jwks_ca_pem "audiences" (list $jwtRole.bound_audiences)
                  "supportedAlgorithms" (list $jwtConfig.jwt_supported_algs)
                  "tokenTtlSeconds" (atoi (trimSuffix "s" $jwtRole.token_ttl)) "local" false -}}
{{- $expected := mustFromJson (get $bootstrap.data "projection-cert-auth.json") -}}
{{- $deferredHuman := false -}}
{{- $verifierRole := "iori-projection-install-readback" -}}
{{- if not (and (kindIs "map" $expected) (eq (toString $expected.version) "1") (eq $expected.authMount "iori-projection-cert")
                 (eq $expected.installationId .Values.installationId) (regexMatch `^sha256:[a-f0-9]{64}$` $expected.profileDigest)
                 (kindIs "map" $expected.subjects) (kindIs "map" $expected.workloads)
                 (or (not (hasKey $expected "closedBootstrap")) (kindIs "bool" $expected.closedBootstrap))
                 (eq (empty $expected.subjects) ($expected.closedBootstrap | default false))
                 (eq (len $expected.workloads) 2) (eq (b64enc (get $ca.data "ca.crt")) (get $serving.data "ca.crt"))
                 (eq $expected.verifier.role $verifierRole) (eq $expected.verifier.policy $verifierRole)
                 (eq $expected.verifier.commonName $verifierRole)
                 (eq (trim (b64dec (get $verifier.data "tls.crt"))) (trim $expected.verifier.certificate))) -}}
  {{- fail "vaultProjection requires the exact installed OpenBao certificate and subject profile" -}}
{{- end -}}
{{- if hasKey $jwt.data "jwt-human-token-policies.json" -}}
  {{- $human := mustFromJson (get $jwt.data "jwt-human-token-policies.json") -}}
  {{- $deferredHuman = and (kindIs "bool" (get $human "deferred")) (get $human "deferred") -}}
  {{- $fixedHuman := and (kindIs "string" (get $human "clientId"))
                        (regexMatch `^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` (get $human "clientId")) -}}
  {{- if not (and (kindIs "map" $human) (eq (len $human) 2) (eq (get $human "installationId") $expected.installationId)
                   (or $fixedHuman $deferredHuman) $expected.closedBootstrap (empty $expected.subjects)) -}}
    {{- fail "vaultProjection humanTokenPolicies requires the exact installation and closed OpenBao subject bootstrap" -}}
  {{- end -}}
  {{- $_ := set $jwtProfile "humanTokenPolicies" (dict "installationId" $human.installationId "clientId" (get $human "clientId")) -}}
{{- else if or $jwtRole.token_policies_template_claims $jwtRole.token_policies $jwtRole.bound_claims -}}
  {{- fail "vaultProjection requires explicit authority for a nonempty OpenBao human JWT role" -}}
{{- end -}}
{{- if ne $deferredHuman ($expected.humanRoleActivation | default false) -}}
  {{- fail "vaultProjection requires matching OpenBao human JWT and certificate activation modes" -}}
{{- end -}}
{{- if ne (hasKey $jwtProfile "humanTokenPolicies") ($expected.humanIdentityLookup | default false) -}}
  {{- fail "vaultProjection requires matching human JWT and Identity lookup profiles" -}}
{{- end -}}
{{- $seenSubs := dict -}}
{{- range $subject, $binding := $expected.subjects -}}
  {{- $policy := printf "iori-prj-v1-%s" (printf "%s\x00%s\x00%s" $expected.installationId $expected.profileDigest $subject | sha256sum) -}}
  {{- if not (and (kindIs "map" $binding) (eq (len $binding) 3)
                   (regexMatch `^(user|service_account):[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$` $subject)
                   (eq $binding.policy $policy) (eq $binding.jwtSub (last (splitList ":" $subject)))
                   (not (hasKey $seenSubs $binding.jwtSub))) -}}
    {{- fail "vaultProjection requires exact subject identities and their canonical OpenBao policies" -}}
  {{- end -}}
  {{- $_ := set $seenSubs $binding.jwtSub true -}}
{{- end -}}
{{- $scripts := dict "verify-projection.py" (get $bootstrap.data "verify-projection.py")
                     "verify_jwt_profile.py" (get $bootstrap.data "verify_jwt_profile.py")
                     "publish.py" (include "iori.vaultProjectionReadbackPublisher" .) -}}
{{- $trust := merge (dict "openbao-ca.crt" (get $ca.data "ca.crt") "openbao.crt" (b64dec (get $serving.data "tls.crt"))
                         "expected.json" (get $bootstrap.data "projection-cert-auth.json")) $jwt.data -}}
{{- $digest := printf "sha256:%s" (list $scripts $trust $bootstrap.uid $jwt.uid $ca.uid $serving.uid $verifier.uid | toJson | sha256sum) -}}
{{- dict "expected" $expected "subjects" (keys $expected.subjects | sortAlpha) "trust" $trust "jwtProfile" $jwtProfile
         "verifier" $verifier.data "scripts" $scripts "digest" $digest "deferredHuman" $deferredHuman | toJson -}}
{{- end -}}

{{- define "iori.vaultProjectionReadbackResources" -}}
{{- $namespace := .root.Release.Namespace -}}
{{ printf "\n---\n" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: openbao-iori-projection-cert-profile
  namespace: {{ $namespace | quote }}
  labels:
    app.kubernetes.io/name: iori-vault-projection-owner
    app.kubernetes.io/instance: iori-vault-projection-reconcile
    app.kubernetes.io/managed-by: {{ .root.Release.Service | quote }}
    iori.pro-robotech.io/openbao-projection-ready: "false"
  annotations:
    iori.pro-robotech.io/openbao-projection-input-digest: {{ .readback.digest | quote }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: iori-vault-projection-readback-scripts
  namespace: {{ $namespace | quote }}
immutable: true
data: {{ .readback.scripts | toYaml | nindent 2 }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: iori-vault-projection-readback-trust
  namespace: {{ $namespace | quote }}
immutable: true
data: {{ .readback.trust | toYaml | nindent 2 }}
---
apiVersion: v1
kind: Secret
metadata:
  name: iori-vault-projection-readback-tls
  namespace: {{ $namespace | quote }}
type: kubernetes.io/tls
immutable: true
data: {{ .readback.verifier | toYaml | nindent 2 }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: iori-vault-projection-readback
  namespace: {{ $namespace | quote }}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: [openbao-iori-projection-cert-profile]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: iori-vault-projection-readback
  namespace: {{ $namespace | quote }}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: iori-vault-projection-readback}
subjects:
  - {kind: ServiceAccount, name: iori-vault-projection-reconcile, namespace: {{ $namespace | quote }}}
{{ printf "\n" -}}
{{- end -}}

{{- define "iori.vaultProjectionReadbackPublisher" -}}
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time


RUN = Path("/etc/iori-run")
KUBE = Path("/etc/iori-kube")
sys.path.insert(0, str(RUN))
import verify_jwt_profile

spec = importlib.util.spec_from_file_location("native_projection", RUN / "verify-projection.py")
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)

RESULT = "openbao-iori-projection-cert-profile"
NAMESPACE = "prt-iori"
PATH = f"/api/v1/namespaces/{NAMESPACE}/configmaps/{RESULT}"
PROJECTION = Path("/run/iori/openbao-readback/profile.json")
READY = "iori.pro-robotech.io/openbao-projection-ready"
INPUT = "iori.pro-robotech.io/openbao-projection-input-digest"


def read_receipt(host, trust, headers, release, digest):
    receipt = native.request(host, 443, trust, "GET", PATH, "projection receipt read", headers=headers)
    meta = receipt["metadata"]
    labels, annotations = meta["labels"], meta["annotations"]
    require = native.require
    require(receipt.get("apiVersion") == "v1" and receipt.get("kind") == "ConfigMap"
            and meta.get("name") == RESULT and meta.get("namespace") == NAMESPACE
            and native.is_uuid(meta.get("uid")) and isinstance(meta.get("resourceVersion"), str) and meta["resourceVersion"]
            and not meta.get("deletionTimestamp") and not meta.get("ownerReferences") and not meta.get("finalizers")
            and not receipt.get("binaryData") and labels.get("app.kubernetes.io/name") == "iori-vault-projection-owner"
            and labels.get("app.kubernetes.io/instance") == "iori-vault-projection-reconcile"
            and labels.get("app.kubernetes.io/managed-by") == "Helm"
            and annotations.get("meta.helm.sh/release-name") == release
            and annotations.get("meta.helm.sh/release-namespace") == NAMESPACE
            and annotations.get(INPUT) == digest,
            "projection receipt does not belong to this Helm release and bootstrap profile")
    return receipt


def receipt_profile(receipt):
    data = receipt.get("data")
    ready = receipt["metadata"]["labels"].get(READY)
    if receipt.get("immutable") is True:
        native.require(ready == "true" and isinstance(data, dict) and set(data) == {"profile.json"}
                       and isinstance(data["profile.json"], str) and data["profile.json"],
                       "sealed projection receipt is incomplete")
        return data["profile.json"]
    native.require(ready == "false" and not data, "projection receipt is neither pending nor sealed")
    return None


def validate_profile(profile, expected, server_pin, human):
    require = native.require
    fields = {"version", "authMount", "serverSpkiSha256", "installationId", "profileDigest",
              "jwtMountAccessor", "jwtWorkloadMountAccessor", "subjects", "workloads"}
    if human is not None:
        fields.add("humanTokenPolicies")
    require(set(profile) == fields and profile.get("humanTokenPolicies") == human
            and profile["version"] == 1 and profile["authMount"] == native.MOUNT
            and profile["serverSpkiSha256"] == server_pin and profile["installationId"] == expected["installationId"]
            and profile["profileDigest"] == expected["profileDigest"]
            and re.fullmatch(r"auth_jwt_[A-Za-z0-9_-]+", profile["jwtMountAccessor"])
            and re.fullmatch(r"auth_jwt_[A-Za-z0-9_-]+", profile["jwtWorkloadMountAccessor"])
            and profile["jwtWorkloadMountAccessor"] != profile["jwtMountAccessor"]
            and isinstance(profile["subjects"], dict) and set(profile["subjects"]) == set(expected["subjects"])
            and set(profile["workloads"]) == set(expected["workloads"]),
            "projection receipt scope differs from the installed bootstrap")
    ids = set()
    for subject, actual in profile["subjects"].items():
        binding = expected["subjects"][subject]
        require(set(actual) == {"jwtSub", "policy", "entityId", "aliasId"}
                and actual["jwtSub"] == binding["jwtSub"] and actual["policy"] == binding["policy"],
                "projection receipt contains a different subject or policy")
        for identifier in (actual["entityId"], actual["aliasId"]):
            require(native.is_uuid(identifier) and identifier not in ids, "projection receipt repeats a subject identity")
            ids.add(identifier)
    for mode, roles in expected["workloads"].items():
        require(set(profile["workloads"][mode]) == set(roles), "projection receipt has a different role inventory")
        for purpose, role in roles.items():
            actual = profile["workloads"][mode][purpose]
            fingerprint = hashlib.sha256(role["certificate"].strip().encode()).hexdigest()
            require(set(actual) == {"role", "policy", "entityId", "certificatePemSha256"}
                    and actual["role"] == role["role"] and actual["policy"] == role["policy"]
                    and actual["certificatePemSha256"] == fingerprint and native.is_uuid(actual["entityId"])
                    and actual["entityId"] not in ids, "projection receipt contains a different certificate identity")
            ids.add(actual["entityId"])


def wait_for_mount(profile):
    want = profile.encode("utf-8")
    end = time.monotonic() + 150
    while time.monotonic() < end:
        try:
            with PROJECTION.open("rb") as current:
                if current.read(len(want) + 1) == want:
                    return
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    raise native.Failure("sealed OpenBao projection profile did not reach its Kubernetes mount")


def main():
    expected = native.decode((native.TRUST / "expected.json").read_bytes())
    leaf = ssl.PEM_cert_to_DER_cert((native.TRUST / "openbao.crt").read_text().strip())
    _, spki, _ = native.certificate_parts(leaf)
    server_pin = hashlib.sha256(spki).hexdigest()
    release = os.environ["IORI_PROJECTION_RELEASE"]
    digest = os.environ["IORI_PROJECTION_INPUT_DIGEST"]
    host = os.environ["IORI_PROJECTION_KUBE_IP"]
    kube_trust = ssl.create_default_context(cafile=KUBE / "ca.crt")
    headers = {"Authorization": "Bearer " + (KUBE / "token").read_text().strip()}
    receipt = read_receipt(host, kube_trust, headers, release, digest)
    serialized = receipt_profile(receipt)
    jwt = verify_jwt_profile.load_expected(native.TRUST)
    human = jwt.get("humanTokenPolicies") if expected.get("humanRoleActivation") is True else None
    native.require(human is not None or expected.get("humanRoleActivation") is not True,
                   "OpenBao role activation lacks the enrolled OAuth client")
    if serialized is None:
        trust = ssl.create_default_context(cafile=native.TRUST / "openbao-ca.crt")
        trust.minimum_version = ssl.TLSVersion.TLSv1_3
        verify_jwt_profile.verify_live(jwt)
        profile = native.verify_openbao(expected, trust, leaf, server_pin, jwt_expected=jwt)
        validate_profile(profile, expected, server_pin, human)
        serialized = json.dumps(profile, sort_keys=True, separators=(",", ":"))
        meta = receipt["metadata"]
        uid = meta["uid"]
        meta["labels"][READY] = "true"
        current = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": {"profile.json": serialized},
                   "metadata": {field: meta[field] for field in ("name", "namespace", "uid", "resourceVersion", "labels", "annotations")}}
        native.request(host, 443, kube_trust, "PUT", PATH, "projection receipt publication", headers=headers, body=current)
        readback = read_receipt(host, kube_trust, headers, release, digest)
        native.require(readback["metadata"]["uid"] == uid and receipt_profile(readback) == serialized,
                       "Kubernetes did not confirm the sealed projection receipt")
    else:
        validate_profile(native.decode(serialized.encode()), expected, server_pin, human)
    wait_for_mount(serialized)
    print("Verified OpenBao projection receipt and its Kubernetes mount")


if __name__ == "__main__":
    try:
        main()
    except native.Failure as error:
        sys.exit(str(error))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, http.client.HTTPException):
        sys.exit("OpenBao projection readback could not verify the installed profile")
{{- end -}}
