#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the checked-in admission policies and supply offline Kubernetes CEL inputs."""

from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

import yaml


OPENBAO_CHART = Path(__file__).resolve().parents[2]
TRUST_BUNDLES_POLICY = "openbao-trust-bundles"
TRUST_BUNDLE_OWNER = "trust-manager-platform-owners"
GUARD_TEMPLATES = (
    "database-issuance-guard.yaml",
    "database-rbac-guard.yaml",
    "database-enrollment-guard.yaml",
    "trust-bundle-guard.yaml",
)
CONTROLLER = "system:serviceaccount:prt-openbao:openbao-platform-controller"
CERT_MANAGER = "system:serviceaccount:prt-cert-manager:cert-manager"
OTHER = "operator"
SIGNER = "db-data-" + "b" * 51 + "q"
CERTIFICATE = "tls-iori-database-" + "b" * 32 + "-client"


def render_guard_documents(*, profile=None):
    with TemporaryDirectory(prefix="iori-openbao-admission-") as directory:
        chart = Path(directory)
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: openbao\nversion: 0.2.0\n", encoding="utf-8")
        templates = chart / "templates"
        templates.mkdir()
        for name in GUARD_TEMPLATES:
            shutil.copyfile(OPENBAO_CHART / "templates" / name, templates / name)
        platform = OPENBAO_CHART.parent
        shutil.copyfile(platform / "shared/templates/_trust-manager.tpl", templates / "_trust-manager.tpl")
        inventory = platform.parent / "kind-mvp/prerequisites/helm/bao-certificates/files"
        shutil.copytree(inventory, chart / "files/platform")
        rendered = subprocess.run(
            ["helm", "template", "openbao", str(chart), "--namespace", "prt-openbao",
             "--kubeconfig", os.devnull, "--values", str(OPENBAO_CHART / "values.yaml"),
             *(["--set-string", f"certificateProfile={profile}"] if profile else [])],
            capture_output=True, text=True, timeout=15, check=False,
        )
        if rendered.returncode:
            raise RuntimeError(f"helm template exited with status {rendered.returncode}\n{rendered.stderr}")

    return [resource for resource in yaml.safe_load_all(rendered.stdout) if resource is not None]


def render_policies():
    policies, bindings = {}, {}
    for resource in render_guard_documents():
        kind, name, spec = resource["kind"], resource["metadata"]["name"], resource["spec"]
        if kind == "ValidatingAdmissionPolicy":
            if name in policies:
                raise ValueError(f"duplicate admission policy {name}")
            policies[name] = spec
        elif kind == "ValidatingAdmissionPolicyBinding":
            policy_name = spec["policyName"]
            expected = {"policyName": policy_name, "validationActions": ["Deny"]}
            if policy_name == TRUST_BUNDLES_POLICY:
                expected["paramRef"] = {"name": TRUST_BUNDLE_OWNER, "parameterNotFoundAction": "Deny"}
            if name != policy_name or policy_name in bindings or spec != expected:
                raise ValueError(f"expected one enforcing binding for {policy_name}")
            bindings[policy_name] = spec
        else:
            raise ValueError(f"unexpected resource in the admission templates: {kind} {name}")
    if not policies or policies.keys() != bindings.keys():
        raise ValueError("policies and enforcing bindings differ")
    # Evaluate against a fixed resource inventory. Narrowing a binding or
    # dropping UPDATE must fail even if the remaining CEL still compiles.
    create = ["CREATE"]
    writes = create + ["UPDATE"]
    changes = writes + ["DELETE"]
    targets = {
        "openbao-database-token.iori.pro-robotech.io": ("", ["serviceaccounts/token"], create),
        "openbao-database-data-token.iori.pro-robotech.io": ("", ["serviceaccounts/token"], create),
        "openbao-database-signer-pod.iori.pro-robotech.io": ("", ["pods", "pods/ephemeralcontainers"], writes),
        "openbao-database-no-legacy-token.iori.pro-robotech.io": ("", ["secrets"], writes),
        "iori-database-data-service-account": ("", ["serviceaccounts"], changes),
        "iori-database-data-tls-secret": ("", ["secrets"], changes),
        TRUST_BUNDLES_POLICY: ("trust.cert-manager.io", ["bundles"], writes),
    }
    for name in ("roles", "rolebindings"):
        targets[f"openbao-database-{name}.iori.pro-robotech.io"] = ("rbac.authorization.k8s.io", [name], changes)
    for name in ("certificate", "issuer", "certificate-request"):
        resource = name.replace("-", "") + "s"
        targets[f"iori-database-data-{name}"] = ("cert-manager.io", [resource, resource + "/status"], changes)
    if targets.keys() != policies.keys():
        raise ValueError("database policy inventory changed")
    for name, (group, resources, operations) in targets.items():
        version, scope = ("v1alpha1", "Cluster") if name == TRUST_BUNDLES_POLICY else ("v1", "Namespaced")
        rule = {"apiGroups": [group], "apiVersions": [version], "resources": resources,
                "operations": operations, "scope": scope}
        if policies[name]["matchConstraints"] != {"matchPolicy": "Exact", "resourceRules": [rule]}:
            raise ValueError(f"{name} changed its resource coverage")
    return policies


def record(cases, name, policy, expectation, user, new=None, old=None, operation="CREATE", phase="Active",
           namespace="prt-iori", subresource=None, username_extra=None, request_name=None, params=None):
    actor = {"username": user}
    if username_extra is not None:
        actor["extra"] = username_extra
    request = {"operation": operation, "namespace": namespace, "userInfo": actor}
    if subresource:
        request["subResource"] = subresource
    if request_name is not None:
        request["name"] = request_name
    cases.append({"name": name, "expected": expectation, "policy": policy, "input": {
        "object": new, "oldObject": old, "request": request, "namespaceObject": {"status": {"phase": phase}}, "params": params,
    }})


def changing(obj, field, value):
    altered = deepcopy(obj)
    target = altered
    parts = field.split(".")
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = value
    return altered


def trust_bundle_cases(cases):
    rbac_api = "rbac.authorization.k8s.io/v1"
    uid = "11111111-2222-4333-8444-555555555555"
    role = {"apiVersion": rbac_api, "kind": "ClusterRole", "metadata": {"name": TRUST_BUNDLE_OWNER, "uid": uid}}
    owner = {"apiVersion": rbac_api, "kind": "ClusterRole", "name": TRUST_BUNDLE_OWNER, "uid": uid,
             "controller": True, "blockOwnerDeletion": False}
    bundle = {
        "metadata": {"name": "trust-d5-binding-client", "ownerReferences": [owner],
                     "labels": {"app.kubernetes.io/managed-by": "iori-openbao-platform-controller"}},
        "spec": {
            "sources": [{"configMap": {"name": "openbao-trust-source", "key": "d5-binding-client.ca.crt"}}],
            "target": {
                "configMap": {"key": "ca.crt"},
                "namespaceSelector": {"matchExpressions": [
                    {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["prt-iori", "prt-openbao"]},
                ]},
            },
        },
    }

    def case(name, expected, obj, *, actor=CONTROLLER, operation="CREATE"):
        record(cases, f"Bundle {name}", TRUST_BUNDLES_POLICY, expected, actor, obj,
               old=bundle if operation == "UPDATE" else None, operation=operation, namespace="", params=role)

    case("planned create", "allow", bundle)
    case("controller update", "deny", bundle, operation="UPDATE")
    case("trust-manager update outside controller guard", "skip", bundle, operation="UPDATE",
         actor="system:serviceaccount:prt-trust-manager:trust-manager")
    case("other serviceaccount outside controller guard", "skip", bundle,
         actor="system:serviceaccount:prt-iori:openbao-platform-controller")
    target = bundle["spec"]["target"]
    for name, field, value in (
        ("unknown name", "metadata.name", "trust-unknown"),
        ("wrong managed-by", "metadata.labels", {"app.kubernetes.io/managed-by": "Helm"}),
        ("extra finalizer", "metadata.finalizers", ["test.invalid/block"]),
        ("foreign owner", "metadata.ownerReferences", [owner | {"name": "other-clusterrole"}]),
        ("incorrect UID", "metadata.ownerReferences", [owner | {"uid": "ffffffff-ffff-4fff-8fff-ffffffffffff"}]),
        ("no owner", "metadata.ownerReferences", []),
        ("two owners", "metadata.ownerReferences", [owner, owner | {"name": "other-clusterrole"}]),
        ("owner without controller", "metadata.ownerReferences", [owner | {"controller": False}]),
        ("owner blocking deletion", "metadata.ownerReferences", [owner | {"blockOwnerDeletion": True}]),
        ("foreign source", "spec.sources", [{"configMap": {"name": "other-configmap", "key": "d5-binding-client.ca.crt"}}]),
        ("extra source", "spec.sources", [*bundle["spec"]["sources"], {"useDefaultCAs": True}]),
        ("other source key", "spec.sources", [{"configMap": {"name": "openbao-trust-source", "key": "root.crt"}}]),
        ("wrong target key", "spec.target.configMap.key", "tls.crt"),
        ("all namespaces", "spec.target.namespaceSelector", {}),
        ("extra namespace", "spec.target.namespaceSelector", {"matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["prt-iori", "prt-openbao", "prt-kaname"]},
        ]}),
        ("secret target", "spec.target", target | {"secret": {"key": "ca.crt"}}),
    ):
        case(name, "deny", changing(bundle, field, value))


def issuance_cases(cases, vault_origin):
    ctrl, cm, other = CONTROLLER, CERT_MANAGER, OTHER
    role, certificate_name = SIGNER, CERTIFICATE

    def case(name, family, expectation, user, new=None, old=None, op="CREATE", phase="Active", ns="prt-iori", sub=None):
        record(cases, name, f"iori-database-data-{family}", expectation, user, new, old, op, phase, ns, sub)

    enroll_key = "iori.pro-robotech.io/database-data-enrollment-sha256"
    pub_key = "iori.pro-robotech.io/database-data-publication"
    fingerprint = "a" * 64
    pins = {enroll_key: fingerprint, pub_key: f"sha256:{fingerprint}"}
    issuer_name = f"bao-{role}"
    owner = {
        "apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": certificate_name,
        "uid": "11111111-2222-4333-8444-555555555555",
    }
    certificate = {
        "metadata": {"name": certificate_name, "annotations": pins},
        "spec": {
            "commonName": role, "secretName": certificate_name,
            "issuerRef": {"name": issuer_name, "kind": "Issuer", "group": "cert-manager.io"},
            "privateKey": {"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Never"},
            "secretTemplate": {"annotations": {enroll_key: fingerprint}},
            "usages": ["digital signature", "client auth"], "duration": "24h0m0s", "renewBefore": "8h0m0s",
            "revisionHistoryLimit": 1, "encodeUsagesInRequest": True,
        },
    }
    issuer = {
        "metadata": {"name": issuer_name, "annotations": pins, "ownerReferences": [owner]},
        "spec": {"vault": {
            "server": vault_origin, "path": f"pki-d5-binding-client/sign/{role}",
            "caBundle": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==",
            "auth": {"kubernetes": {
                "mountPath": "/v1/auth/k8s-kind", "role": issuer_name, "serviceAccountRef": {"name": role},
            }},
        }},
    }
    account = {
        "metadata": {"name": role, "annotations": pins, "ownerReferences": [owner]},
        "automountServiceAccountToken": False,
    }
    request = {
        "metadata": {
            "name": f"{certificate_name}-2", "ownerReferences": [{**owner, "controller": True, "blockOwnerDeletion": True}],
            "annotations": {"cert-manager.io/certificate-name": certificate_name, "cert-manager.io/certificate-revision": "2"},
        },
        "spec": {key: certificate["spec"][key] for key in ("issuerRef", "duration", "usages")},
    }
    temp_secret = {
        "metadata": {"name": f"{certificate_name}-x5j77", "generateName": f"{certificate_name}-",
                     "ownerReferences": [{**owner, "controller": True}]},
        "type": "Opaque", "data": {"tls.key": "eA=="},
    }
    final_annotations = {
        enroll_key: fingerprint, "cert-manager.io/certificate-name": certificate_name,
        "cert-manager.io/issuer-kind": "Issuer", "cert-manager.io/issuer-group": "cert-manager.io",
        "cert-manager.io/common-name": role, "cert-manager.io/issuer-name": issuer_name,
    }
    final_secret = {
        "metadata": {"name": certificate_name, "annotations": final_annotations},
        "type": "kubernetes.io/tls", "data": {key: "eA==" for key in ("ca.crt", "tls.crt", "tls.key")},
    }

    for family, obj in [("certificate", certificate), ("issuer", issuer), ("service-account", account)]:
        unrelated = {"metadata": {"name": "existing-unrelated"}, "spec": {}}
        case(f"{family} controller creates planned", family, "allow", ctrl, obj)
        case(f"{family} arbitrary user cannot squat", family, "deny", other, obj)
        case(f"{family} controller cannot create unrelated", family, "deny", ctrl, unrelated)
        case(f"{family} unrelated requests bypass policy", family, "skip", other, unrelated)
        case(f"{family} same names outside prt-iori", family, "skip", other, obj, ns="other")
        case(f"{family} immutable after creation", family, "deny", ctrl, obj, obj, op="UPDATE")
        case(f"{family} protected against delete/recreate", family, "deny", ctrl, old=obj, op="DELETE")
        case(f"{family} namespace teardown", family, "allow", other, old=obj, op="DELETE", phase="Terminating")
        if family != "service-account":
            ready = {**obj, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}
            case(f"{family} cert-manager status succeeds", family, "allow", cm, ready, obj, "UPDATE", sub="status")
            case(f"{family} other status writer denied", family, "deny", other, ready, obj, "UPDATE", sub="status")
            case(f"{family} cert-manager cannot change annotations via status", family, "deny", cm, changing(ready,"metadata.annotations",{}), obj, "UPDATE", sub="status")
    case("nonreserved generated account with no name", "service-account", "skip", other, {"metadata":{"generateName":"other-"}})
    case("reserved generated account with no name", "service-account", "deny", other, {"metadata":{"generateName":"db-data-"}})
    case("certificate rejects alternate SAN", "certificate", "deny", ctrl, changing(certificate, "spec.dnsNames", ["example.com"]))
    case("certificate unrelated alias cannot reference reserved issuer", "certificate", "deny", other, changing(certificate, "metadata.name", "name-of-alternate"))
    case("certificate rejects SHA format changes", "certificate", "deny", ctrl, changing(certificate, "metadata.annotations", {**pins, pub_key: "bad"}))
    case("certificate rejects unrelated name with reserved Secret", "certificate", "deny", other, {"metadata":{"name":"unrelated"}, "spec": {"secretName": certificate_name}})
    case("issuer rejects altered OpenBao path", "issuer", "deny", ctrl, changing(issuer, "spec.vault.path", "pki-other/sign/" + role))
    case("issuer rejects alternate server", "issuer", "deny", ctrl, changing(issuer, "spec.vault.server", "https://other.example"))
    case("issuer rejects alternate TLS CA ref", "issuer", "deny", ctrl, changing(issuer, "spec.vault.caBundleSecretRef", {"name":"injected","key":"ca.crt"}))
    case("another Vault Issuer cannot reference reserved signer", "issuer", "deny", other, changing(issuer, "metadata.name", "name-of-alternate"))
    case("signer disables API default token mount", "service-account", "deny", ctrl, changing(account, "automountServiceAccountToken", True))
    case("signer must not have static secrets", "service-account", "deny", ctrl, changing(account, "secrets", [{"name":"existing-secret"}]))
    case("cert-manager can create a subsequent revision", "certificate-request", "allow", cm, request)
    case("cert-manager can report revision status", "certificate-request", "allow", cm, {**request,"status":{"conditions":[]}}, request, "UPDATE", sub="status")
    case("cert-manager can delete an old revision", "certificate-request", "allow", cm, old=request, op="DELETE")
    case("other callers cannot directly request a cert", "certificate-request", "deny", other, request)
    case("cert-manager cannot alter revision naming", "certificate-request", "deny", cm, changing(request, "metadata.name", certificate_name + "-3"))
    case("staging private key create", "tls-secret", "allow", cm, temp_secret)
    case("staging private key delete", "tls-secret", "allow", cm, old=temp_secret, op="DELETE")
    case("staging private key protected from overwrite", "tls-secret", "deny", other, temp_secret, temp_secret, "UPDATE")
    case("final TLS is written by cert-manager", "tls-secret", "allow", cm, final_secret)
    case("final TLS renews through cert-manager", "tls-secret", "allow", cm, final_secret, final_secret, "UPDATE")
    case("final TLS rejects a different writer", "tls-secret", "deny", other, final_secret, final_secret, "UPDATE")
    case("final TLS rejects invalid data shape", "tls-secret", "deny", cm, changing(final_secret,"data", {"tls.key":"eA=="}))
    case("final TLS rejects repointing to another issuer", "tls-secret", "deny", cm,
         changing(final_secret, "metadata.annotations", {**final_annotations, "cert-manager.io/issuer-name": "bad"}))
    case("final TLS may be removed during teardown", "tls-secret", "allow", other, old=final_secret, op="DELETE", phase="Terminating")
    case("legacy static D5 Secret unaffected", "tls-secret", "skip", cm, {"metadata": {"name": "tls-iori-database-lease-to-openbao-client"}})
    fake_request = changing(changing(request, "metadata.name", "fake-revision"), "spec.issuerRef", {"name": "elsewhere"})
    case("unrelated CertificateRequest cannot claim the reserved owner", "certificate-request", "deny", other, fake_request)
    case("unrelated Secret cannot claim the reserved owner", "tls-secret", "deny", other, changing(temp_secret, "metadata.name", "fake-staging"))
    case("staging Secret must use the matching Certificate owner", "tls-secret", "deny", cm, changing(temp_secret, "metadata.ownerReferences", [{**owner, "name": "wrong", "controller": True}]))
    case("any Certificate targeting reserved staging is rejected", "certificate", "deny", other, {"metadata": {"name": "unrelated"}, "spec": {"secretName": certificate_name + "-abcde"}})


def rbac_cases(cases):
    def add(name, family, expectation, actor, new=None, old=None, operation="CREATE", ns="prt-iori", phase="Active"):
        record(cases, name, f"openbao-database-{family}.iori.pro-robotech.io", expectation,
               actor, new, old, operation, phase, ns)

    owner = {"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": CERTIFICATE,
             "uid": "11111111-2222-4333-8444-555555555555"}
    annotations = {"iori.pro-robotech.io/database-data-enrollment-sha256": "a" * 64,
                   "iori.pro-robotech.io/database-data-publication": "sha256:" + "b" * 64}
    data_reader_pin = "iori.pro-robotech.io/database-data-reader-uid"
    old_proxy_pin = "iori.pro-robotech.io/database-data-proxy-uid"
    data_reader_uid = "11111111-2222-4333-8444-555555555556"
    for name, resource, verb, account, namespace in (
        (SIGNER, "serviceaccounts/token", "create", "cert-manager", "prt-cert-manager"),
        (CERTIFICATE, "secrets", "get", "iori-api", "prt-iori"),
    ):
        pins = {**annotations, data_reader_pin: data_reader_uid} if name == CERTIFICATE else annotations
        metadata = {"name": name, "ownerReferences": [owner], "annotations": pins}
        role = {"metadata": metadata, "rules": [
            {"apiGroups": [""], "resourceNames": [name], "resources": [resource], "verbs": [verb]},
        ]}
        subject = {"kind": "ServiceAccount", "namespace": namespace, "name": account}
        binding = {"metadata": metadata, "subjects": [subject],
                   "roleRef": {"kind": "Role", "apiGroup": "rbac.authorization.k8s.io", "name": name}}
        for family, obj in (("roles", role), ("rolebindings", binding)):
            add(f"{family} intended {resource}", family, "allow", CONTROLLER, obj)
            add(f"{family} other principal {resource}", family, "deny", OTHER, obj)
            add(f"{family} immutable {resource}", family, "deny", CONTROLLER, obj, obj, "UPDATE")
            add(f"{family} other namespace {resource}", family, "deny", CONTROLLER, obj, ns="prt-other")
            add(f"{family} controller other name {resource}", family, "deny", CONTROLLER,
                changing(obj, "metadata.name", "arbitrary"))
            add(f"{family} controller generated name {resource}", family, "deny", CONTROLLER,
                changing(obj, "metadata.generateName", "arbitrary-"))
            add(f"{family} requires Certificate owner {resource}", family, "deny", CONTROLLER,
                changing(obj, "metadata.ownerReferences", []))
            add(f"{family} foreign Certificate owner {resource}", family, "deny", CONTROLLER,
                changing(obj, "metadata.ownerReferences", [{**owner, "name": "other"}]))
            add(f"{family} blocking owner reference {resource}", family, "deny", CONTROLLER,
                changing(obj, "metadata.ownerReferences", [{**owner, "blockOwnerDeletion": True}]))
            add(f"{family} extra annotation {resource}", family, "deny", CONTROLLER,
                changing(obj, "metadata.annotations", {**pins, "example.org/other": "anything"}))
            if name == CERTIFICATE:
                add(f"{family} TLS grant requires a valid data reader UID", family, "deny", CONTROLLER,
                    changing(obj, "metadata.annotations", {**pins, data_reader_pin: "foreign"}))
                add(f"{family} TLS grant rejects the old proxy UID annotation", family, "deny", CONTROLLER,
                    changing(obj, "metadata.annotations", {**annotations, old_proxy_pin: data_reader_uid}))
            add(f"{family} GC {resource}", family, "allow", "system:serviceaccount:kube-system:generic-garbage-collector",
                old=obj, operation="DELETE")
            add(f"{family} teardown {resource}", family, "allow", "system:serviceaccount:kube-system:namespace-controller",
                old=obj, operation="DELETE", phase="Terminating")
        add(f"non-reserved alias {resource}", "rolebindings", "deny", OTHER, changing(binding, "metadata.name", "other"))
        add(f"different subject {resource}", "rolebindings", "deny", CONTROLLER,
            changing(binding, "subjects", [{**subject, "namespace": "other"}]))
        if name == CERTIFICATE:
            add("TLS grant rejects the former proxy subject", "rolebindings", "deny", CONTROLLER,
                changing(binding, "subjects", [{**subject, "name": "iori-proxy"}]))
        add(f"additional subject {resource}", "rolebindings", "deny", CONTROLLER,
            changing(binding, "subjects", [subject, subject]))
        add(f"self binding {resource}", "rolebindings", "deny", CONTROLLER,
            changing(binding, "subjects", [{"kind": "ServiceAccount", "namespace": "prt-openbao", "name": "openbao-platform-controller"}]))
        add(f"cluster-wide role ref {resource}", "rolebindings", "deny", CONTROLLER,
            changing(binding, "roleRef.kind", "ClusterRole"))
        add(f"other in-namespace role ref {resource}", "rolebindings", "deny", CONTROLLER,
            changing(binding, "roleRef.name", "other"))
        for description, field, value in (
            ("wildcard verb", "verbs", ["*"]), ("wildcard resource", "resources", ["*"]), ("wildcard group", "apiGroups", ["*"]),
            ("unnamed resource", "resourceNames", []), ("other resource name", "resourceNames", ["second"]),
            ("additional resource name", "resourceNames", [name, "second"]),
        ):
            wrong = deepcopy(role)
            wrong["rules"][0][field] = value
            add(f"{description} for {resource}", "roles", "deny", CONTROLLER, wrong)


def enrollment_cases(cases, vault_origin):
    def add(name, family, expectation, actor, obj, namespace="prt-iori", extra=None, account=None):
        record(cases, name, f"openbao-database-{family}.iori.pro-robotech.io", expectation, actor, obj,
               namespace=namespace, subresource="token" if family in ("token", "data-token") else None,
               username_extra=extra, request_name=account)

    controller_name = "openbao-platform-controller"
    bound_pod = {"apiVersion": "v1", "kind": "Pod", "name": f"{controller_name}-234-a",
                 "uid": "aaaa1111-0000-4222-9888-555555555555"}
    extra = {f"authentication.kubernetes.io/pod-{key}": [bound_pod[key]] for key in ("uid", "name")}
    audience = f"iori://kind/iori-db-enroll-{'b' * 32}-r"
    token = {"spec": {"boundObjectRef": bound_pod, "audiences": [audience], "expirationSeconds": 600}}
    add("enroll reader", "token", "allow", CONTROLLER, token, "prt-openbao", extra, controller_name)
    add("enroll writer", "token", "allow", CONTROLLER, changing(token, "spec.audiences", [audience[:-1] + "w"]),
        "prt-openbao", extra, controller_name)
    add("enroll foreign namespace", "token", "deny", CONTROLLER, token, "prt-iori", extra, controller_name)
    add("enroll unbound identity", "token", "deny", CONTROLLER, token, "prt-openbao", account=controller_name)
    add("enroll wrong target account", "token", "deny", CONTROLLER, token, "prt-openbao", extra, "other")
    for name, field, value in (
        ("additional audience", "spec.audiences", [audience, "foreign"]),
        ("legacy audience", "spec.audiences", ["iori://kind/iori-database-pki-writer"]),
        ("Pod name mismatch", "spec.boundObjectRef.name", "foreign"),
        ("Pod UID mismatch", "spec.boundObjectRef.uid", "different"),
        ("longer expiration", "spec.expirationSeconds", 3600),
    ):
        add(f"enroll {name}", "token", "deny", CONTROLLER, changing(token, field, value),
            "prt-openbao", extra, controller_name)

    audiences = [vault_origin, f"vault://prt-iori/bao-{SIGNER}"]
    issuer_token = {"spec": {"boundObjectRef": None, "audiences": audiences, "expirationSeconds": 600}}
    add("issuer JWT", "token", "allow", CERT_MANAGER, issuer_token, account=SIGNER)
    add("issuer wrong actor", "token", "deny", OTHER, issuer_token, account=SIGNER)
    add("issuer wrong audience", "token", "deny", CERT_MANAGER, changing(issuer_token, "spec.audiences", audiences[:1]),
        account=SIGNER)
    add("issuer bound to a workload", "token", "deny", CERT_MANAGER,
        changing(issuer_token, "spec.boundObjectRef", bound_pod), account=SIGNER)

    data_reader = "system:serviceaccount:prt-iori:iori-api"
    reader_pod = {**bound_pod, "name": "iori-api-234-a"}
    reader_extra = {f"authentication.kubernetes.io/pod-{key}": [reader_pod[key]] for key in ("uid", "name")}
    data_audience = f"iori://kind/iori-database-data-read/{'b' * 64}"
    data_token = {"spec": {"boundObjectRef": reader_pod, "audiences": [data_audience], "expirationSeconds": 600}}
    add("data reader TokenRequest", "data-token", "allow", data_reader, data_token, extra=reader_extra, account="iori-api")
    add("data reader TokenRequest for different account", "data-token", "deny", data_reader, data_token,
        extra=reader_extra, account="iori-proxy")
    add("data reader TokenRequest for different namespace", "data-token", "deny", data_reader, data_token,
        "prt-openbao", reader_extra, "iori-api")
    add("data reader TokenRequest from unbound identity", "data-token", "deny", data_reader, data_token, account="iori-api")
    for name, field, value in (
        ("extra audience", "spec.audiences", [data_audience, "foreign"]),
        ("shared audience", "spec.audiences", [audience]),
        ("other Pod name", "spec.boundObjectRef.name", "foreign"),
        ("other Pod UID", "spec.boundObjectRef.uid", "foreign"),
        ("longer expiration", "spec.expirationSeconds", 3600),
    ):
        add(f"data reader TokenRequest with {name}", "data-token", "deny", data_reader,
            changing(data_token, field, value), extra=reader_extra, account="iori-api")
    add("data reader policy leaves kubelet projection alone", "data-token", "skip", "system:node:kind",
        data_token, account="iori-api")

    for service_account, expectation in (("iori-proxy", "allow"), (SIGNER, "deny")):
        pod = {"metadata": {"name": "sample"}, "spec": {"serviceAccountName": service_account}}
        add(f"Pod {service_account}", "signer-pod", expectation, OTHER, pod)
    for service_account, namespace, expectation in (
        (controller_name, "prt-openbao", "deny"), (SIGNER, "prt-iori", "deny"), ("other", "prt-iori", "allow"),
    ):
        secret = {"metadata": {"name": "sample", "annotations": {"kubernetes.io/service-account.name": service_account}},
                  "type": "kubernetes.io/service-account-token"}
        add(f"permanent SA credential {service_account}", "no-legacy-token", expectation, OTHER, secret, namespace)


def main():
    vault_origin = yaml.safe_load((OPENBAO_CHART / "values.yaml").read_text(encoding="utf-8"))["vaultOrigin"]
    cases = []
    issuance_cases(cases, vault_origin)
    rbac_cases(cases)
    enrollment_cases(cases, vault_origin)
    trust_bundle_cases(cases)
    print(json.dumps({"policies": render_policies(), "scenarios": cases}))


if __name__ == "__main__":
    main()
