#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Local checks of acceptance framing, context selection, and safe errors."""

from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, Mock, call, patch

import accept_openbao_kind as acceptance
import trust_manager_fixture as trust


def installed_profile():
    """Build expectations from the packaged chart inputs without rendering or cluster access."""
    import yaml

    charts = Path(__file__).resolve().parents[2] / "kind-mvp/prerequisites/helm"
    profiles = yaml.safe_load((charts / "bao-certificates/files/inventory.yaml").read_text())
    base = set(yaml.safe_load((charts / "bao-certificates/files/iori-base.yaml").read_text()))
    bootstrap = yaml.safe_load((charts / "kind-certificates/files/inventory.yaml").read_text())
    items = []

    def add(ns, issuer, issuer_spec, name, **certificate):
        for kind, key, spec in (("Issuer", issuer, issuer_spec),
                                ("Certificate", name, dict(certificate, issuerRef={"name": issuer}))):
            items.append({"kind": kind, "metadata": {"namespace": ns, "name": key, "generation": 2},
                          "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}]},
                          "spec": spec})

    for ns, profile in profiles.items():
        for role, cert in profile["certificates"].items():
            if ns == "prt-iori" and role not in base:
                continue
            name, issuer = cert["certificateName"], "bao-" + role
            secret = name if ns == "prt-iori" else cert.get("secretName", "tls-" + role)
            usages = ["digital signature"]
            if cert.get("usage"):
                usages.append(cert["usage"])
            if cert.get("controlPlane"):
                usages.append("client auth")
            vault = {"path": f"pki-{cert['authority']}/sign/{role}", "auth": {"kubernetes": {
                "mountPath": "/v1/auth/k8s-kind", "role": issuer, "serviceAccountRef": {"name": issuer}}}}
            if (ns, role) == ("prt-openbao", "openbao-server"):
                vault.update(server="https://openbao.prt-openbao.svc.cluster.local:8215",
                             caBundleSecretRef={"name": "openbao-tls", "key": "tls.crt"})
            names = {k: cert[k] for k in ("commonName", "dnsNames", "ipAddresses", "uris") if k in cert}
            target = "prt-openbao" if ns == "prt-iori" and role in ("iori-oauth-mint", "kaname-internal") else ns
            add(target, issuer, {"vault": vault}, name, secretName=secret, usages=usages, **names)
    listener = bootstrap["prt-openbao"]["listeners"]["openbao"]
    add("prt-openbao", "iori-kind-selfsigned", {"selfSigned": {}},
        "tls-openbao-bootstrap-server", commonName=listener["commonName"], dnsNames=listener["dns"],
        secretName=listener["secretName"], usages=["digital signature", "server auth"],
        duration="2160h", renewBefore="360h",
        privateKey={"algorithm": "ECDSA", "encoding": "PKCS8", "size": 256, "rotationPolicy": "Always"})
    items[-1]["spec"]["issuerRef"].update(kind="Issuer", group="cert-manager.io")
    dns = "trust-manager.prt-trust-manager.svc"
    add("prt-trust-manager", "trust-manager", {"selfSigned": {}}, "trust-manager",
        commonName=dns, dnsNames=[dns], secretName="trust-manager-tls", privateKey={"rotationPolicy": "Always"},
        revisionHistoryLimit=1, secretTemplate={"annotations": {"cert-manager.io/allow-direct-injection": "true"}})
    for obj in items[-2:]:
        obj["apiVersion"] = "cert-manager.io/v1"
        obj["metadata"].update(labels={"app.kubernetes.io/managed-by": "Helm"},
                               annotations={"meta.helm.sh/release-name": "trust-manager",
                                            "meta.helm.sh/release-namespace": "prt-trust-manager"})
    items[-1]["spec"]["issuerRef"].update(kind="Issuer", group="cert-manager.io")
    return items


class ManagedHTTPSIssuerAdmissionTest(unittest.TestCase):
    def setUp(self):
        self.name = "managed-https-issuer-token.iori.pro-robotech.io"
        chart_spec = {"failurePolicy": "Fail", "matchConstraints": {
            "resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"],
                               "resources": ["serviceaccounts/token"]}],
        }, "validations": [{"expression": "request.userInfo.username == 'cert-manager'"}]}
        live_spec = deepcopy(chart_spec)
        live_spec["matchConstraints"].update(matchPolicy="Equivalent", namespaceSelector={}, objectSelector={})
        live_spec["matchConstraints"]["resourceRules"][0]["scope"] = "*"
        meta = {"name": self.name, "uid": "00000000-0000-4000-8000-000000000011", "generation": 2,
                "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": "openbao",
                                "meta.helm.sh/release-namespace": "prt-openbao"}}
        api_version = "admissionregistration.k8s.io/v1"
        self.policy = {"kind": "ValidatingAdmissionPolicy", "apiVersion": api_version, "metadata": meta,
                       "spec": live_spec, "status": {"observedGeneration": 2, "typeChecking": {}}}
        self.binding = {"kind": "ValidatingAdmissionPolicyBinding", "apiVersion": api_version,
                        "metadata": {**deepcopy(meta), "uid": "00000000-0000-4000-8000-000000000012"},
                        "spec": {"policyName": self.name, "validationActions": ["Deny"]}}
        pinned = {self.name: acceptance.managed_https_issuer_admission_digest(chart_spec)}
        overlay = patch.object(acceptance, "MANAGED_HTTPS_ISSUER_POLICY_DIGESTS", pinned)
        overlay.start()
        self.addCleanup(overlay.stop)

    def test_reads_only_enrolled_policy_and_binding(self):
        read = Mock(side_effect=[{"items": [self.policy]}, {"items": [self.binding]}])
        acceptance.verify_managed_https_issuer_admission(SimpleNamespace(read_kube=read))
        self.assertEqual(read.call_args_list, [
            call("get", "validatingadmissionpolicies.admissionregistration.k8s.io", self.name),
            call("get", "validatingadmissionpolicybindings.admissionregistration.k8s.io", self.name),
        ])

    def test_rejects_changed_or_unobserved_policy_and_weaker_bindings(self):
        for change in (
            lambda p, b: p["spec"]["validations"][0].update(expression="true"),
            lambda p, b: p["spec"]["matchConstraints"].update(namespaceSelector={"matchLabels": {"exempt": "true"}}),
            lambda p, b: p["status"].update(observedGeneration=1),
            lambda p, b: p["status"].pop("typeChecking"),
            lambda p, b: p["status"]["typeChecking"].update(expressionWarnings=[{"warning": "undefined field"}]),
            lambda p, b: b["spec"].update(validationActions=["Warn"]),
            lambda p, b: b["spec"].update(matchResources={"namespaceSelector": {"matchLabels": {"restrict": "true"}}}),
            lambda p, b: p["metadata"]["annotations"].update({"meta.helm.sh/release-name": "managed-https-issuer"}),
            lambda p, b: b["metadata"]["annotations"].update({"meta.helm.sh/release-name": "foreign"}),
        ):
            policy, binding = deepcopy(self.policy), deepcopy(self.binding)
            change(policy, binding)
            read = Mock(side_effect=[{"items": [policy]}, {"items": [binding]}])
            with self.subTest(change=change), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_managed_https_issuer_admission(SimpleNamespace(read_kube=read))


class AdmissionTransportTest(unittest.TestCase):
    def setUp(self):
        self.root = "-----BEGIN CERTIFICATE-----\ncm9vdA==\n-----END CERTIFICATE-----\n"
        self.name = "iori-controller-native-create"
        self.source = "prt-iori/tls-iori-controller-admission-server"
        self.configs = []
        for kind, paths in (
            ("MutatingWebhookConfiguration", ["/mutate", "/mutate/native-job-pod"]),
            ("ValidatingWebhookConfiguration", ["/validate", "/validate/native-create",
                                                  "/validate/native-update", "/validate/native-material-create",
                                                  "/validate/native-job", "/validate/native-job-pod",
                                                  "/validate/managed-https-create", "/validate/managed-https-request"]),
        ):
            self.configs.append({
                "kind": kind, "metadata": {"name": self.name, "annotations": {
                    "cert-manager.io/inject-ca-from": self.source}},
                "webhooks": [{"failurePolicy": "Fail", "clientConfig": {
                    "service": {"name": self.name, "namespace": "prt-iori", "port": 443, "path": path},
                    "caBundle": base64.b64encode(self.root.encode()).decode()}} for path in paths],
            })

        self.managed, self.managed_request = self.configs[1]["webhooks"][-2:]
        self.managed.update({
            "name": "managed-https-create.iori.pro-robotech.io", "admissionReviewVersions": ["v1"],
            "sideEffects": "NoneOnDryRun", "matchPolicy": "Exact", "timeoutSeconds": 5,
            "namespaceSelector": {}, "objectSelector": {},
            "matchConditions": [{"name": "controller-or-reserved-route-resource", "expression":
                'request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" || '
                "(has(request.namespace) && request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$') &&\n"
                " object.metadata.name.matches('^iori-web-[a-f0-9]{32}(-upstream|-tls)?$'))"},
                {"name": "separate-wal-client-policy", "expression": acceptance.WAL_CLIENT_POLICY_CONDITION}],
            "rules": [
                {"operations": ["CREATE", "UPDATE"] if guard_update else ["CREATE"], "apiGroups": [group],
                 "apiVersions": ["*"], "resources": [resource], "scope": "Namespaced"}
                for group, resource, guard_update in (
                    ("", "services", True), ("networking.k8s.io", "networkpolicies", True),
                    ("cert-manager.io", "certificates", False), ("gateway.envoyproxy.io", "envoyproxies", False),
                    ("gateway.networking.k8s.io", "gateways", False), ("gateway.networking.k8s.io", "httproutes", True),
                )
            ],
        })
        self.managed_request.update({
            "name": "managed-https-request.iori.pro-robotech.io", "admissionReviewVersions": ["v1"],
            "sideEffects": "None", "matchPolicy": "Exact", "timeoutSeconds": 5,
            "namespaceSelector": {}, "objectSelector": {},
            "matchConditions": [{"name": name, "expression": expression}
                                for name, expression in acceptance.MANAGED_HTTPS_REQUEST_ADMISSION_CONDITIONS],
            "rules": deepcopy(acceptance.MANAGED_HTTPS_REQUEST_ADMISSION_RULES),
        })

    def test_managed_https_route_requires_exact_rules_and_selector(self):
        acceptance.verify_admission_bundles(self.configs, self.root)
        for mutate in (
            lambda hook: hook.update(name="foreign.iori.pro-robotech.io"),
            lambda hook: hook.update(admissionReviewVersions=["v1beta1"]),
            lambda hook: hook.update(sideEffects="None"),
            lambda hook: hook.update(matchPolicy="Equivalent"),
            lambda hook: hook.update(timeoutSeconds=6),
            lambda hook: hook.update(namespaceSelector={"matchLabels": {"skip": "true"}}),
            lambda hook: hook.update(objectSelector={"matchLabels": {"skip": "true"}}),
            lambda hook: hook["matchConditions"][0].update(expression="true"),
            lambda hook: hook["matchConditions"][0].update(name="unexpected-condition"),
            lambda hook: hook["matchConditions"].pop(),
            lambda hook: hook["matchConditions"][1].update(expression="false"),
            lambda hook: hook["matchConditions"][1].update(expression=acceptance.WAL_CLIENT_POLICY_CONDITION.replace(
                "request.namespace == 'prt-iori' && ", "")),
            lambda hook: hook["rules"].pop(),
            lambda hook: hook["rules"][0].update(operations=["CREATE"]),
            lambda hook: hook["rules"][4].update(operations=["CREATE", "UPDATE"]),
            lambda hook: hook["rules"][2].update(apiVersions=["v1"]),
            lambda hook: hook["rules"][-1].update(resources=["gateways"]),
        ):
            altered = deepcopy(self.configs)
            mutate(altered[1]["webhooks"][-2])
            with self.subTest(mutate=mutate), self.assertRaisesRegex(acceptance.AcceptanceFailure, "pinned CREATE and UPDATE rules"):
                acceptance.verify_admission_bundles(altered, self.root)

    def test_managed_https_request_requires_reserved_scope_and_first_approval(self):
        acceptance.verify_admission_bundles(self.configs, self.root)
        reserved, approval = self.managed_request["matchConditions"]
        for mutate in (
            lambda hook: hook.update(name="foreign.iori.pro-robotech.io"),
            lambda hook: hook.update(admissionReviewVersions=["v1beta1"]),
            lambda hook: hook.update(sideEffects="NoneOnDryRun"),
            lambda hook: hook.update(matchPolicy="Equivalent"),
            lambda hook: hook.update(timeoutSeconds=6),
            lambda hook: hook.update(namespaceSelector={"matchLabels": {"skip": "true"}}),
            lambda hook: hook.update(objectSelector={"matchLabels": {"skip": "true"}}),
            lambda hook: hook["matchConditions"][0].update(expression="true"),
            lambda hook: hook["matchConditions"][0].update(expression=reserved["expression"].replace(
                "ref.name.startsWith('iori-web-')", "false")),
            lambda hook: hook["matchConditions"][1].update(expression=approval["expression"].replace(
                "oldObject.status.conditions.exists(", "object.status.conditions.exists(")),
            lambda hook: hook["matchConditions"].pop(),
            lambda hook: hook["rules"][0].update(apiVersions=["v1"]),
            lambda hook: hook["rules"][1].update(apiVersions=["v1"]),
            lambda hook: hook["rules"][1].update(resources=["certificaterequests/*"]),
            lambda hook: hook["rules"][0].update(operations=["CREATE", "UPDATE"]),
            lambda hook: hook["rules"].pop(),
        ):
            altered = deepcopy(self.configs)
            mutate(altered[1]["webhooks"][-1])
            with self.subTest(mutate=mutate), self.assertRaisesRegex(acceptance.AcceptanceFailure, "CREATE and first approval"):
                acceptance.verify_admission_bundles(altered, self.root)

    def test_managed_https_routes_must_be_registered_on_validating_webhook(self):
        for index in (-2, -1):
            altered = deepcopy(self.configs)
            altered[0]["webhooks"].append(altered[1]["webhooks"].pop(index))
            with self.subTest(index=index), self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected Iori webhook route"):
                acceptance.verify_admission_bundles(altered, self.root)

    def test_native_cnpg_ingress_requires_the_exact_webhook_exclusion(self):
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_admission_bundles(self.configs, self.root, native_cnpg_ingress=True)
        condition = {"name": "separate-cnpg-ingress-policies", "expression": acceptance.CNPG_INGRESS_POLICY_CONDITION}
        self.managed["matchConditions"].append(condition)
        acceptance.verify_admission_bundles(self.configs, self.root, native_cnpg_ingress=True)
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_admission_bundles(self.configs, self.root)
        for missing in ("request.namespace == 'prt-cnpg' && ", "has(request.dryRun) && request.dryRun && "):
            with self.subTest(missing=missing):
                condition["expression"] = acceptance.CNPG_INGRESS_POLICY_CONDITION.replace(missing, "")
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.verify_admission_bundles(self.configs, self.root, native_cnpg_ingress=True)

    def test_requires_injected_root_and_exact_service_for_each_path(self):
        acceptance.verify_admission_bundles(self.configs, self.root)
        for mutation in (
            lambda c: c[0]["metadata"]["annotations"].clear(),
            lambda c: c[1]["metadata"]["annotations"].update({"cert-manager.io/inject-ca-from": "wrong/issuer"}),
            lambda c: c[1]["metadata"]["annotations"].update({"cert-manager.io/inject-ca-from-secret": self.source}),
            lambda c: c[1]["webhooks"].pop(),
            lambda c: c[1]["webhooks"].append(c[1]["webhooks"][0]),
            lambda c: c[1]["webhooks"][0].update(failurePolicy="Ignore"),
            lambda c: c[0]["webhooks"][0]["clientConfig"].update(url="https://other.invalid"),
            lambda c: c[1]["webhooks"][0]["clientConfig"]["service"].update(namespace="wrong"),
            lambda c: c[1]["webhooks"][2]["clientConfig"]["service"].update(path="/validate"),
            lambda c: c[1]["webhooks"][1]["clientConfig"].pop("caBundle"),
            lambda c: c[0]["webhooks"][0]["clientConfig"].update(caBundle="!"),
            lambda c: c[1]["webhooks"][-1]["clientConfig"].update(caBundle="Zm9v"),
            lambda c: c[0]["webhooks"][0]["clientConfig"].update(
                caBundle=base64.b64encode((self.root * 2).encode()).decode()),
        ):
            altered = deepcopy(self.configs)
            mutation(altered)
            with self.subTest(mutation=mutation), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_admission_bundles(altered, self.root)

    def test_controller_policy_separates_node_admission_and_database_directory_ingress(self):
        labels = {"app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller"}
        policy = {"podSelector": {"matchLabels": labels}, "policyTypes": ["Ingress", "Egress"],
                  "ingress": [{"from": [{"ipBlock": {"cidr": "10.244.0.1/32"}}],
                               "ports": [{"protocol": "TCP", "port": 9444}]},
                              {"from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": name,
                                                                        "app.kubernetes.io/instance": name}}}
                                        for name in ("iori-api", "iori-proxy")],
                               "ports": [{"protocol": "TCP", "port": 20443}]}]}
        acceptance.verify_admission_network(policy)
        for change in (
            lambda p: p.update(podSelector={}),
            lambda p: p["ingress"][0]["from"][0]["ipBlock"].update(cidr="10.244.0.0/16"),
            lambda p: p["ingress"][0]["ports"][0].update(port=443),
            lambda p: p.update(policyTypes=["Ingress"]),
            lambda p: p["ingress"].pop(),
            lambda p: p["ingress"][0]["from"].extend(p["ingress"][1]["from"]),
            lambda p: p["ingress"][1]["from"].extend(p["ingress"][0]["from"]),
            lambda p: p["ingress"][1]["from"][0].update(namespaceSelector={}),
            lambda p: p["ingress"][1]["from"][1].update(podSelector={}),
            lambda p: p["ingress"][1]["from"].pop(),
            lambda p: p["ingress"][1]["ports"][0].update(port=9444),
            lambda p: p["ingress"][1]["ports"].append({"protocol": "TCP", "port": 443}),
            lambda p: p["ingress"].append({}),
        ):
            altered = deepcopy(policy)
            change(altered)
            with self.subTest(change=change), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_admission_network(altered)

    def test_apiserver_has_no_iori_client_configuration(self):
        pod = {"spec": {"containers": [{"name": "kube-apiserver", "command": ["kube-apiserver"]}]}}
        acceptance.verify_admission_control_plane([pod], [])
        for flag in ("--admission-control-config-file=/etc/old", "--service-account-jwks-uri=https://override"):
            with self.subTest(flag=flag), self.assertRaises(acceptance.AcceptanceFailure):
                altered = deepcopy(pod)
                altered["spec"]["containers"][0]["args"] = [flag]
                acceptance.verify_admission_control_plane([altered], [])
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_admission_control_plane([pod], [{"metadata": {"name": "iori-kind-admission-client"}}])
        pod["spec"]["volumes"] = [{"hostPath": {"path": "/run/iori-native-admission"}}]
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_admission_control_plane([pod], [])


TRUST_SOURCE_READ = ("configmap", "openbao-trust-source", "-n", "prt-trust-manager")
TRUST_ROOT_READ = ("configmap", "trust-openbao-root", "-n", "prt-iori")
TRUST_GATEWAY_READ = ("configmap", "trust-public-gateway", "-n", "prt-iori")
TRUST_SERVER_READ = ("configmap", "trust-openbao-server", "-n", "prt-openbao")
BROWSER_CA = trust.pem("gateway")


def bundle_documents():
    docs = {}
    trust.install(docs, "00000000-0000-4000-8000-000000000003", {
        "openbao-server.ca.crt": trust.pem("ca"),
        "root.crt": trust.pem("root"),
        "public-gateway.ca.crt": BROWSER_CA,
    })
    result = {TRUST_SOURCE_READ: docs[trust.SOURCE]}
    for args in (TRUST_SERVER_READ, TRUST_ROOT_READ, TRUST_GATEWAY_READ):
        target = result[args] = docs[trust.TARGETS + args[1]]
        target["metadata"]["namespace"] = args[3]
    return result


def managed_https_profile():
    account, project, app, env = "acc" + "1" * 17, "prj" + "2" * 17, "iap-" + "3" * 17, "ien-" + "4" * 17
    route = "iori-web-6b771112c5754e97d1ad9f94a5f0b6aa"
    namespace_uid = "00000000-0000-4000-8000-000000000001"
    deployment_uid = "00000000-0000-4000-8000-000000000002"
    ca = trust.pem("ca")
    documents = {
        **bundle_documents(),
        ("namespace", account): {"apiVersion": "v1", "kind": "Namespace", "status": {"phase": "Active"},
                                  "metadata": {"name": account, "uid": namespace_uid}},
        ("deployment", env, "-n", account): {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": env, "namespace": account, "uid": deployment_uid},
            "spec": {"template": {"spec": {"serviceAccountName": app}},
                     "selector": {"matchLabels": {"iori.pro-robotech.io/environment-id": env}}}},
    }
    common = {"namespace": account, "generation": 1,
              "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": env, "uid": deployment_uid}]}
    status = {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]}
    ns_annotations = {"iori.pro-robotech.io/route-namespace-uid": namespace_uid}
    issuer = {"apiVersion": "cert-manager.io/v1", "kind": "Issuer", "status": status,
              "metadata": dict(common, name="bao-" + route, uid="00000000-0000-4000-8000-000000000003", annotations={
                  **ns_annotations, "iori.pro-robotech.io/route-issuer-attempt": "00000000-0000-4000-8000-000000000004"}),
              "spec": {"vault": {"server": "https://openbao.prt-openbao.svc.cluster.local:8200", "namespace": "iori-managed-https",
                        "path": f"pki-managed-https/sign/{account}-{route}", "caBundle": base64.b64encode(ca.encode()).decode(),
                        "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-managed-https", "role": "bao-" + route,
                                                "serviceAccountRef": {"name": route}}}}}}
    certificate_name = route + "-tls"
    certificate = {"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "status": status,
                   "metadata": dict(common, name=certificate_name, uid="00000000-0000-4000-8000-000000000005", annotations={
                       **ns_annotations, "iori.pro-robotech.io/managed-route-id": route, "iori.pro-robotech.io/application-id": app}),
                   "spec": {"dnsNames": [f"{route}.prt-envoy.svc.cluster.local"], "secretName": certificate_name,
                            "issuerRef": {"group": "cert-manager.io", "kind": "Issuer", "name": "bao-" + route},
                            "duration": "24h0m0s", "renewBefore": "8h0m0s", "revisionHistoryLimit": 3,
                            "privateKey": {"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Always"},
                            "usages": ["digital signature", "server auth"], "isCA": False, "encodeUsagesInRequest": True}}
    return "/".join((account, project, app, env)), documents, (issuer, certificate)


class CertificateInventoryTest(unittest.TestCase):
    def setUp(self):
        self.items = installed_profile()

    def test_only_the_four_webhooks_use_the_system_root_path(self):
        system = acceptance.verify_installed_certificates(self.items)
        expected = {("prt-cnpg", "bao-cnpg-webhook"), ("prt-observability", "bao-victoria-webhook"),
                    ("prt-kyverno", "bao-kyverno-admission"), ("prt-kyverno", "bao-kyverno-cleanup")}
        root = {(obj["metadata"]["namespace"], obj["metadata"]["name"])
                for obj in system if obj["kind"] == "Issuer"
                and obj["spec"].get("vault", {}).get("path", "").startswith("pki-root/")}
        self.assertEqual(root, expected)

    def test_rejects_legacy_webhook_and_unrelated_system_root_paths(self):
        cnpg, = [obj for obj in self.items if obj["metadata"]["name"] == "bao-cnpg-webhook"]
        tenant, = [obj for obj in self.items if obj["metadata"]["name"] == "bao-victoria-logs-server"]
        vault = cnpg["spec"]["vault"]
        for obj, field, value in (
            (vault, "path", "pki-cnpg-webhook/sign/cnpg-webhook"),
            (vault, "path", "pki-root/sign/kyverno-admission"),
            (vault, "path", "pki-root/issue/cnpg-webhook"),
            (vault["auth"]["kubernetes"], "role", "bao-victoria-webhook"),
            (vault["auth"]["kubernetes"], "serviceAccountRef", {"name": "bao-other"}),
            (cnpg["metadata"], "namespace", "prt-observability"),
            (tenant["spec"]["vault"], "path", "pki-root/sign/victoria-logs-server"),
        ):
            with self.subTest(field=field, value=value), patch.dict(obj, {field: value}), \
                    self.assertRaisesRegex(acceptance.AcceptanceFailure, "system-root webhook Issuer"):
                acceptance.verify_installed_certificates(self.items)

    def test_system_inventory_has_only_the_expected_openbao_certificates(self):
        system = acceptance.verify_installed_certificates(self.items)
        leaves = [obj for obj in system if obj["kind"] == "Certificate"]
        self.assertEqual(len(leaves), 57)
        self.assertEqual(sum(obj["metadata"]["namespace"] == "prt-iori" for obj in leaves), 27)
        self.assertTrue({obj["metadata"]["name"] for obj in leaves}.isdisjoint(acceptance.VAULT_PROJECTION_RETIRED_SECRETS))
        publisher, = [obj for obj in leaves if obj["metadata"]["name"] == "tls-application-publisher-client"]
        self.assertEqual(publisher["metadata"]["namespace"], "prt-oci-publish")
        self.assertEqual(publisher["spec"]["usages"], ["digital signature", "client auth"])
        self.assertEqual(publisher["spec"]["uris"], ["spiffe://iori-kind.local/owners/application-publication-client"])
        self.assertFalse(any(obj["metadata"]["name"] in {"tls-application-publisher-server",
                                                        "tls-iori-api-to-application-publisher-client"} for obj in leaves))
        self.assertEqual(sum(obj["metadata"]["namespace"] == "prt-kaname" for obj in leaves), 10)
        self.assertEqual(sum(obj["metadata"]["namespace"] == "prt-openbao" for obj in leaves), 6)
        reader, = [obj for obj in leaves if obj["metadata"]["name"] == "tls-openbao-platform-to-kaname-postgres-client"]
        self.assertEqual(reader["metadata"]["namespace"], "prt-openbao")
        self.assertEqual(reader["spec"]["commonName"], "kaname_publication_reader")
        self.assertEqual(reader["spec"]["usages"], ["digital signature", "client auth"])
        name = "tls-iori-managed-https-issuer-client"
        leaf, = (obj for obj in leaves if obj["metadata"]["name"] == name)
        self.assertEqual(leaf["metadata"]["namespace"], "prt-openbao")
        self.assertEqual(leaf["spec"]["secretName"], name)
        self.assertEqual(leaf["spec"]["usages"], ["digital signature", "client auth"])
        self.assertNotIn("dnsNames", leaf["spec"])
        self.assertEqual(leaf["spec"]["uris"], ["spiffe://iori-kind.local/owners/iori-managed-https-issuer"])

    def test_bootstrap_server_requires_the_pinned_identity_key_and_renewal_policy(self):
        leaf, = [obj for obj in self.items if obj["metadata"]["name"] == "tls-openbao-bootstrap-server"]
        spec = leaf["spec"]
        for changes in (
            {"issuerRef": {**spec["issuerRef"], "name": "iori-kind-openbao-ca"}},
            {"issuerRef": {**spec["issuerRef"], "kind": "ClusterIssuer"}},
            {"secretName": "other-tls"},
            {"commonName": "openbao.foreign.svc.cluster.local"},
            {"dnsNames": [*spec["dnsNames"], "foreign.svc"]},
            {"dnsNames": [*spec["dnsNames"][:-1], spec["dnsNames"][0]]},
            {"otherNames": [{"oid": "1.2.3.4", "utf8Value": "foreign"}]},
            {"usages": [*spec["usages"], "client auth"]},
            {"isCA": True},
            {"duration": "8760h"},
            {"renewBefore": "720h"},
            {"renewBeforePercentage": 90},
            *({"privateKey": {**spec["privateKey"], field: value}}
              for field, value in (("algorithm", "RSA"), ("encoding", "PKCS1"), ("size", 384),
                                   ("rotationPolicy", "Never"))),
        ):
            with self.subTest(changes=changes), patch.dict(spec, changes), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(self.items)

    def test_rejects_an_extra_bootstrap_ca_or_an_alternate_trust_reference(self):
        issuer, = [obj for obj in self.items if obj["metadata"]["name"] == "iori-kind-selfsigned"]
        vault_issuer, = [obj for obj in self.items if obj["metadata"]["name"] == "bao-openbao-server"]
        with patch.dict(issuer["spec"], {"ca": {"secretName": "another-ca"}}), \
                self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected OpenBao bootstrap Issuer"):
            acceptance.verify_installed_certificates(self.items)

        retired = deepcopy(issuer)
        retired["metadata"]["name"] = "iori-kind-openbao-ca"
        retired["spec"] = {"ca": {"secretName": "iori-kind-openbao-ca"}}
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "issuer inventory"):
            acceptance.verify_installed_certificates([*self.items, retired])
        ca = deepcopy(issuer)
        ca["metadata"]["name"] = "tls-openbao-bootstrap-ca"
        ca.update(kind="Certificate", spec={"isCA": True})
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected certificate authority"):
            acceptance.verify_installed_certificates([*self.items, retired, ca])

        for changes in (
            {"caBundleSecretRef": {"name": "openbao-tls", "key": "ca.crt"}},
            {"caBundleSecretRef": {"name": "another-tls", "key": "tls.crt"}},
            {"caBundle": "Zm9yZWlnbg=="},
            {"server": "https://openbao.prt-openbao.svc.cluster.local:8200"},
        ):
            with self.subTest(changes=changes), patch.dict(vault_issuer["spec"]["vault"], changes), \
                    self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected OpenBao bootstrap Vault trust"):
                acceptance.verify_installed_certificates(self.items)

    def test_the_retired_bootstrap_ca_secret_must_be_absent(self):
        kube = ("kubectl", "--context", "kind-example")
        with patch.object(acceptance, "output", return_value=b"") as read:
            acceptance.verify_openbao_bootstrap_ca_absent(kube)
        read.assert_called_once_with(*kube, "get", "secret", "iori-kind-openbao-ca", "-n", "prt-openbao",
                                     "--ignore-not-found", "-o", "name")
        with patch.object(acceptance, "output", return_value=b"secret/iori-kind-openbao-ca\n"), \
                self.assertRaisesRegex(acceptance.AcceptanceFailure, "retired bootstrap CA Secret"):
            acceptance.verify_openbao_bootstrap_ca_absent(kube)

    def test_withdrawal_signers_belong_to_the_two_distinct_authorities(self):
        system = acceptance.verify_installed_certificates(self.items)
        expected = {
            "prt-iori": "iori-environment-withdrawal-permit",
            "prt-kaname": "kaname-environment-withdrawal-receipt",
        }
        for namespace, role in expected.items():
            leaf, = [i for i in system if i["kind"] == "Certificate" and i["spec"].get("commonName") == role]
            self.assertEqual(leaf["metadata"]["namespace"], namespace)
            self.assertEqual(leaf["metadata"]["name"], "tls-" + role + "-signer")
            self.assertEqual(leaf["spec"]["secretName"], leaf["metadata"]["name"])
            self.assertEqual(leaf["spec"]["issuerRef"]["name"], "bao-" + role)
            self.assertEqual(leaf["spec"]["usages"], ["digital signature"])

    def test_gateway_roles_are_issued_in_prt_iori(self):
        installed = {(obj["kind"], obj["metadata"]["namespace"], obj["metadata"]["name"]): obj["spec"]
                     for obj in acceptance.verify_installed_certificates(self.items)}
        self.assertNotIn(("Certificate", "prt-kaname", "tls-envoy-to-kaname-client"), installed)
        self.assertNotIn(("Issuer", "prt-kaname", "bao-kaname-login-edge"), installed)
        for role, authority, usage, field, san in (
            ("iori-gateway-server", "backend-servers", "server auth", "dnsNames",
             "iori-gateway.prt-iori.svc.cluster.local"),
            ("iori-gateway-to-kaname-client", "kaname-internal", "client auth", "uris",
             "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway"),
            ("iori-gateway-to-kaname-login-client", "kaname-login-edge", "client auth", "uris",
             "spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"),
        ):
            with self.subTest(role=role):
                name = f"tls-{role}"
                issuer = f"bao-{role}"
                spec = installed["Certificate", "prt-iori", name]
                self.assertEqual(spec["secretName"], name)
                self.assertEqual(spec["issuerRef"]["name"], issuer)
                self.assertEqual(spec["usages"], ["digital signature", usage])
                self.assertEqual(spec[field], [san])
                self.assertEqual(installed["Issuer", "prt-iori", issuer]["vault"]["path"],
                                 f"pki-{authority}/sign/{role}")

    def test_separates_only_the_exact_expected_managed_pair(self):
        target, documents, pair = managed_https_profile()
        expected = acceptance.expected_managed_https_certificates(lambda *args: documents[args], [target])
        self.assertEqual(acceptance.verify_installed_certificates([*pair, *self.items], expected), self.items[:-2])
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected namespace"):
            acceptance.verify_installed_certificates([*self.items, *pair])
        for dynamic in ([], list(pair[:1]), [*pair, pair[0]], [*pair, pair[1]]):
            with self.subTest(dynamic=len(dynamic)), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates([*self.items, *dynamic], expected)
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_installed_certificates([*self.items[:-2], *pair], expected)

    def test_rejects_foreign_managed_route_metadata_signing_path_and_ca(self):
        target, documents, pair = managed_https_profile()
        expected = acceptance.expected_managed_https_certificates(lambda *args: documents[args], [target])
        for alter in (
            lambda i, c: i["metadata"].update(namespace="acc" + "7" * 17),
            lambda i, c: i["metadata"].update(name="bao-different"),
            lambda i, c: i["metadata"].update(ownerReferences=[]),
            lambda i, c: i["metadata"]["annotations"].pop("iori.pro-robotech.io/route-issuer-attempt"),
            lambda i, c: i["spec"]["vault"].update(path="pki-managed-https/sign/foreign"),
            lambda i, c: i["spec"]["vault"].update(namespace="default"),
            lambda i, c: i["spec"]["vault"].update(caBundle="Zm9yZWlnbg=="),
            lambda i, c: i["spec"]["vault"]["auth"]["kubernetes"].update(mountPath="/v1/auth/k8s-kind"),
            lambda i, c: i["spec"]["vault"]["auth"]["kubernetes"]["serviceAccountRef"].update(name="foreign"),
            lambda i, c: c["metadata"]["annotations"].update({"iori.pro-robotech.io/route-namespace-uid": i["metadata"]["uid"]}),
            lambda i, c: c["spec"]["issuerRef"].update(kind="ClusterIssuer"),
            lambda i, c: c["spec"].update(isCA=True),
            lambda i, c: c["spec"]["dnsNames"].append("foreign.prt-envoy.svc.cluster.local"),
            lambda i, c: c["status"]["conditions"][0].update(observedGeneration=0),
        ):
            changed = tuple(deepcopy(obj) for obj in pair)
            alter(*changed)
            with self.subTest(alter=alter), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates([*self.items, *changed], expected)

    def test_rejects_unverified_ca_and_foreign_workload_lifetimes(self):
        target, documents, _ = managed_https_profile()
        for key, alter in (
            (TRUST_SOURCE_READ, lambda obj: obj.update(immutable=False)),
            (TRUST_SERVER_READ, lambda obj: obj["metadata"]["ownerReferences"][0].update(controller=False)),
            (TRUST_SERVER_READ, lambda obj: obj["metadata"]["ownerReferences"][0].update(name="trust-elsewhere")),
            (TRUST_SERVER_READ, lambda obj: obj.update(binaryData={"unexpected": "eA=="})),
            (TRUST_SERVER_READ, lambda obj: obj["data"].update(other="not a second CA")),
            (TRUST_SOURCE_READ, lambda obj: obj["data"].update({"openbao-server.ca.crt": "other"})),
            (next(key for key in documents if key[0] == "namespace"), lambda obj: obj["status"].update(phase="Terminating")),
            (next(key for key in documents if key[0] == "deployment"),
             lambda obj: obj["spec"]["template"]["spec"].update(serviceAccountName="foreign")),
        ):
            changed = deepcopy(documents)
            alter(changed[key])
            with self.subTest(read=key), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.expected_managed_https_certificates(lambda *args: changed[args], [target])
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "duplicate"):
            acceptance.expected_managed_https_certificates(lambda *args: documents[args], [target, target])

    def test_bundle_requires_canonical_pem_even_when_the_declared_hashes_match(self):
        namespace, name, key = "prt-openbao", "trust-openbao-server", "openbao-server.ca.crt"
        canonical = trust.pem("issuer" * 25)
        for candidate in (canonical, canonical + "\n", canonical.replace("\n", "\r\n"), " " + canonical,
                          canonical.replace("\n", "", 1), trust.pem("ca").replace("Y2E=", "Y2F=")):
            documents = {}
            source = trust.install(documents, "00000000-0000-4000-8000-000000000003", {key: candidate})
            target = documents[trust.TARGETS + name]
            with self.subTest(pem=repr(candidate)):
                if candidate == canonical:
                    self.assertEqual(acceptance.verified_bundle_ca(source, target, namespace, name, key), canonical)
                else:
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, "expected canonical CA certificates"):
                        acceptance.verified_bundle_ca(source, target, namespace, name, key)

    def test_permutations_and_guessed_names_do_not_authenticate_a_component(self):
        leaves = [item for item in self.items if item["kind"] == "Certificate" and
                  item["metadata"]["namespace"] == "prt-iori" and "client auth" in item["spec"]["usages"]]
        left, right = leaves[0], leaves[1]
        for key in ("issuerRef", "secretName"):
            a, b = left["spec"], right["spec"]
            a[key], b[key] = b[key], a[key]
            with self.subTest(key=key), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(self.items)
            a[key], b[key] = b[key], a[key]
        left["metadata"]["name"] = left["spec"]["secretName"] = "tls-1-client"
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_installed_certificates(self.items)

    def test_replication_identity_is_bound_to_its_cluster_and_output(self):
        for namespace, certificate, secret, cn, foreign in (
            ("prt-iori", "tls-iori-postgres-replication-client", "tls-iori-postgres-replication-client",
             "iori-postgres-replication", "kaname-postgres-replication"),
            ("prt-kaname", "tls-kaname-to-postgres-replication-client", "tls-kaname-postgres-replication",
             "kaname-postgres-replication", "iori-postgres-replication"),
        ):
            obj, = [item for item in self.items if item["kind"] == "Certificate" and
                    item["metadata"]["namespace"] == namespace and item["metadata"]["name"] == certificate]
            spec = obj["spec"]
            self.assertEqual((spec["commonName"], spec["secretName"]), (cn, secret))
            for other in ("streaming_replica", foreign):
                with self.subTest(namespace=namespace, cn=other), patch.dict(spec, commonName=other):
                    with self.assertRaises(acceptance.AcceptanceFailure):
                        acceptance.verify_installed_certificates(self.items)

    def test_every_certificate_keeps_its_identity_and_signing_path(self):
        acceptance.verify_installed_certificates(self.items[::-1])
        for key, bad in (("uris", ["spiffe://example.invalid/other"]), ("dnsNames", ["different.invalid"]),
                         ("commonName", "other"), ("ipAddresses", ["192.0.2.1"])):
            leaf = self.items[1]
            with self.subTest(key=key), patch.dict(leaf["spec"], {key: bad}), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(self.items)
        self.items[0]["spec"]["vault"]["path"] = "pki-other/sign/other"
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_installed_certificates(self.items)

    def test_victoria_requires_the_serving_certificate_and_the_operator_secret(self):
        leaf, = (obj for obj in self.items if obj["kind"] == "Certificate" and
                 obj["metadata"]["namespace"] == "prt-observability" and
                 obj["metadata"]["name"] == "tls-victoria-operator-webhook-server")
        leaf["metadata"]["name"] = leaf["spec"]["secretName"]
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_installed_certificates(self.items)
        leaf["metadata"]["name"] = "tls-victoria-operator-webhook-server"
        leaf["spec"]["secretName"] = leaf["metadata"]["name"]
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_installed_certificates(self.items)

    def test_webhook_identity_cannot_extend_the_platform_pki(self):
        for patch in ({"dnsNames": ["other.svc"]}, {"uris": ["spiffe://elsewhere"]}, {"isCA": True},
                      {"secretName": "tls-kaname-server"}, {"issuerRef": {"name": "other"}},
                      {"privateKey": {"rotationPolicy": "Never"}}, {"usages": ["client auth"]}):
            altered = deepcopy(self.items)
            altered[-1]["spec"].update(patch)
            with self.subTest(patch=patch), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(altered)
        for bad in (self.items[:-1], self.items + self.items[-2:], self.items[2:]):
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(bad)

    def test_inventory_and_current_readiness(self):
        acceptance.verify_installed_certificates(self.items)
        for bad in (self.items[:-2], self.items + self.items[:2]):
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(bad)
        for field, bad in (("status", "False"), ("observedGeneration", 1)):
            condition = self.items[0]["status"]["conditions"][0]
            old, condition[field] = condition[field], bad
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(self.items)
            condition[field] = old

    def test_role_issuer_and_output_must_agree(self):
        spec = self.items[1]["spec"]
        for field, bad in (("usages", ["server auth"]), ("issuerRef", {"name": "bao-1"}), ("secretName", "tls-1-client")):
            old, spec[field] = spec[field], bad
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(self.items)
            spec[field] = old


class APIMigrationIsolationTest(unittest.TestCase):
    def test_migration_has_only_sql_material_and_no_cluster_preflight(self):
        projection = {"defaultMode": 0o440, "sources": [
            {"configMap": {"name": "iori-api-postgres-connections", "items": [{"key": "dsn", "path": "dsn"}]}},
            {"configMap": {"name": "trust-iori-postgres-anchor", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"secret": {"name": "tls-iori-migrator-to-postgres-client", "items": [
                {"key": "tls.crt", "path": "postgres-client.crt"}, {"key": "tls.key", "path": "postgres-client.key"}]}},
        ]}
        migration = {"name": "iori-migrate", "image": "api",
                     "args": ["migrate", "--dsn-file", "/var/run/iori/migrate/dsn", "--ca-file", "/var/run/iori/migrate/ca.crt"],
                     "volumeMounts": [{"name": "migration-material", "mountPath": "/var/run/iori/migrate", "readOnly": True}]}
        probe_projection = {"defaultMode": 0o440, "sources": [
            {"serviceAccountToken": {"audience": "iori://kind/iori-database-data-probe",
                                     "path": "data-probe-token", "expirationSeconds": 600}},
            {"serviceAccountToken": {"audience": "iori://kind/iori-database-binding-probe",
                                     "path": "binding-probe-token", "expirationSeconds": 600}},
            {"configMap": {"name": "trust-openbao-root", "items": [{"key": "ca.crt", "path": "openbao-root.crt"}]}},
            {"configMap": {"name": "trust-openbao-server", "items": [{"key": "ca.crt", "path": "openbao-serving-ca.crt"}]}},
            {"configMap": {"name": "trust-d5-binding-client", "items": [{"key": "ca.crt", "path": "openbao-data-client-ca.crt"}]}},
            {"configMap": {"name": "iori-d5-lease-key", "items": [{"key": "ed25519", "path": "lease-public.ed25519"}]}},
        ]}
        proof_projection = {"defaultMode": 0o440, "sources": [
            {"configMap": {"name": "iori-controller-vault-projection-proof-material-0123456789abcdef",
                           "items": [{"key": "config.json", "path": "config.json"}]}},
            *({"serviceAccountToken": {"audience": f"vault://prt-iori/iori-projection-proof-{purpose}",
                                       "path": f"{purpose}.jwt", "expirationSeconds": 600}}
              for purpose in ("metadata", "profile")),
            *({"configMap": {"name": name, "items": [{"key": "ca.crt", "path": path}]}}
              for name, path in (("trust-openbao-server", "openbao-ca.crt"),
                                 ("trust-kaname-server", "kaname-jwks-ca.crt"))),
        ]}
        pod = {"metadata": {"uid": "one"}, "spec": {
            "serviceAccountName": "iori-api", "automountServiceAccountToken": False,
            "containers": [
                {"name": "iori-api", "image": "api", "volumeMounts": [
                    {"name": "infrastructure-control", "mountPath": "/run/iori/control"}]},
                {"name": "iori-infrastructure-controller", "image": "api",
                 "args": ["infrastructure-controller", "--config", "/var/run/iori/control-input/config.json"],
                 "env": [
                     {"name": "IORI_CONTROLLER_POD_NAME", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.name"}}},
                     {"name": "IORI_CONTROLLER_POD_UID", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.uid"}}}],
                 "volumeMounts": [
                     {"name": "infrastructure-control", "mountPath": "/run/iori/control", "readOnly": True},
                     {"name": "infrastructure-control-input", "mountPath": "/var/run/iori/control-input", "readOnly": True},
                     {"name": "vault-projection-proof", "mountPath": "/run/iori/vault-projection-proof", "readOnly": True},
                     {"name": "openbao-readback", "mountPath": "/run/iori/openbao-readback", "readOnly": True},
                     {"name": "cnpg-writer-fence", "mountPath": "/var/run/iori/cnpg-writer-fence", "readOnly": True}]}],
            "initContainers": [{"name": "openbao-agent"}, migration],
            "volumes": [{"name": "migration-material", "projected": projection},
                        {"name": "cnpg-writer-fence", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}},
                        {"name": "vault-projection-proof", "projected": proof_projection},
                        {"name": "openbao-readback", "configMap": {
                            "name": "openbao-iori-projection-profile", "defaultMode": 0o440, "optional": True,
                            "items": [{"key": "profile.json", "path": "profile.json"}]}},
                        {"name": "infrastructure-control-input", "projected": probe_projection}]},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                       "initContainerStatuses": [{"name": "iori-migrate", "state": {"terminated": {"exitCode": 0}}}]}}
        def read(*args):
            self.assertEqual(args, ("-n", "prt-iori", "get", "pods", "-l", acceptance.IORI_API_LABELS))
            return {"items": [pod, other]}
        other = deepcopy(pod)
        other["metadata"]["uid"] = "two"
        acceptance.verify_api_migrations(read)

        def reject(fault):
            nonlocal other
            other = deepcopy(pod)
            other["metadata"]["uid"] = "two"
            fault(other["spec"])
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_api_migrations(read)

        for fault in (
            lambda s: s["containers"][0]["volumeMounts"].append({"name": "cnpg-writer-fence"}),
            lambda s: s["containers"][0]["volumeMounts"].append({"name": "infrastructure-control-input"}),
            lambda s: s["containers"][0]["volumeMounts"].append({"name": "vault-projection-proof"}),
            lambda s: s["initContainers"][0].update(volumeMounts=[{"name": "infrastructure-control-input"}]),
            lambda s: s["initContainers"][0].update(volumeMounts=[{"name": "openbao-readback"}]),
            lambda s: s["containers"][1]["volumeMounts"].append({"name": "migration-material"}),
            lambda s: s["containers"][1]["env"].pop(),
            lambda s: s["volumes"][-1]["projected"]["sources"].pop(),
            lambda s: s.update(shareProcessNamespace=True),
            lambda s: s["containers"].pop(),
            lambda s: s["initContainers"][-1]["args"].append("--require-wal"),
            lambda s: s["initContainers"].insert(0, {"name": "wait-database-clients"}),
            lambda s: s["initContainers"][-1].update(envFrom=[{"secretRef": {"name": "foreign"}}]),
            lambda s: s["initContainers"][-1]["volumeMounts"].append({"name": "kube-api"}),
            lambda s: s["volumes"][0]["projected"]["sources"].append({"serviceAccountToken": {"path": "token"}}),
            lambda s: s["volumes"][2]["projected"]["sources"].pop(1),
            lambda s: s["volumes"][2]["projected"]["sources"][1]["serviceAccountToken"].update(
                audience="vault://prt-iori/iori-projection-reconcile-metadata"),
            lambda s: s["volumes"][2]["projected"]["sources"][1]["serviceAccountToken"].update(expirationSeconds=3600),
            lambda s: s["volumes"][2]["projected"]["sources"][2]["serviceAccountToken"].update(path="metadata.jwt"),
            lambda s: s["volumes"][2]["projected"]["sources"].append({"configMap": {"name": "foreign", "items": [
                {"key": "foreign", "path": "profile.jwt"}]}}),
            lambda s: s["volumes"][3]["configMap"].update(optional=False),
            lambda s: s["volumes"][3]["configMap"].update(name="openbao-iori-projection-cert-profile"),
            lambda s: s.update(serviceAccountName="iori-proxy"),
            lambda s: s["volumes"].append({"name": "database-clients"}),
            lambda s: s.update(automountServiceAccountToken=True),
        ):
            reject(fault)
        for index, purpose in enumerate(("data", "binding")):
            with self.subTest(probe=purpose):
                reject(lambda s: s["volumes"][-1]["projected"]["sources"].pop(index))
                reject(lambda s: s["volumes"][-1]["projected"]["sources"][index]["serviceAccountToken"]
                       .update(expirationSeconds=3600))
                reject(lambda s: s["volumes"][1]["projected"]["sources"].append(
                    deepcopy(probe_projection["sources"][index])))

    def test_proxy_cannot_project_database_probes(self):
        sources = [{"serviceAccountToken": {"path": "kube-token", "expirationSeconds": 600}}]
        pod = {"spec": {"volumes": [metrics_volume(), {"name": "openbao-database-workload", "projected": {"sources": sources}}],
                        "containers": [{"name": "iori-proxy", "volumeMounts": [metrics_mount()]}]}}
        read = Mock(return_value={"items": [pod]})
        acceptance.verify_proxy_database_probe_isolation(read)
        read.assert_called_once_with("-n", "prt-iori", "get", "pods", "-l",
                                     "app.kubernetes.io/name=iori-proxy,app.kubernetes.io/instance=iori-proxy")
        for volume in ({"name": "openbao-readback"}, {"name": "other", "projected": {"sources": [
            {"secret": {"name": "tls-iori-infrastructure-controller-to-openbao-metadata-client"}},
        ]}}, {"name": "other", "projected": {"sources": [
            {"serviceAccountToken": {"audience": "vault://prt-iori/iori-projection-proof-metadata", "path": "renamed.jwt"}},
        ]}}, {"name": "other", "configMap": {"name": "openbao-iori-projection-profile"}}):
            pod["spec"]["volumes"].append(volume)
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "OpenBao proof materials"):
                acceptance.verify_proxy_database_probe_isolation(read)
            pod["spec"]["volumes"].pop()
        for purpose in ("data", "binding"):
            for token in ({"audience": f"iori://kind/iori-database-{purpose}-probe", "path": "renamed-token"},
                          {"audience": "iori://kind/unrelated", "path": f"{purpose}-probe-token"}):
                with self.subTest(token=token), self.assertRaises(acceptance.AcceptanceFailure):
                    sources.append({"serviceAccountToken": token})
                    acceptance.verify_proxy_database_probe_isolation(read)
                sources.pop()


class OpenBaoProjectionAccessTest(unittest.TestCase):
    def test_requires_exact_immutable_v3_profile_and_retires_old_maps(self):
        workloads = {}
        for mode, account in (("proof", "iori-api"), ("reconcile", "iori-vault-projection-reconcile")):
            workloads[mode] = {}
            for field, purpose in (("metadata", "metadata"), ("profileRead", "profile")):
                name = f"iori-projection-{mode}-{purpose}"
                workloads[mode][field] = {"role": name, "policy": name, "audience": f"vault://prt-iori/{name}",
                                           "namespace": "prt-iori", "serviceAccount": account}
        profile = {"version": 3, "authMount": "k8s-kind", "installationId": "iori-mvp", "serverSpkiSha256": "a" * 64,
                   "profileDigest": "sha256:" + "b" * 64, "subjects": {}, "jwtMountAccessor": "auth_jwt_00ff0011",
                   "jwtWorkloadMountAccessor": "auth_jwt_22ee3344", "workloads": workloads,
                   "humanTokenPolicies": {"installationId": "iori-mvp", "clientId": "oic-" + "1" * 17}}
        published = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"namespace": "prt-iori",
                     "name": "openbao-iori-projection-profile", "uid": "923cb73b-6ea7-4c52-8bb8-cbab30527f37",
                     "resourceVersion": "14", "labels": {"app.kubernetes.io/managed-by": "Helm",
                                                         "iori.pro-robotech.io/installation-id": "iori-mvp"},
                     "annotations": {"meta.helm.sh/release-name": "iori", "meta.helm.sh/release-namespace": "prt-iori"}},
                     "immutable": True, "data": {"profile.json": json.dumps(profile)}}
        read = Mock(return_value={"items": [published]})
        acceptance.verify_openbao_projection_profile(read)
        read.assert_called_once_with("-n", "prt-iori", "get", "configmaps", "openbao-iori-projection-profile",
                                     "openbao-iori-projection-cert-profile", "iori-projection-public", "--ignore-not-found=true")
        for reject in (
            lambda p: p.update(version=2), lambda p: p.update(authMount="iori-projection-cert"),
            lambda p: p["workloads"]["proof"]["metadata"].update(serviceAccount="iori-proxy"),
            lambda p: p["workloads"]["reconcile"]["profileRead"].update(audience=workloads["proof"]["profileRead"]["audience"]),
            lambda p: p["workloads"]["proof"]["profileRead"].update(policy="default"),
            lambda p: p["workloads"]["proof"]["metadata"].update(entityId="old-certificate"),
            lambda p: p.update(jwtWorkloadMountAccessor=p["jwtMountAccessor"]),
            lambda p: p["subjects"].update(alice="user"),
        ):
            modified = deepcopy(profile)
            reject(modified)
            obj = deepcopy(published)
            obj["data"]["profile.json"] = json.dumps(modified)
            read.return_value = {"items": [obj]}
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "v3 role bindings"):
                acceptance.verify_openbao_projection_profile(read)
        read.return_value = {"items": [dict(published, immutable=False)]}
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "immutable"):
            acceptance.verify_openbao_projection_profile(read)
        for name in ("openbao-iori-projection-cert-profile", "iori-projection-public"):
            read.return_value = {"items": [published, {"metadata": {"name": name}}]}
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "retired ConfigMaps"):
                acceptance.verify_openbao_projection_profile(read)

    def test_only_reconciler_uses_its_distinct_role_pair_and_material(self):
        mount = "/run/iori/vault-projection-reconcile"
        materials = [
            {"serviceAccountToken": {"audience": f"vault://prt-iori/iori-projection-reconcile-{purpose}",
                                     "path": f"{purpose}.jwt", "expirationSeconds": 600}}
            for purpose in ("metadata", "profile")
        ] + [
            {"configMap": {"name": "iori-vault-projection-reconcile-material-0123456789abcdef",
                           "items": [{"key": "config.json", "path": "config.json"}]}},
            {"configMap": {"name": "trust-openbao-server", "items": [{"key": "ca.crt", "path": "openbao-ca.crt"}]}},
            {"configMap": {"name": "trust-kaname-server", "items": [{"key": "ca.crt", "path": "kaname-jwks-ca.crt"}]}},
        ]
        labels = {"app.kubernetes.io/name": "iori-acl-controller", "app.kubernetes.io/instance": "iori-acl-controller",
                  "app.kubernetes.io/component": "vault-projection-reconcile"}
        reconcile = {"metadata": {"labels": labels}, "spec": {
            "serviceAccountName": "iori-vault-projection-reconcile", "automountServiceAccountToken": False,
            "containers": [{"name": "iori-vault-projection-owner", "args": ["--mode", "reconcile", "--config", mount + "/config.json"],
                            "volumeMounts": [{"name": "material", "mountPath": mount, "readOnly": True},
                                             {"name": "openbao-readback", "mountPath": "/run/iori/openbao-readback", "readOnly": True}]}],
            "volumes": [{"name": "material", "projected": {"defaultMode": 0o440, "sources": materials}},
                        {"name": "openbao-readback", "configMap": {"name": "openbao-iori-projection-profile", "optional": False,
                         "defaultMode": 0o440, "items": [{"key": "profile.json", "path": "profile.json"}]}}],
        }}
        # An independent readback controller consumes the same public profile.
        reader = {"metadata": {}, "spec": {"volumes": [{"name": "status-input", "projected": {"sources": [
            {"configMap": {"name": "openbao-iori-projection-profile", "optional": True,
                           "items": [{"key": "profile.json", "path": "openbao-profile.json"}]}},
        ]}}]}}
        read = Mock(return_value={"items": [reader, reconcile]})
        acceptance.verify_projection_reconcile_isolation(read)
        for reject in (
            lambda s: s.update(serviceAccountName="iori-api"),
            lambda s: s.update(automountServiceAccountToken=True),
            lambda s: s.update(initContainers=[{"name": "different", "volumeMounts": [{"name": "material"}]}]),
            lambda s: s["containers"].append({"name": "foreign", "volumeMounts": [{"name": "material"}]}),
            lambda s: s["containers"][0]["volumeMounts"][0].update(readOnly=False),
            lambda s: s["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"].update(
                audience="vault://prt-iori/iori-projection-proof-metadata"),
            lambda s: s["volumes"][0]["projected"]["sources"].append(
                {"configMap": {"name": "shadow", "items": [{"key": "foreign", "path": "profile.jwt"}]}}),
            lambda s: s["volumes"][0]["projected"]["sources"].append(
                {"configMap": {"name": "shadow", "items": [{"key": "foreign", "path": "openbao-ca.crt"}]}}),
            lambda s: s["volumes"][0]["projected"]["sources"].append({"secret": {"name": "implicit-all-keys"}}),
            lambda s: s["volumes"][0]["projected"]["sources"].append(
                {"secret": {"name": "tls-iori-acl-controller-to-postgres-client"}}),
            lambda s: s["volumes"][1]["configMap"].update(optional=True),
        ):
            wrong = deepcopy(reconcile)
            reject(wrong["spec"])
            read.return_value = {"items": [reader, wrong]}
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_projection_reconcile_isolation(read)
        stranger = deepcopy(reader)
        stranger["spec"]["volumes"][0]["projected"]["sources"].append(materials[0])
        read.return_value = {"items": [reconcile, stranger]}
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected Pod"):
            acceptance.verify_projection_reconcile_isolation(read)


def metrics_mount():
    return {"name": "metrics-registry", "mountPath": "/etc/iori/observations", "readOnly": True}


def metrics_volume():
    return {"name": "metrics-registry", "configMap": {
        "name": "iori-metrics-registry", "defaultMode": 0o440,
        "items": [{"key": "registry.json", "path": "registry.json"}],
    }}


class MetricsProjectionTest(unittest.TestCase):
    source_uid = "10000000-0000-4000-8000-000000000001"
    mirror_uid = "10000000-0000-4000-8000-000000000002"

    def setUp(self):
        routes = {"live": {"account_id": "a", "application_id": "app", "project_id": "p"}}
        retired = {"old": {"account_id": "b", "application_id": "app", "project_id": "q"}}
        self.primary = {
            "version": 1, "routes": routes, "revoked": retired,
            "metric_routes": {"live": {"checked_at": 17}}, "metric_revoked": {"old": 42},
            "tenants": {"a/app": {"account_number": 1, "project_number": 2, "project_id": "p"},
                        "b/app": {"account_number": 3, "project_number": 4, "project_id": "q"}},
        }
        self.replica = deepcopy(self.primary)
        self.replica["metric_projection"] = {"source_uid": self.source_uid, "destination_uid": self.mirror_uid}
        self.primary.update(metric_destination_uid=self.mirror_uid, workloads={"pod": {}}, database_logs={"database": {}})
        self.primary["tenants"]["c/other"] = {"account_number": 5, "project_number": 6, "project_id": "r"}

    def read(self, *args):
        ns = args[1]
        if ns == "prt-observability":
            uid, release, name, document = self.source_uid, "iori-observability", "iori-observation-registry", self.primary
        else:
            self.assertEqual(ns, "prt-iori")
            uid, release, name, document = self.mirror_uid, "iori", "iori-metrics-registry", self.replica
        self.assertEqual(args, ("-n", ns, "get", "configmap", name))
        return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {
            "name": name, "namespace": ns, "uid": uid, "resourceVersion": "19",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": ns,
                            "helm.sh/resource-policy": "keep"},
        }, "data": {"registry.json": json.dumps(document)}}

    def test_requires_matching_owner_retires_and_route_only_tenants(self):
        acceptance.verify_metrics_projection(self.read, timeout=0)
        for mutate in (
            lambda: self.replica.update(workloads={}),
            lambda: self.replica.update(database_logs={"db": {}}),
            lambda: self.replica["tenants"].update(self.primary["tenants"]),
            lambda: self.replica["tenants"].pop("b/app"),
            lambda: self.replica["metric_routes"]["live"].update(checked_at=16),
            lambda: self.replica["metric_revoked"].clear(),
            lambda: self.replica["metric_projection"].update(source_uid=self.mirror_uid),
            lambda: self.primary.update(metric_destination_uid=self.source_uid),
            lambda: self.primary.pop("metric_destination_uid"),
            lambda: self.replica.pop("metric_projection"),
        ):
            self.setUp()
            mutate()
            with self.subTest(fault=mutate), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_metrics_projection(self.read, timeout=0)

    def test_web_requires_current_observation_for_the_same_route_uid_and_revision(self):
        digest = "a" * 64
        route = {"account_id": "a", "application_id": "app", "project_id": "p", "route_uid": self.source_uid,
                 "revision": {"revision": 3}}
        stamp = {"checked_at": 500_000, "observed_at": 500_001, "binding": deepcopy(route)}
        self.replica.update(routes={digest: route}, metric_routes={digest: stamp})
        binding = (digest, {"route_uid": self.source_uid}, "3")
        with patch.object(acceptance.time, "time_ns", return_value=519_000_000_000):
            self.assertTrue(acceptance.current_metrics_binding(self.replica, binding))
            for other in ((digest, {"route_uid": self.mirror_uid}, "3"), (digest, {}, "2"), ("b" * 64, {}, "3")):
                self.assertFalse(acceptance.current_metrics_binding(self.replica, other))
            for change in ({"metric_revoked": {digest: 515_000}}, {"revoked": {digest: route}},
                           {"metric_routes": {}}, {"metric_routes": {digest: dict(stamp, binding={})}}):
                self.assertFalse(acceptance.current_metrics_binding(self.replica | change, binding))
        for now in (500_000, 620_000):
            with patch.object(acceptance.time, "time_ns", return_value=now * 1_000_000):
                self.assertFalse(acceptance.current_metrics_binding(self.replica, binding))

    def test_web_pins_scope_from_installed_gateway_route_and_application(self):
        address = dict(zip(acceptance.ADDRESS_KEYS, ("a", "p", "app", "env")))
        spec = {"namespace": "a", "name": "test-route", "generation": 7}
        namespace_uid = "10000000-0000-4000-8000-000000000003"
        deployment_uid = "10000000-0000-4000-8000-000000000004"
        route = dict(spec, uid=self.source_uid, annotations={
            acceptance.MANAGED_HTTPS_NAMESPACE_UID: namespace_uid,
            acceptance.MANAGED_ACCESS_BINDING: "d" * 64,
        }, ownerReferences=[{"apiVersion": "apps/v1", "kind": "Deployment", "uid": deployment_uid, "name": "env"}])
        gateway = dict(spec, uid=self.mirror_uid, generation=9)
        runner = acceptance.Acceptance()
        runner.read_kube = Mock(side_effect=[
            {"apiVersion": acceptance.MANAGED_HTTPS_GATEWAY_VERSION, "kind": k, "metadata": m}
            for k, m in (("HTTPRoute", route), ("Gateway", gateway))])
        with patch.object(acceptance, "verify_metrics_projection") as verify:
            runner.verify_web_metrics_binding(address, "test-route", "3")
        self.assertEqual(runner.read_kube.call_count, 2)
        verify.assert_called_once_with(runner.read_kube, binding=("d" * 64, {
            "installation_id": "iori-mvp", "cluster_id": "iori-kind", "account_id": "a", "project_id": "p",
            "application_id": "app", "environment_id": "env", "component_id": "app",
            "namespace_uid": namespace_uid, "deployment_uid": deployment_uid,
            "route_namespace": "a", "route_name": "test-route", "route_uid": self.source_uid, "route_generation": 7,
            "gateway_namespace": "a", "gateway_name": "test-route", "gateway_uid": self.mirror_uid, "gateway_generation": 9,
        }, "3"))

    def test_unpublished_seed_must_converge_without_identity_change(self):
        for changed in (False, True):
            self.setUp()
            ready = self.replica
            self.replica = {"version": 1, "routes": {}, "tenants": {}, "revoked": {}}
            def publish(_):
                self.replica = ready
                if changed:
                    self.mirror_uid = "10000000-0000-4000-8000-000000000099"
                    self.primary["metric_destination_uid"] = self.mirror_uid
                    self.replica["metric_projection"]["destination_uid"] = self.mirror_uid
            with patch.object(acceptance.time, "sleep", side_effect=publish) as sleep:
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "identity changed") if changed else nullcontext():
                    acceptance.verify_metrics_projection(self.read)
                sleep.assert_called_once()

    def test_publications_must_be_owned_mutable_and_unambiguous(self):
        for mutate in (
            lambda obj: obj.update(immutable=True),
            lambda obj: obj["metadata"]["annotations"].update({"meta.helm.sh/release-name": "foreign"}),
            lambda obj: obj["metadata"]["annotations"].pop("helm.sh/resource-policy"),
            lambda obj: obj["data"].update({"registry.json": '{"version":1,"version":1}'}),
        ):
            def read(*args):
                obj = self.read(*args)
                mutate(obj)
                return obj
            with self.subTest(fault=mutate), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_metrics_projection(read, timeout=0)

    def test_rejects_subpath_aliases_and_nonreader_mounts(self):
        spec = {"volumes": [metrics_volume()], "containers": [{"name": "iori-proxy", "volumeMounts": [metrics_mount()]}]}
        acceptance.verify_metrics_reader(spec, "iori-proxy")
        for mutate in (
            lambda obj: obj["containers"][0]["volumeMounts"][0].update(subPath="registry.json"),
            lambda obj: obj["containers"][0]["volumeMounts"][0].update(readOnly=False),
            lambda obj: obj.update(initContainers=[{"name": "agent", "volumeMounts": [metrics_mount()]}]),
            lambda obj: obj["volumes"][0]["configMap"].update(optional=True),
            lambda obj: obj["volumes"].append({"name": "other", "projected": {"sources": [
                {"configMap": {"name": "iori-metrics-registry"}}]}}),
        ):
            altered = deepcopy(spec)
            mutate(altered)
            with self.subTest(fault=mutate), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_metrics_reader(altered, "iori-proxy")


class PublicGatewayTest(unittest.TestCase):
    group = "gateway.networking.k8s.io"
    version = group + "/v1"
    controller = "gateway.envoyproxy.io/prt-envoy"

    def setUp(self):
        self.documents = {}
        self.add_pods()
        self.add_receipts()
        self.add_routes()
        self.runner = SimpleNamespace(read_kube=Mock(side_effect=lambda *args: self.documents[args]))

    def resource(self, kind, name, namespace, release, uid, spec=None, version="v1"):
        obj = {"kind": kind, "apiVersion": version, "metadata": {
            "name": name, "namespace": namespace, "generation": 2, "uid": f"00000000-0000-4000-8000-{uid:012}",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace},
        }}
        if spec is not None:
            obj["spec"] = spec
        return obj

    def add_pods(self):
        labels = {"app.kubernetes.io/name": "iori-gateway", "app.kubernetes.io/instance": "iori-gateway"}
        sts = self.resource("StatefulSet", "iori-gateway", "prt-iori", "iori", 1, {
            "replicas": 2, "serviceName": "iori-gateway", "podManagementPolicy": "OrderedReady",
            "selector": {"matchLabels": labels},
        }, "apps/v1")
        sts["status"] = {"replicas": 2, "readyReplicas": 2, "currentReplicas": 2, "updatedReplicas": 2,
                         "observedGeneration": 2, "currentRevision": "gateway-2", "updateRevision": "gateway-2"}
        self.documents["get", "statefulset.apps", "iori-gateway", "-n", "prt-iori"] = self.sts = sts
        sa = self.resource("ServiceAccount", "kacho-iori-gateway", "prt-iori", "iori", 2)
        sa["automountServiceAccountToken"] = False
        self.documents["get", "serviceaccount", "kacho-iori-gateway", "-n", "prt-iori"] = sa

        def mount(name, path, read_only=False):
            return {"name": name, "mountPath": path, "readOnly": read_only}

        def source(kind, name, **items):
            return {kind: {"name": name, "items": [{"key": key, "path": path} for key, path in items.items()]}}

        pods = []
        for replica in range(2):
            pod = self.resource("Pod", f"iori-gateway-{replica}", "prt-iori", "iori", replica + 3, {
                "serviceAccountName": "kacho-iori-gateway", "automountServiceAccountToken": False,
                "containers": [{"name": "iori-gateway", "args": ["public-gateway"],
                                "env": [
                                    {"name": "IORI_GATEWAY_READER_ID", "value": "svadb6b252c4ed0dc58f"},
                                    {"name": "IORI_GATEWAY_CONTROLLER_ID", "value": "svaf64f2e840c05dbaf8"},
                                ],
                                "volumeMounts": [mount("gateway", "/var/run/iori/gateway", True), metrics_mount()]}],
                "volumes": [{"name": "gateway", "projected": {"sources": [
                    source("configMap", "trust-backend-servers", **{"ca.crt": "backend-ca.crt"}),
                    source("configMap", "trust-kaname-server", **{"ca.crt": "kaname-ca.crt"}),
                    source("configMap", "trust-kaname-internal", **{"ca.crt": "iam-ca.crt"}),
                    source("configMap", "trust-kaname-login-edge", **{"ca.crt": "login-ca.crt"}),
                    source("secret", "tls-iori-gateway-server", **{"tls.crt": "server.crt", "tls.key": "server.key"}),
                    source("secret", "tls-iori-gateway-to-kaname-client", **{"tls.crt": "iam.crt", "tls.key": "iam.key"}),
                    source("secret", "tls-iori-gateway-to-kaname-login-client", **{"tls.crt": "login.crt", "tls.key": "login.key"}),
                    source("configMap", "iori-api-oauth-primary-receipt", **{"client-id": "primary.id"}),
                    source("configMap", "iori-api-oauth-registration-receipt", **{"client-id": "registration.id"}),
                ]}}, metrics_volume()],
            })
            pod["metadata"]["labels"].update(labels, **{"controller-revision-hash": "gateway-2"})
            pod["metadata"]["ownerReferences"] = [
                {"kind": "StatefulSet", "apiVersion": "apps/v1", "name": "iori-gateway", "uid": sts["metadata"]["uid"], "controller": True}
            ]
            pod["status"] = {"phase": "Running", "conditions": [{"type": kind, "status": "True"} for kind in ("Ready", "Initialized")],
                             "containerStatuses": [{"name": "iori-gateway", "state": {"running": {}}, "ready": True}]}
            pods.append(pod)
        selector = "app.kubernetes.io/name=iori-gateway,app.kubernetes.io/instance=iori-gateway"
        self.documents["get", "pods", "-n", "prt-iori", "-l", selector] = {"items": pods}
        self.pods = pods

    def add_receipts(self):
        self.receipts, self.jobs = {}, {}
        for i, (purpose, origin) in enumerate(acceptance.PORTALS, start=1):
            audience = (origin, acceptance.KANAME, "https://openbao.prt-openbao.svc.cluster.local:8200")[i - 1]
            job_name = f"iori-api-oauth-{purpose}"
            self.jobs[purpose] = self.documents["get", "jobs.batch", "-n", "prt-iori",
                                               "--field-selector", f"metadata.name={job_name}"] = {"items": []}
            receipt_name, callback, client_name = f"{job_name}-receipt", f"{origin}/cli/v1/oauth/callback", f"iori-cli-{purpose}"
            receipt = self.resource("ConfigMap", receipt_name, "prt-iori", "iori", 10 + i)
            meta = receipt["metadata"]
            meta["labels"]["iori.pro-robotech.io/installation-id"] = "iori-mvp"
            meta["annotations"].update({
                "helm.sh/resource-policy": "keep",
                "iori.pro-robotech.io/portal-client-name": client_name,
                "iori.pro-robotech.io/kaname-issuer": acceptance.KANAME,
                "iori.pro-robotech.io/kaname-audience": audience,
                "iori.pro-robotech.io/portal-oauth-callback": callback,
                "iori.pro-robotech.io/portal-enrollment-purpose": purpose,
            })
            scope = ["iori.portal-oauth.v2", "iori-mvp", "prt-iori", "iori", receipt_name, meta["uid"],
                     purpose, client_name, acceptance.KANAME, audience, callback]
            receipt.update(immutable=True, data={"attempt": f"{i:032}", "client-id": f"oic-{i:017}", "resource-id": f"ic-{i:017}",
                                                "binding": hashlib.sha256(json.dumps(scope, separators=(",", ":")).encode()).hexdigest()})
            self.receipts[purpose] = self.documents["get", "configmap", receipt_name, "-n", "prt-iori"] = receipt

    def add_routes(self):
        service = self.resource("Service", "iori-gateway", "prt-iori", "iori", 20, {
            "selector": {"app.kubernetes.io/name": "iori-gateway", "app.kubernetes.io/instance": "iori-gateway"},
            "ports": [{"name": "public", "port": 443, "protocol": "TCP", "targetPort": "public"}], "type": "ClusterIP",
        })
        self.documents["get", "service", "iori-gateway", "-n", "prt-iori"] = service
        self.grant = self.resource("ReferenceGrant", "kaname-to-iori-gateway", "prt-iori", "iori", 21, {
            "from": [{"group": self.group, "kind": "HTTPRoute", "namespace": "prt-kaname"}],
            "to": [{"group": "", "kind": "Service", "name": "iori-gateway"}],
        }, self.version)
        self.documents["get", "referencegrants." + self.group, "kaname-to-iori-gateway", "-n", "prt-iori"] = self.grant
        hostname = "iori-gateway.prt-iori.svc.cluster.local"
        self.policy = self.resource("BackendTLSPolicy", "iori-gateway", "prt-iori", "iori", 22, {
            "targetRefs": [{"group": "", "kind": "Service", "name": "iori-gateway", "sectionName": "public"}],
            "validation": {"hostname": hostname, "subjectAltNames": [{"type": "Hostname", "hostname": hostname}],
                           "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "trust-backend-servers"}]},
        }, self.version)
        self.documents["get", "backendtlspolicies." + self.group, "iori-gateway", "-n", "prt-iori"] = self.policy
        self.policy["status"] = {"ancestors": []}
        self.routes = {}
        for i, (namespace, name, listener, host, path) in enumerate((
            ("prt-iori", "iori-api", "iori-api", "iori-api.prt-iori.svc.cluster.local", "/"),
            ("prt-iori", "iori-registration-login", "iori-registration-login", "iori-registration-login.prt-iori.svc.cluster.local", "/cli/v1"),
            ("prt-iori", "iori-vault-login", "iori-vault-login", "iori-vault-portal.prt-iori.svc.cluster.local", "/cli/v1"),
            ("prt-kaname", "kaname-auth-edge", "kaname-auth", "kaname.prt-kaname.svc.cluster.local", "/iam/v1/token"),
        ), start=23):
            parent = {"name": "public-gw", "namespace": "prt-envoy", "sectionName": listener}
            conditions = [{"type": condition, "status": "True", "observedGeneration": 2} for condition in ("Accepted", "ResolvedRefs")]
            backend = {"group": "", "kind": "Service", "name": "iori-gateway", "port": 443}
            dynamic = {"matches": [{"path": {"type": "PathPrefix", "value": path}}], "backendRefs": [backend]}
            rules = [dynamic]
            if namespace == "prt-kaname":
                backend["namespace"] = "prt-iori"
                for filter_name, paths in (("form", ("/login", "/registration", "/verification")), ("script", ("/kaname-auth.js",))):
                    rules.append({"matches": [{"method": "GET", "path": {"type": "Exact", "value": path}} for path in paths],
                                  "filters": [{"type": "ExtensionRef", "extensionRef": {
                                      "group": "gateway.envoyproxy.io", "kind": "HTTPRouteFilter", "name": "kaname-auth-edge-" + filter_name,
                                  }}]})
            route = self.resource("HTTPRoute", name, namespace, namespace.removeprefix("prt-"), i,
                                  {"parentRefs": [parent], "hostnames": [host], "rules": rules}, self.version)
            route["status"] = {"parents": [{"parentRef": dict(parent), "controllerName": self.controller,
                                            "conditions": deepcopy(conditions)}]}
            self.policy["status"]["ancestors"].append({"ancestorRef": dict(parent), "controllerName": self.controller, "conditions": conditions})
            routes = self.documents.setdefault(("get", "httproutes." + self.group, "-n", namespace), {"items": []})
            routes["items"].append(route)
            self.routes[name] = route

    def test_public_gateway_accepts_public_objects_without_fetching_secrets(self):
        acceptance.verify_public_gateway(self.runner)
        self.assertEqual(len(self.runner.read_kube.mock_calls), len(self.documents))
        self.assertEqual({c.args for c in self.runner.read_kube.mock_calls}, set(self.documents))

    def test_rejects_stale_or_unisolated_runtime_and_any_init(self):
        for fault, expected in (
            (lambda: self.sts["status"].update(readyReplicas=1), "ready replicas"),
            (lambda: self.pods[1]["metadata"]["ownerReferences"][0].update(uid="foreign"), "foreign owner"),
            (lambda: self.pods[1]["status"].update(initContainerStatuses=[{"name": "prepare-gateway"}]), "bootstrap containers"),
            (lambda: self.pods[1]["spec"].update(initContainers=[{"name": "gateway-oauth"}]), "bootstrap containers"),
            (lambda: self.pods[0]["spec"]["volumes"].append({"name": "kube-api"}), "only its runtime volume"),
            (lambda: self.pods[1]["spec"]["volumes"][0]["projected"]["sources"][-1]["configMap"].update(optional=True),
             "mandatory runtime projections"),
            (lambda: self.pods[1]["spec"].update(automountServiceAccountToken=True), "exposes installation credentials"),
            (lambda: self.pods[0]["spec"]["containers"][0]["volumeMounts"].append({"name": "agent-auth"}), "unexpected volume access"),
            (lambda: self.pods[0]["spec"]["volumes"][0]["projected"]["sources"].append({"serviceAccountToken": {}}), "unexpected credentials"),
        ):
            with self.subTest(expected=expected):
                self.setUp()
                fault()
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, expected):
                    acceptance.verify_public_gateway(self.runner)

    def test_gateway_requires_only_installed_public_subject_ids(self):
        def substitute_subjects(env):
            env[0]["value"], env[1]["value"] = env[1]["value"], env[0]["value"]

        for mutate in (
            lambda env: env.clear(),
            lambda env: env.pop(),
            lambda env: env.append(dict(env[0])),
            lambda env: env.append({"name": "OTHER", "value": "untrusted"}),
            lambda env: env[1].update(name=env[0]["name"]),
            lambda env: env[0].update(valueFrom={"secretKeyRef": {"name": "other", "key": "id"}}),
            lambda env: env[1].update(value="sva12345678901234567"),
            substitute_subjects,
        ):
            with self.subTest(mutate=mutate):
                self.setUp()
                mutate(self.pods[1]["spec"]["containers"][0]["env"])
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "grant subjects"):
                    acceptance.verify_public_gateway(self.runner)
        for extra in ({"envFrom": [{"configMapRef": {"name": "other"}}]}, {"command": ["/bin/other"]}):
            with self.subTest(extra=extra):
                self.setUp()
                self.pods[0]["spec"]["containers"][0].update(extra)
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected configuration"):
                    acceptance.verify_public_gateway(self.runner)

    def test_rejects_old_jobs_unsealed_rebound_and_duplicate_receipts(self):
        for fault, expected in (
            (lambda: self.jobs["vault"]["items"].append({"metadata": {"name": "iori-api-oauth-vault"}}), "retired"),
            (lambda: self.receipts["registration"].update(immutable=False), "not sealed for registration"),
            (lambda: self.receipts["registration"]["data"].update(binding=self.receipts["primary"]["data"]["binding"]), "not sealed for registration"),
            (lambda: self.receipts["registration"]["data"].update(**{"client-id": self.receipts["primary"]["data"]["client-id"]}), "not distinct"),
        ):
            with self.subTest(expected=expected):
                self.setUp()
                fault()
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, expected):
                    acceptance.verify_public_gateway(self.runner)

    def test_rejects_direct_backends_broad_grants_and_stale_controller_status(self):
        for fault, expected in (
            (lambda: self.grant["spec"]["to"][0].pop("name"), "unexpected scope"),
            (lambda: self.routes["iori-api"]["spec"]["rules"][0]["backendRefs"][0].update(name="iori-api"), "outside the gateway"),
            (lambda: self.routes["kaname-auth-edge"]["spec"]["rules"][0]["backendRefs"][0].update(namespace="prt-kaname"), "outside the gateway"),
            (lambda: self.routes["kaname-auth-edge"]["spec"]["rules"][1]["filters"][0]["extensionRef"].update(name="rogue"), "unexpected inline response"),
            (lambda: self.routes["iori-api"]["status"]["parents"][0]["conditions"][0].update(observedGeneration=1), "not accepted"),
            (lambda: self.policy["status"]["ancestors"][0]["conditions"][1].update(status="False"), "is not ready"),
        ):
            with self.subTest(expected=expected):
                self.setUp()
                fault()
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, expected):
                    acceptance.verify_public_gateway(self.runner)


class InstalledImagePinsTest(unittest.TestCase):
    registry = "192.0.2.17:5443"
    guide = "docs/deployment/openbao-kind.md"
    manifest_media_type = "application/vnd.oci.image.manifest.v1+json"

    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.package = Path(scratch.name)
        self.assets = {}
        self.expected = {}
        self.release = {
            "artifact": "iori-release-components",
            "platform": {"os": "linux", "architecture": "amd64"},
            "components": {},
        }
        self.table = []
        self.helm = [
            "IORI_BOOTSTRAP_REGISTRY_IP=192.0.2.17",
            "IORI_BOOTSTRAP_REGISTRY=" + self.registry,
            "IORI_BOOTSTRAP_REGISTRY_CA=../../ca.crt",
        ]
        for variable, name in acceptance.KIND_RELEASE_IMAGES.items():
            digest = self.component(name)
            image = self.expect(name, "docker.io/prorobotech/" + name, digest)
            self.table.append(f"| `{variable}` | `iori/{name}@{digest}` |")
            self.helm.append(f"{variable}={image}")
        for variable, name in (("IORI_CARRIER_DIGEST", "iori-launch-init"), ("IORI_NOTES_DIGEST", "iori-notes")):
            digest = self.component(name)
            self.table.append(f"| `{variable}` | `{digest}` |")
            self.helm.append(f"{variable}={digest}")
        for variable, name in (("KANAME_IMAGE", "kaname"), ("IORI_ENVOY_GATEWAY_IMAGE", "iori-envoy-gateway")):
            digest = self.digest(name.encode())
            image = self.expect(name, f"{self.registry}/iori/{name}", digest)
            self.table.append(f"| `{variable}` | `iori/{name}@{digest}` |")
            self.helm.append(f"{variable}={image}")
        self.assets["deploy/kind-mvp/prerequisites/kaname-runtime/native-oci.digest"] = self.digest(b"kaname").encode()

        alpine = self.digest(b"alpine")
        self.expect("alpine", self.registry + "/iori/imports/alpine", alpine)
        self.assets["scripts/build-kind-kaname-oci.py"] = f'ALPINE_MANIFEST_DIGEST = "{alpine}"\n'.encode()
        vector = self.expect("vector", "docker.io/timberio/vector:0.63.0-debian", self.digest(b"vector"))
        self.assets["deploy/observability/templates/vector.yaml"] = f"          image: {vector}\n".encode()
        self.provider_rows = []
        for role, prefix in acceptance.KIND_PROVIDER_IMAGE_SOURCES.items():
            source = prefix + "2-example"
            child = self.digest(role.encode())
            path = self.upstream(role + ".json")
            index = self.write_index(path, child)
            self.expect(role, f"{self.registry}/iori/upstream/{source}", child)
            self.provider_rows.append(f"| `{source}` | {index} | `iori/upstream/{source}@{child}` |")

        self.upstream_rows = []
        for role, (prefix, mode) in acceptance.KIND_UPSTREAM_IMAGE_SOURCES.items():
            source = prefix + "v1.2.3" if prefix.endswith(":") else prefix
            path = self.upstream(role + ".manifest.json")
            raw = json.dumps({"mediaType": self.manifest_media_type, "fixture": role}).encode()
            self.assets[path] = raw
            manifest = self.link(path, self.digest(raw))
            index_path = self.upstream(role + ".index.json")
            index = "—" if mode == "single-manifest" else self.write_index(index_path, self.digest(raw), len(raw))
            published = path
            if mode == "oci":
                published = self.upstream(role + ".oci.json")
                self.assets[published] = raw + b"\n"
            if mode == "direct-index":
                published = index_path
            prefix = "" if mode.startswith("direct-") else self.registry + "/iori/upstream/"
            image = self.expect(role, prefix + source, self.digest(self.assets[published]))
            self.upstream_rows.append(f"| `{source}` | {index} | {manifest} | {self.link(published, image)} |")
        self.runbook = (
            "<!-- package:inputs -->\n"
            + acceptance.KIND_IMAGE_VARIABLES_HEADER + "\n|---|---|\n" + "\n".join(self.table) + "\n\n"
            + "<!-- package:helm-values -->\n\n```text\n" + "\n".join(self.helm) + "\n```\n<!-- /package:helm-values -->\n\n"
            + f"Alpine: `iori/imports/alpine@{alpine}`\nVector: `{vector}`\n\n"
            + acceptance.KIND_PROVIDER_IMAGES_HEADER + "\n|---|---|---|\n" + "\n".join(self.provider_rows) + "\n\n"
            + acceptance.KIND_UPSTREAM_IMAGES_HEADER + "\n|---|---|---|---|\n" + "\n".join(self.upstream_rows) + "\n\n"
            + "<!-- package:end -->\n"
        )
        self.seal(self.runbook)

    @staticmethod
    def digest(raw):
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    @staticmethod
    def link(path, label):
        return f"[`{label}`](../../{path})"

    @staticmethod
    def upstream(name):
        return "deploy/kind-mvp/prerequisites/upstream/" + name

    def expect(self, role, reference, digest):
        image = f"{reference}@{digest}"
        self.expected[role] = image
        return image

    def write_index(self, path, digest, size=1):
        descriptor = {"mediaType": self.manifest_media_type, "size": size, "digest": digest,
                      "platform": {"architecture": "amd64", "os": "linux"}}
        raw = json.dumps({"manifests": [descriptor, {**descriptor, "platform": {"os": "linux", "architecture": "arm64"}}]}).encode()
        self.assets[path] = raw
        return self.link(path, self.digest(raw))

    def component(self, name):
        path = "oci/" + name
        digest = self.digest(name.encode())
        self.write_index(path + "/index.json", digest)
        self.release["components"][name] = {"path": path, "digest": digest}
        return digest

    def seal(self, guide):
        self.assets[self.guide] = guide.encode()
        asset_hashes = {name: {"path": name, "sha256": self.digest(raw).removeprefix("sha256:")}
                        for name, raw in self.assets.items() if not name.startswith("oci/")}
        release = json.dumps({**self.release, "siteAssets": asset_hashes}).encode()
        checksums = []
        for name, raw in {**self.assets, "release.json": release}.items():
            path = self.package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            checksums.append(self.digest(raw).removeprefix("sha256:") + "  " + name)
        (self.package / "SHA256SUMS").write_text("\n".join(checksums) + "\n")

    def test_binds_all_canonical_pull_references(self):
        pins = acceptance.installed_image_pins(self.package, self.registry)
        self.assertEqual(pins, self.expected)
        self.assertEqual(len(pins), 39)
        self.assertEqual(sum(image.startswith(self.registry + "/") for image in pins.values()), 29)
        pg16 = pins["cnpg-kaname-postgresql"].partition("@")
        pg18 = pins["cnpg-iori-postgresql"].partition("@")
        self.assertEqual(pg16[0], f"{self.registry}/iori/upstream/ghcr.io/cloudnative-pg/postgresql:16.2-example")
        self.assertEqual(pg18[0], f"{self.registry}/iori/upstream/ghcr.io/cloudnative-pg/postgresql:18.2-example")
        self.assertNotEqual(pg16[2], pg18[2])
        self.assertEqual(pins["vmagent-reloader"].partition("@")[0], "docker.io/victoriametrics/operator")
        self.assertEqual(pins["victoria-operator"].partition("@")[0],
                         f"{self.registry}/iori/upstream/docker.io/victoriametrics/operator:v1.2.3")
        self.assertEqual(pins["kyverno-tests"].partition("@")[0], "ghcr.io/kyverno/readiness-checker:v1.2.3")

    def test_requires_the_exact_explicit_ipv4_registry(self):
        for registry in ("registry.example:5443", "192.0.2.17", "192.0.2.17:05443", "192.0.2.17:65536",
                         "192.0.2.18:5443", "192.0.2.17:5444"):
            with self.subTest(registry=registry), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.installed_image_pins(self.package, registry)

    def test_rejects_indirect_tampered_missing_and_duplicate_package_evidence(self):
        path = self.package / self.guide
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "checksum"):
            acceptance.installed_image_pins(self.package, self.registry)
        path.unlink()
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "missing or indirect"):
            acceptance.installed_image_pins(self.package, self.registry)
        path.with_name("copy.md").write_bytes(original)
        path.symlink_to("copy.md")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "missing or indirect"):
            acceptance.installed_image_pins(self.package, self.registry)
        path.unlink()
        path.write_bytes(original)
        sums = self.package / "SHA256SUMS"
        sums.write_text(sums.read_text() + self.digest(original).removeprefix("sha256:") + "  ./" + self.guide + "\n")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "duplicate"):
            acceptance.installed_image_pins(self.package, self.registry)

    def test_rejects_conflicting_and_missing_pins_even_when_the_guide_is_checksummed(self):
        upstream = next(row for row in self.upstream_rows if "kube-apiserver:" in row)
        iam = "iori-api"
        altered = self.expected[iam].replace("docker.io", self.registry)
        provider = self.provider_rows[0]
        wrong_provider = provider.replace("postgresql:16.", "postgresql:18.")
        for old, new, message in (
            (upstream + "\n", "", "incomplete Kind upstream"),
            (upstream, upstream + "\n" + upstream, "duplicate Kind upstream"),
            (provider, wrong_provider, "unexpected Kind upstream source"),
            (provider, provider[:provider.rfind("@")] + "@" + self.digest(b"wrong") + "` |", "checked index"),
            (self.expected[iam], altered, "checked release component"),
            (self.expected[iam], self.expected[iam] + "\nIORI_API_IMAGE=" + self.expected[iam], "duplicate Kind Helm"),
            (self.expected["vector"],
             self.expected["vector"].replace("0.63.0", "0.64.0"), "checked DaemonSet"),
        ):
            with self.subTest(message=message):
                self.seal(self.runbook.replace(old, new, 1))
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, message):
                    acceptance.installed_image_pins(self.package, self.registry)

    def test_release_component_cannot_disagree_with_its_oci_index(self):
        self.release["components"]["iori-api"]["digest"] = self.digest(b"other OCI component")
        self.seal(self.runbook)
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "checked OCI index"):
            acceptance.installed_image_pins(self.package, self.registry)


class ConsoleCandidateTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        package = Path(scratch.name)
        self.client = package / "bin/iori"
        self.client.parent.mkdir()
        self.client.write_bytes(b"attach client")
        digest = "sha256:" + "b" * 64
        self.revision = "a" * 40
        self.image = "docker.io/prorobotech/iori-admin@" + digest
        self.notes = "sha256:" + "c" * 64
        self.registry = "192.0.2.17:5443"
        self.env = {"name": "IORI_ADMIN_NOTES_IMAGE", "value": self.registry + "/iori/imports/notes@" + self.notes}
        raw = json.dumps({"sourceRevision": self.revision, "components": {
            "iori": {"path": "bin/iori", "sha256": hashlib.sha256(self.client.read_bytes()).hexdigest()},
            "iori-admin": {"path": "oci/iori-admin", "digest": digest},
            "iori-notes": {"path": "oci/iori-notes", "digest": self.notes},
        }}).encode()
        (package / "release.json").write_bytes(raw)
        (package / "SHA256SUMS").write_text(hashlib.sha256(raw).hexdigest() + "  release.json\n")
        uid = "9fe530fd-8198-4f8c-93cf-27b8ca685de4"
        template = {"metadata": {"labels": {"app.kubernetes.io/version": self.revision}},
                    "spec": {"serviceAccountName": "iori-admin", "automountServiceAccountToken": False,
                             "initContainers": [{"name": "prepare-user-workspace", "image": self.image}],
                             "containers": [{"name": "iori-admin", "image": self.image, "env": [self.env]}]}}
        self.sts = {"apiVersion": "apps/v1", "kind": "StatefulSet", "spec": {"template": deepcopy(template)},
                    "metadata": {"name": "iori-admin", "namespace": "prt-iori", "uid": uid,
                                 "labels": {"app.kubernetes.io/managed-by": "Helm"},
                                 "annotations": {"meta.helm.sh/release-name": "iori",
                                                 "meta.helm.sh/release-namespace": "prt-iori"}}}
        self.pod = {**template, "apiVersion": "v1", "kind": "Pod", "status": {
            "phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
            "initContainerStatuses": [{"name": "prepare-user-workspace", "imageID": self.image, "ready": True}],
            "containerStatuses": [{"name": "iori-admin", "imageID": self.image, "ready": True}]}}
        self.pod["metadata"].update(name="iori-admin-0", namespace="prt-iori", uid="30b87d35-e524-4018-8174-56563cc5a17f",
                                    ownerReferences=[{"name": "iori-admin", "kind": "StatefulSet", "apiVersion": "apps/v1",
                                                      "uid": uid, "controller": True}])

    def test_cli_template_init_and_running_image_must_agree(self):
        read = Mock(side_effect=[self.sts, self.pod])
        self.assertEqual(acceptance.verify_console_candidate(read, self.client, self.registry), (self.revision, self.notes))
        self.assertEqual(read.call_args_list, [call("-n", "prt-iori", "get", "statefulset.apps", "iori-admin"),
                                               call("-n", "prt-iori", "get", "pod", "iori-admin-0")])
        for path, value in (
            (("spec", "template", "metadata", "labels", "app.kubernetes.io/version"), "0" * 40),
            (("metadata", "labels", "app.kubernetes.io/version"), "0" * 40),
            (("metadata", "ownerReferences", 0, "uid"), "30b87d35-e524-4018-8174-56563cc5a17f"),
            (("spec", "automountServiceAccountToken"), True),
            (("spec", "initContainers", 0, "image"), self.image + "0"),
            (("spec", "initContainers", 0, "env"), [self.env]),
            (("spec", "containers", 0, "env"), []),
            (("spec", "containers", 0, "env"), [self.env, self.env]),
            (("spec", "containers", 0, "env", 0, "value"), self.env["value"].replace("192.0.2.17", "192.0.2.18")),
            (("spec", "template", "spec", "containers", 0, "env", 0, "value"), self.env["value"] + "a"),
            (("status", "containerStatuses", 0, "imageID"), self.image.replace("admin", "api")),
            (("status", "initContainerStatuses", 0, "ready"), False),
            (("status", "conditions", 0, "status"), "False"),
        ):
            with self.subTest(path=path):
                sts, pod = deepcopy(self.sts), deepcopy(self.pod)
                obj = sts if "template" in path else pod
                for name in path[:-1]:
                    obj = obj[name]
                obj[path[-1]] = value
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.verify_console_candidate(Mock(side_effect=[sts, pod]), self.client, self.registry)

    def test_different_attach_client_stops_before_accessing_kubernetes(self):
        self.client.write_bytes(b"other attach client")
        read = Mock()
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "local iori client"):
            acceptance.verify_console_candidate(read, self.client, self.registry)
        read.assert_not_called()


class CarrierReceiptTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.package = Path(scratch.name)
        digest = "sha256:" + "b" * 64
        self.image = "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@" + digest
        raw = json.dumps({"components": {"iori-launch-init": {"path": "oci/iori-launch-init", "digest": digest}}}).encode()
        (self.package / "release.json").write_bytes(raw)
        (self.package / "SHA256SUMS").write_text(hashlib.sha256(raw).hexdigest() + "  release.json\n")
        self.objects = {}
        for name, data in [
            ("iori-launch-publisher-config", {"carrier-digest": digest}),
            ("iori-launch-publisher", {"carrier-image": self.image, "publisher-public.pem": "fixture",
             "publisher-key.sha256": hashlib.sha256(b"fixture").hexdigest(), "signature-bundle.json": "signed"}),
        ]:
            self.objects[name] = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {
                "namespace": "prt-zot", "name": name, "uid": "9fe530fd-8198-4f8c-93cf-27b8ca685de4", "resourceVersion": "1",
                "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": "zot", "meta.helm.sh/release-namespace": "prt-zot"}},
                "immutable": True, "data": data}

    def read(self, *args):
        self.assertEqual(args[:-1], ("-n", "prt-zot", "get", "configmap"))
        return self.objects[args[-1]]

    def test_publication_requires_the_local_input_and_exact_receipt(self):
        self.assertEqual(acceptance.verify_carrier_publication(self.read, self.package), self.image)
        for name, change in [
            ("iori-launch-publisher-config", lambda v: v["data"].update({"carrier-digest": "sha256:" + "1" * 64})),
            ("iori-launch-publisher-config", lambda v: v["metadata"].pop("resourceVersion")),
            ("iori-launch-publisher-config", lambda v: v["data"].update({"source-ca.crt": "unexpected"})),
            ("iori-launch-publisher-config", lambda v: v["data"].update({"publish.json": '{"source":"remote"}'})),
            ("iori-launch-publisher-config", lambda v: v["metadata"]["annotations"].update({"meta.helm.sh/release-name": "other"})),
            ("iori-launch-publisher", lambda v: v.update(immutable=False)),
            ("iori-launch-publisher", lambda v: v["data"].update({"publisher-key.sha256": "0" * 64})),
            ("iori-launch-publisher", lambda v: v["data"].update({"carrier-image": self.image[:-1] + "0"})),
            ("iori-launch-publisher", lambda v: v["data"].update({"signature-bundle.json": ""})),
        ]:
            with self.subTest(name=name), patch.dict(self.objects, {name: deepcopy(self.objects[name])}):
                change(self.objects[name])
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.verify_carrier_publication(self.read, self.package)
        (self.package / "release.json").write_bytes(b"{}")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "checksum"):
            acceptance.verify_carrier_publication(self.read, self.package)


class DatabaseAcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.address = dict(accountId="acc" + "1" * 17, projectId="prj" + "2" * 17,
                            applicationId="iap-" + "3" * 17, environmentId="ien-" + "4" * 17)
        self.source = acceptance.database_source_id(self.address)
        self.version = "initial-1797730000000000"
        self.status = dict(environmentId=self.address["environmentId"], requestId="notes-db", sourceId=self.source,
                           revision="1", phase="Ready", reason="PostgreSQLReady", nextAction="VerifyApplicationAccess",
                           observedAt="2026-12-20T05:00:00Z", evaluatedAt="2026-12-20T05:00:13Z",
                           freshUntil="2026-12-20T05:00:30Z", **{"class": "postgres-small"})
        self.catalog = {"databases": [{k: self.status[k] for k in ("requestId", "sourceId", "class")}]}
        self.grant = dict(environmentId=self.address["environmentId"], projectId=self.address["projectId"],
                          roleId=acceptance.WORKLOAD_USE_ROLE, status="ACTIVE", bindingId="acb" + "5" * 17,
                          serviceAccountId="sva" + "6" * 17, target={"type": "iori.database", "id": self.source},
                          databaseVersion=self.version)
        self.runner = acceptance.Acceptance()
        self.console = Mock()
        self.runner.phase = Mock()
        self.runner.observe = Mock()
        self.runner.service_account_uid = Mock(return_value="expected-uid")
        self.runner.validate_spec = Mock(return_value={"valid": True})
        self.runner.write_revision = Mock(return_value={"revision": "2"})
        self.runner.notes_digest = "sha256:" + "d" * 64
        self.published = ("zot.prt-zot.svc.cluster.local:5000/iori/apps/" + self.address["accountId"]
                          + "--" + self.address["applicationId"] + "@" + self.runner.notes_digest)
        self.runner.verify_database_delivery = Mock()
        self.runner.verify_live_usage = Mock()
        self.runner.verify_live_database_metrics = Mock()

    def test_order_precedes_grant_and_both_keys_share_the_confirmed_version(self):
        order = acceptance.database_probe_spec("image")
        self.assertEqual(order["schemaVersion"], "2")
        self.assertEqual(order["databaseRequests"], [{"id": "notes-db", "class": "postgres-small"}])
        self.assertNotIn("bindings", order["components"][0])
        pending = dict(self.status, phase="Pending", reason="WaitingForPostgreSQL", nextAction="Wait")
        for key in ("observedAt", "freshUntil"):
            pending.pop(key)
        self.runner.command = Mock(side_effect=[self.catalog, pending, self.status,
                                                dict(self.grant, operationId="iop" + "7" * 17), self.grant,
                                                {"image": self.published}])
        with patch.object(acceptance.time, "sleep"):
            self.runner.database_trial(self.console, self.address, "image", "1")
        env = self.address["environmentId"]
        commands = [item.args[2:] for item in self.runner.command.call_args_list]
        self.assertEqual(commands[0], ("get", "databases", "--env", "env/" + env, "-o", "json"))
        self.assertEqual(commands[1], ("describe", "database/" + self.source, "--env", "env/" + env, "-o", "json"))
        self.assertEqual(commands[2], commands[1])
        self.assertEqual(commands[3], ("workload", "grant", "--app", "app/" + self.address["applicationId"],
                                       "--env", "env/" + env, "--database", "database/" + self.source))
        self.assertEqual(commands[4], (*commands[3], "--binding", self.grant["bindingId"]))
        self.assertEqual(commands[5:], [("image", "import", "--app", "app/" + self.address["applicationId"],
                                        "--example", "notes")])
        name, spec = self.console.put.call_args.args
        self.assertEqual(name, "bound.yaml")
        self.assertEqual(spec["databaseRequests"], order["databaseRequests"])
        app, = spec["components"]
        self.assertEqual(app["bindings"], [{"kind": "database", "ref": {"id": self.source, "version": self.version},
                                            "key": key, "envName": name}
                                           for key, name in (("dsn", "DATABASE_URL"), ("ca", "DATABASE_CA"))])
        self.assertIn("unset DATABASE_URL DATABASE_CA", app["args"]["values"][1])
        self.assertNotIn("password", json.dumps(spec).lower())
        self.assertEqual(self.runner.write_revision.call_args.args[2:],
                         ("apply", "env/" + env, "-f", "bound.yaml", "--if-revision", "1"))
        self.runner.observe.assert_called_once_with(self.console, env, "2")
        self.runner.verify_database_delivery.assert_called_once_with(self.address, "2", "image",
                                                                      dict(self.grant, operationId="iop" + "7" * 17), "expected-uid")
        self.runner.verify_live_usage.assert_called_once_with(self.console, self.address, "2")
        self.runner.verify_live_database_metrics.assert_called_once_with(self.console, self.address, "2")

    def test_custom_notes_import_pins_the_build_and_passes_the_exact_publication_to_all_stages(self):
        digest = "sha256:" + "c" * 64
        self.runner.notes_source = "192.0.2.1:5050/iori/imports/notes-ci@" + digest
        image = self.published.replace(self.runner.notes_digest, digest)
        self.runner.command = Mock(return_value={"image": image})
        self.assertEqual(self.runner.import_notes(self.console, self.address), image)
        self.runner.command.assert_called_once_with(self.console, ANY, "image", "import", "--app",
                                                    "app/" + self.address["applicationId"], "--source",
                                                    self.runner.notes_source, timeout=265)
        self.runner.command.return_value = {"image": self.published}
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "published Notes image"):
            self.runner.import_notes(self.console, self.address)
        for stage in ("order", "migration", "application"):
            self.console.reply_body.return_value = b'{\n  "schemaVersion": "2"\n}\napply env/staging -f FILE --if-empty\n'
            self.runner.ensure_sign_in = Mock()
            self.runner.render_notes(self.console, "env/staging", stage, image=image, expected_apply="--if-empty")
            self.console.command.assert_called_with("spec", "render", "notes", "env/staging", "--stage", stage,
                                                    "--image", image, "-o", "json")

    def test_notes_example_checks_digest_account_and_app_after_import(self):
        for replacement in (self.address["accountId"], self.address["applicationId"], self.runner.notes_digest):
            with self.subTest(replacement=replacement):
                self.runner.command = Mock(return_value={"image": self.published.replace(replacement, "other")})
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "published Notes image"):
                    self.runner.import_notes(self.console, self.address)

    def test_metrics_need_a_fresh_complete_series_for_the_current_database(self):
        now = 1800000000
        rows = [{"metric": name, "samples": [{"timestampMillis": now * 1000 - 123, "value": 0}]}
                for name in acceptance.DATABASE_METRICS]
        rows[0]["samples"][0]["value"] = 8192
        page = dict(environmentId=self.address["environmentId"], requestId="notes-db", sourceId=self.source,
                    revision="2", start=now-300, end=now, series=rows)
        check = lambda response: acceptance.verify_database_metrics(response, self.address, "2", now)
        self.assertTrue(check(page))
        for samples in ([], [{"timestampMillis": (now-121)*1000, "value": 0}]):
            self.assertFalse(check(dict(page, series=[*rows[:-1], dict(rows[-1], samples=samples)])))
        for changed in ({"sourceId": "other"}, {"revision": "1"}, {"requestId": "sibling"}, {"start": now-3600},
                        {"podUid": "private"}, {"series": rows[:-1]}, {"series": list(reversed(rows))}):
            with self.subTest(changed=tuple(changed)), self.assertRaises(acceptance.AcceptanceFailure):
                check(dict(page, **changed))
        sample = rows[0]["samples"][0]
        for malformed in ([sample, sample], [dict(sample, value=0)], [dict(sample, value=True)],
                          [dict(sample, value=float("nan"))], [dict(sample, timestampMillis=now*1000+1)]):
            with self.assertRaises(acceptance.AcceptanceFailure):
                check(dict(page, series=[dict(rows[0], samples=malformed), *rows[1:]]))

    def test_metrics_read_uses_public_cli_and_retries_incomplete_samples(self):
        now = 1800000000
        rows = [{"metric": name, "samples": [{"timestampMillis": now * 1000 - 125, "value": 42}]}
                for name in acceptance.DATABASE_METRICS]
        page = dict(environmentId=self.address["environmentId"], requestId="notes-db", sourceId=self.source,
                    revision="2", start=now-300, end=now, series=rows)
        self.runner.command = Mock(side_effect=[dict(page, series=[dict(row, samples=[]) for row in rows]), page])
        with patch.object(acceptance.time, "time", return_value=now), patch.object(acceptance.time, "sleep"):
            acceptance.Acceptance.verify_live_database_metrics(self.runner, self.console, self.address, "2")
        self.assertEqual(self.runner.command.call_count, 2)
        self.assertEqual(self.runner.command.call_args.args[2:],
                         ("top", "database/" + self.source, "--env", "env/" + self.address["environmentId"],
                          "--since", "5m", "-o", "json"))

    def test_database_ingress_pins_logical_version_owner_and_port(self):
        prefix = "iori.pro-robotech.io/"
        cluster = "iori-" + "a" * 24 + "-pg"
        cluster_uid = "11000000-0000-4000-8000-000000000011"
        sa_uid = "12000000-0000-4000-8000-000000000012"
        scope = dict(self.address, componentId="app", revision="2", serviceAccountUid=sa_uid, vaultNamespace="iori-databases")
        label = hashlib.sha256(b"iori/database/network-source/v1\x00" +
                               json.dumps(dict(scope, vaultNamespace=""), separators=(",", ":")).encode()).hexdigest()[:48]
        selectors = [dict(Selector=dict(slot=key, sourceId=self.source, key=key, version=self.version)) for key in ("dsn", "ca")]
        intent = dict(Scope=scope, Bindings=selectors, DSNSlot="dsn", ClusterName=cluster, ClusterUID=cluster_uid,
                      ServiceAccountID=self.grant["serviceAccountId"])
        raw = json.dumps(intent, separators=(",", ":"))
        owner = dict(apiVersion="postgresql.cnpg.io/v1", kind="Cluster", name=cluster, uid=cluster_uid)
        annotations = {prefix + "database-network-intent": raw, prefix + "database-network-label": label}
        meta = dict(annotations=annotations, namespace="prt-cnpg", ownerReferences=[owner],
                    name="iori-cnpg-workload-" + hashlib.sha256(raw.encode()).hexdigest()[:40])
        source = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": self.address["accountId"]}},
                  "podSelector": {"matchLabels": {prefix + "environment-id": self.address["environmentId"],
                                                   prefix + "database-network": label}}}
        labels = {"cnpg.io/cluster": cluster, "cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}
        ingress = {"from": [source], "ports": [{"protocol": "TCP", "port": 5432}]}
        policy = dict(metadata=meta, spec=dict(policyTypes=["Ingress"], ingress=[ingress], podSelector={"matchLabels": labels}))
        args = (self.address, "2", self.version, self.grant, sa_uid)
        self.assertEqual(acceptance.verified_database_network(policy, *args), (cluster, cluster_uid, label))
        for args_bad in ((self.address, "1", *args[2:]), (*args[:2], "initial-1", *args[3:]), (*args[:4], cluster_uid)):
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verified_database_network(policy, *args_bad)
        for change in (lambda p: p["spec"]["ingress"][0].pop("from"),
                       lambda p: p["spec"]["ingress"][0]["ports"][0].update(port=5433),
                       lambda p: p["metadata"]["ownerReferences"][0].update(uid=sa_uid),
                       lambda p: p["spec"]["podSelector"]["matchLabels"].pop("cnpg.io/instanceRole")):
            bad = deepcopy(policy)
            change(bad)
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verified_database_network(bad, *args)

    def test_database_cert_cannot_float_between_primaries_or_issuers(self):
        cluster = "iori-" + "a" * 24 + "-pg"
        uid = "11000000-0000-4000-8000-000000000011"
        secret = cluster + "-server-tls"
        live = dict(metadata=dict(name=cluster, uid=uid, namespace="prt-cnpg"),
                    spec=dict(certificates=dict(serverCASecret="iori-cnpg-server-ca", serverTLSSecret=secret)),
                    status=dict(currentPrimary=cluster + "-1", readyInstances=1))
        cert = dict(kind="Certificate", metadata=dict(name=secret, namespace="prt-cnpg", generation=1,
                    labels={"app.kubernetes.io/managed-by": "iori-controller"}),
                    status=dict(conditions=[dict(type="Ready", status="True", observedGeneration=1)]),
                    spec=dict(secretName=secret, secretTemplate=dict(labels={"cnpg.io/reload": "true"}),
                              issuerRef=dict(name="bao-iori-cnpg-tenant-server", kind="Issuer", group="cert-manager.io"),
                              dnsNames=[cluster + "-rw.prt-cnpg.svc"], duration="24h", renewBefore="8h",
                              privateKey=dict(algorithm="ECDSA", size=256, encoding="PKCS8", rotationPolicy="Always"),
                              usages=["digital signature", "server auth"]))
        acceptance.verify_database_certificate(cluster, uid, live, cert)
        for change in (dict(dnsNames=["*.prt-cnpg.svc"]), dict(secretName="another"), dict(issuerRef={}),
                       dict(usages=["digital signature", "client auth"])):
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_database_certificate(cluster, uid, live, dict(cert, spec=dict(cert["spec"], **change)))
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_database_certificate(cluster, "other", live, cert)
        live["spec"]["certificates"].update(clientCASecret="iori-cnpg-server-ca", replicationTLSSecret=cluster + "-replication-tls")
        clients = []
        for suffix in ("replication", "migration-broker"):
            name = cluster + "-" + suffix
            client = deepcopy(cert)
            client["metadata"]["name"] = client["spec"]["secretName"] = name + "-tls"
            client["spec"].pop("dnsNames")
            client["spec"]["issuerRef"]["name"] = "bao-iori-cnpg-" + suffix + "-client"
            client["spec"].update(commonName=name, usages=["digital signature", "client auth"])
            clients.append(client)
        self.assertEqual(acceptance.verify_database_clients(cluster, live, cert, clients), clients)
        for wrong in (clients[1:], [*clients, clients[0]]):
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_database_clients(cluster, live, cert, wrong)
        for key,value in (("commonName","another"),("usages",["server auth"]),("secretName",secret),
                          ("issuerRef", clients[1]["spec"]["issuerRef"]),("dnsNames",["foreign"])):
            altered=deepcopy(clients)
            altered[0]["spec"][key]=value
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_database_clients(cluster, live, cert, altered)

    def test_mismatched_grant_readback_cannot_publish_references(self):
        for changed in (dict(databaseVersion="initial-2"), dict(serviceAccountId="sva" + "7" * 17),
                        dict(status="REVOKED"), dict(target={"type": "iori.database", "id": "db-" + "b" * 64})):
            with self.subTest(changed=changed), self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.command = Mock(side_effect=[self.catalog, self.status, self.grant, dict(self.grant, **changed)])
                self.runner.database_trial(self.console, self.address, "image", "1")
        self.console.put.assert_not_called()
        self.runner.write_revision.assert_not_called()

    def test_owner_must_prove_freshness_and_exact_scope(self):
        self.assertTrue(acceptance.verified_database_status(self.status, self.address, 1))
        for key in self.address:
            self.assertNotEqual(self.source, acceptance.database_source_id(dict(self.address, **{key: "other"})))
        for changed in (dict(environmentId="other"), dict(revision="2"), dict(requestId="other"),
                        dict(sourceId="db-" + "c" * 64), dict(phase="Unknown"), dict(nextAction="Wait"),
                        dict(evaluatedAt=self.status["freshUntil"]), dict(freshUntil="2026-12-20T05:00:31Z"),
                        dict(observedAt="invalid"), dict(reason="OwnerStatusNotConfigured"),
                        dict(reason="ProvisioningFailed"), dict(password="unexpected")):
            with self.subTest(changed=changed), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verified_database_status(dict(self.status, **changed), self.address, "1")
        for fields in ((None, self.version), (self.source, None), (self.source, "initial-0"), ("notes-db", self.version)):
            with self.subTest(fields=fields), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.database_probe_spec("image", *fields)

    def test_missing_samples_are_distinct_from_zero_and_stale_measurements(self):
        row = dict(componentId="app", kind="worker", state="ready", observedAt="2026-12-20T05:00:06Z",
                   usageStatus="samples_missing")
        reply = dict(address=self.address, revision="2", evaluatedAt="2026-12-20T05:00:10Z", components=[row])
        self.assertFalse(acceptance.verify_usage_snapshot(reply, self.address, "2"))
        row.update(usageStatus="available", usage=dict(cpuMillicores=0, memoryWorkingSetBytes=0, podCount=1,
                                                       sampledFrom="2026-12-20T04:59:49Z",
                                                       sampledThrough="2026-12-20T05:00:05Z"))
        self.assertTrue(acceptance.verify_usage_snapshot(reply, self.address, 2))
        for changed in (dict(cpuMillicores=None), dict(cpuMillicores=False), dict(cpuMillicores=float("inf")),
                        dict(memoryWorkingSetBytes=-1), dict(podCount=2), dict(sampledFrom=row["usage"]["sampledThrough"])):
            with self.subTest(changed=changed), self.assertRaises(acceptance.AcceptanceFailure):
                bad = dict(row, usage=dict(row["usage"], **changed))
                acceptance.verify_usage_snapshot(dict(reply, components=[bad]), self.address, 2)
        for changed in (dict(address=dict(self.address, projectId="other")), dict(revision="1"),
                        dict(evaluatedAt="2026-12-20T05:02:06Z"), dict(components=[dict(row, usageStatus="samples_missing")])):
            with self.subTest(changed=changed), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_usage_snapshot(dict(reply, **changed), self.address, 2)


class FirstJobAcceptanceTest(unittest.TestCase):
    confirmation = "a" * 64
    account, project, app, env = (prefix + "1" * 17 for prefix in ("acc", "prj", "iap-", "ien-"))
    scope = {"accountId": account, "projectId": project, "applicationId": app}
    address = {**scope, "environmentId": env}
    operator, operation_id = "usr" + "2" * 17, "ior" + "3" * 17
    image = f"zot.prt-zot.svc.cluster.local:5000/iori/apps/{account}--{app}@{acceptance.ALPINE_DIGEST}"
    digest = "sha256:" + "b" * 64
    run_key = "job-" + "f" * 32
    marker = "iori-" + run_key
    committed = "2026-12-20T10:00:00Z"
    assigned = "2026-12-20T10:00:01Z"
    completed = "2026-12-20T10:00:02Z"
    observed = "2026-12-20T10:00:03Z"
    result = {"environmentId": env, "operationId": operation_id, "revision": 1, "state": "ready", "result": "ready"}
    apply = ("apply", "-f", acceptance.JOB_MANIFEST)
    confirm = (*apply, "--confirm-grant", confirmation, "--timeout", "600s", "-o", "json")

    def setUp(self):
        self.runner, self.console = acceptance.Acceptance(), Mock()
        self.runner.phase = Mock()
        self.runner.ensure_sign_in = Mock()
        self.declaration = {"schemaVersion": "1", "components": [{
            "componentId": "job", "kind": "job", "image": self.image, "runKey": self.run_key,
            "command": {"values": ["/bin/busybox"]}, "args": {"values": ["echo", self.marker]},
        }]}
        self.evidence = {"assignmentGeneration": "1", "specRevision": "1", "readyComponents": ["job"],
                         "observedAt": self.observed, "components": [{
                             "componentId": "job", "kind": "job", "state": "succeeded", "runKey": self.run_key,
                             "expectedImageDigest": acceptance.ALPINE_DIGEST,
                             "observedImages": [{"imageDigest": acceptance.ALPINE_DIGEST, "runtimeImageDigest": self.digest}],
                             "jobCompletedAt": self.completed,
                         }]}
        self.status = {"address": self.address, "revision": "1", "desiredRevision": "1",
                       "currentAssignmentGeneration": "1", "state": "ready", "result": "ready",
                       "lastObservation": deepcopy(self.evidence), "lastVerified": deepcopy(self.evidence)}
        self.operation = {"id": self.operation_id, "done": True, "principalType": "user",
                          "createdBy": self.operator, "principalId": self.operator, "response": {
                              "@type": acceptance.REPLACE_RECEIPT, "address": self.address,
                              "revision": "1", "result": "saved", "committedAt": self.committed,
                          }}
        self.audit = {"auditEvents": [
            {"address": self.address, "subjectId": self.operator, "eventAt": self.assigned,
             "assignmentGeneration": "1", "action": "AssignController", "outcome": "requested"},
            {"address": self.address, "subjectId": self.operator, "eventAt": self.committed,
             "operationId": self.operation_id, "action": "ReplaceSpec", "revision": "1", "outcome": "saved"},
        ]}
        self.plan = {**self.scope, "newEnvironment": acceptance.JOB_ENVIRONMENT, "environmentOperatorUserId": self.operator,
                     "environmentControllerServiceAccountId": acceptance.KIND_CONTROLLER, "confirmGrant": self.confirmation,
                     "components": [{"name": "job", "kind": "job"}]}

    def frame_lines(self, *, replay=False):
        base = "Iori intent file /workspace/session/iori/apply-" + "1" * 64
        deployment = base + "-" + self.confirmation
        lines = [
            f"Iori accepted operation {self.operation_id} for environment {self.env} at revision 1.",
            "If the console disconnects, sign in again as the same user and run these commands.",
            f"  operation get --id {self.operation_id}",
            f"  status --env {self.env} --revision 1",
            json.dumps(self.result),
        ]
        if replay:
            return lines
        return [
            base + "-environment.json", "Iori reservation operation ior" + "4" * 17,
            f"Submitting grant step iori.operator/{self.operator} for Project {self.project}",
            "Kaname project grant operation iop" + "4" * 17,
            f"Check iori.operator with get grant/acb{'4' * 17} --project {self.project}",
            deployment + "-revision.json", *lines[:4], deployment + "-assignment.json",
            "Revision 1 is waiting_first_report.", *lines[4:],
        ]

    def body(self, lines):
        return ("\n".join(lines) + "\n").encode()

    def test_plan_and_same_console_replay_keep_one_verified_job_run(self):
        runner, console = self.runner, self.console
        initial = {**self.address, "environmentId": "ien-" + "5" * 17}
        runner.registry = "192.0.2.1:5050"
        runner.admin_context_identity = Mock(return_value=("user:" + self.operator, self.account, self.project))
        runner.use_admin_context = Mock()
        runner.reserve_application = Mock(return_value=({"response": {"initialEnvironment": initial}}, []))
        runner.register_reservation = Mock(return_value={"operation": {"principalId": self.operator}})
        now = acceptance.verified_instant(self.observed).timestamp() + 10
        log_start = int(acceptance.verified_instant(self.committed).timestamp())
        log_end = int(acceptance.verified_instant(self.observed).timestamp()) + 1
        page = {"start": log_start, "end": log_end, "limit": 20, "events": [{
            "podName": "iori-job-" + "a" * 49 + "abc12", "container": "app", "stream": "stdout",
            "timestamp": self.completed, "message": self.marker,
        }]}
        responses = {
            ("image", "import"): {"image": self.image},
            self.apply: self.plan,
            ("operation", "get"): {"operation": self.operation},
            ("spec", "show"): {"revision": "1", "specDigest": self.digest, "spec": self.declaration},
            ("spec", "history"): {"specRevisions": [{"revision": "1", "specDigest": self.digest, "createdAt": self.committed}]},
            ("status", "--env"): self.status,
            ("audit", "list"): self.audit,
            ("logs", "env/" + self.env): page,
        }
        runner.command = Mock(side_effect=lambda _, phase, *args, **kwargs: responses[
            self.apply if args[:3] == self.apply else args[:2]])
        console.reply_body.side_effect = [self.body(self.frame_lines()), self.body(self.frame_lines(replay=True))]
        with patch.object(acceptance.secrets, "token_hex", return_value="f" * 32), patch.object(
                acceptance.time, "time", return_value=now):
            runner.job_trial(console, self.scope)
        runner.reserve_application.assert_called_once_with(console, self.scope, name=acceptance.JOB_APPLICATION)
        runner.register_reservation.assert_called_once_with(console, initial, "first.intent.json")
        console.put.assert_called_once_with(acceptance.JOB_MANIFEST, {
            "apiVersion": "iori.kacho.cloud/v1", "kind": "EnvironmentDeployment", "spec": self.declaration,
            "metadata": {"application": acceptance.JOB_APPLICATION, "name": acceptance.JOB_ENVIRONMENT},
        })
        self.assertEqual(console.command.call_args_list, [call(*self.confirm), call(*self.confirm)])
        self.assertEqual([command.args[2:] for command in runner.command.call_args_list], [
            ("image", "import", "--app", self.app, "--source",
             runner.registry + "/iori/imports/alpine@" + acceptance.ALPINE_DIGEST),
            (*self.apply, "--plan", "-o", "json"),
            ("operation", "get", "--id", self.operation_id, "-o", "json"),
            ("spec", "show", "--env", self.env, "--revision", "1"),
            ("spec", "history", "--env", self.env, "--page-size", "2"),
            ("status", "--env", self.env, "--revision", "1"),
            ("spec", "show", "--env", self.env, "--revision", "1"),
            ("spec", "history", "--env", self.env, "--page-size", "2"),
            ("status", "--env", self.env, "--revision", "1"),
            ("audit", "list", "--env", self.env, "--page-size", "100"),
            ("logs", "env/" + self.env, "--source", "app", "--start", str(log_start), "--end", str(log_end),
             "--limit", "20", "-o", "json"),
        ])

    def test_apply_rejects_reordered_steps_new_replay_journal_or_private_output(self):
        ordered = self.frame_lines()
        reversed_assignment = list(ordered)
        reversed_assignment[6], reversed_assignment[10] = reversed_assignment[10], reversed_assignment[6]
        different_receipt = list(ordered)
        different_receipt[6] = different_receipt[6].replace(self.operation_id, "ior" + "9" * 17)
        wrong_revision = [*ordered[:-1], json.dumps({**self.result, "revision": True})]
        wrong_result = [*ordered[:-1], json.dumps({**self.result, "result": "unknown"})]
        for frame, replay in ((reversed_assignment, False), (different_receipt, False), (wrong_revision, False),
                              (wrong_result, False), ([*ordered[:-1], "Revision 1 is ready.", ordered[-1]], False),
                              (ordered, True), ([*ordered[:-1], "private-canary", ordered[-1]], False)):
            with self.subTest(replay=replay), self.assertRaises(acceptance.AcceptanceFailure) as error:
                acceptance.first_job_apply_reply(self.body(frame), self.confirmation, replay=replay)
            self.assertNotIn("private-canary", str(error.exception))

    def test_audit_rejects_assignment_before_the_write_or_a_second_assignment(self):
        committed_at = acceptance.verified_instant(self.committed)
        for mutate in (lambda audit: audit["auditEvents"][0].update(eventAt=self.committed),
                       lambda audit: audit["auditEvents"].append(audit["auditEvents"][0])):
            audit = deepcopy(self.audit)
            mutate(audit)
            self.runner.command = Mock(return_value=audit)
            with self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.verify_first_job_audit(self.console, self.address, self.operation, committed_at)

    def test_failed_latest_or_verified_status_cannot_pass_as_ready(self):
        self.runner.replay_history = Mock(return_value=[{"revision": "1", "specDigest": self.digest,
                                                       "createdAt": self.committed}])
        snapshot = {"revision": "1", "specDigest": self.digest, "spec": self.declaration}
        for field, key, value in (("lastObservation", "state", "failed"), ("lastVerified", "runKey", "wrong"),
                                  ("lastVerified", "jobCompletedAt", self.observed)):
            with self.subTest(field=field, key=key):
                status = deepcopy(self.status)
                status[field]["components"][0][key] = value
                self.runner.command = Mock(side_effect=[snapshot, status])
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.verify_first_job_revision(self.console, self.address, self.declaration,
                                                          acceptance.verified_instant(self.committed))

    def test_log_projection_retries_an_empty_page_and_rejects_another_stream_or_marker(self):
        committed = acceptance.verified_instant(self.committed)
        observed = acceptance.verified_instant(self.observed)
        empty = {"start": int(committed.timestamp()), "end": int(observed.timestamp()) + 1, "limit": 20, "events": []}
        event = {"podName": "iori-job-" + "a" * 49 + "abc12", "container": "app",
                 "stream": "stdout", "timestamp": self.completed, "message": self.marker}
        with patch.object(acceptance.time, "time", return_value=observed.timestamp() + 2), patch.object(
                acceptance.time, "sleep") as sleep:
            self.runner.command = Mock(side_effect=[empty, {**empty, "events": [event]}])
            self.runner.verify_first_job_logs(self.console, self.env, self.marker, committed, observed)
            self.assertEqual(self.runner.command.call_count, 2)
            sleep.assert_called_once()
            for changed in ({"stream": "stderr"}, {"message": "private-canary"}, {"podName": "unrelated-job"},
                            {"timestamp": "2026-12-20T09:59:59Z"}):
                with self.subTest(changed=changed), self.assertRaises(acceptance.AcceptanceFailure) as error:
                    self.runner.command = Mock(return_value={**empty, "events": [{**event, **changed}]})
                    self.runner.verify_first_job_logs(self.console, self.env, self.marker, committed, observed)
                self.assertNotIn("private-canary", str(error.exception))


class NotesAcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.scenario = "notes"
        self.runner.phase = Mock()
        self.runner.ensure_sign_in = Mock()
        self.console = Mock()
        self.account, self.project, self.app, self.env, self.job_env = (
            prefix + digit * 17 for prefix, digit in zip(("acc", "prj", "iap-", "ien-", "ien-"), "12345")
        )
        self.address = dict(accountId=self.account, projectId=self.project, applicationId=self.app, environmentId=self.env)
        self.job = dict(self.address, environmentId=self.job_env)
        self.image_digest = "sha256:" + "a" * 64
        self.runtime_digest = "sha256:" + "d" * 64
        self.image = f"zot.prt-zot.svc.cluster.local:5000/iori/apps/{self.account}--{self.app}@{self.image_digest}"
        self.source = acceptance.database_source_id(self.address)
        self.version = "initial-1797730000000000"
        self.decision = "c4f89570-b814-49c0-99af-451b2ca8da0f"
        self.run_key = "notes-schema-001"
        self.job_ref = "env/" + self.job_env
        self.job_spec = {"schemaVersion": "1", "components": [{
            "componentId": "migrate", "kind": "job", "image": self.image, "runKey": self.run_key,
            "args": {"values": ["migrate"]}, "databaseMigration": {
                "environmentId": self.env, "requestId": "notes-db", "registeredVersion": self.version,
            },
        }]}
        self.target = "sha256:" + "b" * 64
        self.spec_digest = "sha256:" + "c" * 64
        self.preview = dict(environmentId=self.job_env, componentId="migrate", runKey=self.run_key, revision="1",
                            specDigest=self.spec_digest, imageDigest=self.image_digest, databaseEnvironmentId=self.env,
                            requestId="notes-db", sourceId=self.source, registeredVersion=self.version, targetDigest=self.target)
        self.approval = dict(environmentId=self.job_env, targetDigest=self.target, decisionId=self.decision,
                             issuedAt="2026-12-20T10:00:00Z", expiresAt="2026-12-20T10:10:00Z")
        component = dict(componentId="migrate", kind="job", state="succeeded", runKey=self.run_key,
                         expectedImageDigest=self.image_digest,
                         observedImages=[{"imageDigest": self.image_digest, "runtimeImageDigest": self.runtime_digest}],
                         jobCompletedAt="2026-12-20T10:02:00Z")
        observed = dict(assignmentGeneration="1", specRevision="1", readyComponents=["migrate"], components=[component],
                        observedAt="2026-12-20T10:03:00Z")
        self.job_status = dict(address=self.job, lastObservation=observed, lastVerified=deepcopy(observed))

    def replace_receipt(self, address, revision):
        principal = "usr" + "6" * 17
        return dict(revision=revision, operation=dict(done=True, id="ior" + "7" * 17, principalType="user",
                    principalId=principal, createdBy=principal, response={
                        "@type": acceptance.REPLACE_RECEIPT, "address": address, "revision": revision,
                        "result": "saved", "committedAt": self.approval["issuedAt"],
                    }))

    def active_assignment(self, address):
        return dict(address=address, state="active", planState="usable", lastGeneration="1", active={
            "generation": "1", "controllerSubjectId": acceptance.KIND_CONTROLLER,
            "requestedAt": "2026-12-20T09:59:00Z", "activatedAt": "2026-12-20T09:59:30Z",
        })

    def prepare_migration(self):
        self.preview_command = ("database", "migration", "preview", "--env", self.job_ref, "-o", "json")
        self.approve_command = ("database", "migration", "approve", "--env", self.job_ref, "--target-digest", self.target,
                                "--decision-id", self.decision, "-o", "json")
        self.replies = {
            ("get", "assignment", "--env", self.job_ref, "-o", "json"): self.active_assignment(self.job),
            ("spec", "show", "--env", self.job_env, "--revision", "1"):
                {"spec": self.job_spec, "specDigest": self.spec_digest, "revision": "1"},
            self.preview_command: self.preview,
            self.approve_command: self.approval,
        }
        self.runner.command = Mock(side_effect=lambda _, phase, *args, **options: self.replies[args])
        self.runner.assign_initial_environment = Mock()
        self.runner.write_revision = Mock(return_value=self.replace_receipt(self.job, "1"))
        self.runner.observe = Mock(return_value=self.job_status)
        self.runner.verify_notes_migration_logs = Mock()
        guidance = f"Apply the migration Job.\napply {self.job_ref} -f FILE --if-empty\n".encode()
        self.console.reply_body.return_value = (json.dumps(self.job_spec, indent=2).encode() + b"\n" + guidance)

    def migrate(self):
        instant = acceptance.verified_instant("2026-12-20T10:01:00Z")
        with (patch.object(acceptance, "uuid4", return_value=self.decision),
              patch.object(acceptance, "datetime", wraps=acceptance.datetime) as clock):
            clock.now.return_value = instant
            self.runner.run_notes_migration(self.console, self.address, self.job, self.image,
                                            self.source, self.version, acceptance.KIND_CONTROLLER)

    def test_migration_saves_before_assignment_and_pins_preview_and_approval(self):
        self.prepare_migration()
        steps = Mock()
        for name in ("write_revision", "assign_initial_environment", "command", "observe", "verify_notes_migration_logs"):
            steps.attach_mock(getattr(self.runner, name), name)
        steps.attach_mock(self.console.command, "render")
        steps.attach_mock(self.console.put, "put")
        self.migrate()
        self.assertEqual(steps.mock_calls, [
            call.render("spec", "render", "notes", self.job_ref, "--stage", "migration",
                        "--database-env", "env/" + self.env, "-o", "json"),
            call.put("notes-migration.json", self.job_spec),
            call.write_revision(self.console, ANY, "apply", self.job_ref, "-f", "notes-migration.json", "--if-empty",
                                intent="notes-migration.intent.json", timeout=110),
            call.assign_initial_environment(self.console, self.account, self.project, self.app, self.job_env,
                                            intent=acceptance.SECOND_ASSIGNMENT_INTENT, expected_revision="1"),
            call.command(self.console, ANY, "get", "assignment", "--env", self.job_ref, "-o", "json", notices=None, timeout=ANY),
            call.command(self.console, ANY, "spec", "show", "--env", self.job_env, "--revision", "1"),
            call.command(self.console, ANY, *self.preview_command, notices=None),
            call.command(self.console, ANY, *self.approve_command, timeout=135, notices=ANY),
            call.observe(self.console, self.job_env, "1"),
            call.verify_notes_migration_logs(self.console, self.job_env, self.env,
                                             acceptance.verified_instant(self.approval["issuedAt"]),
                                             acceptance.verified_instant(self.job_status["lastVerified"]["observedAt"])),
        ])
        notice = self.runner.command.call_args.kwargs["notices"]
        self.assertIsNotNone(notice.fullmatch(f"Migration decision ID {self.decision} for {self.job_ref} and target {self.target}".encode()))
        self.assertIsNone(notice.fullmatch(f"Migration decision ID {self.decision} for {self.job_ref} and target {self.spec_digest}".encode()))

    def test_migration_stops_before_saving_when_render_guidance_is_wrong_or_ambiguous(self):
        correct = f"apply {self.job_ref} -f FILE --if-empty\n"
        other_environment = f"apply env/{self.env} -f FILE --if-empty\n"
        other_precondition = f"apply {self.job_ref} -f FILE --if-revision 1\n"
        for commands in (other_environment, other_precondition, correct + correct,
                         correct + other_environment, other_precondition + correct,
                         correct + "  iori " + other_environment):
            with self.subTest(commands=commands):
                self.prepare_migration()
                guidance = ("\nApply the migration Job.\n" + commands).encode()
                self.console.reply_body.return_value = json.dumps(self.job_spec, indent=2).encode() + guidance
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "renderer did not report the expected target"):
                    self.migrate()
                self.console.put.assert_not_called()
                self.runner.write_revision.assert_not_called()
                self.runner.assign_initial_environment.assert_not_called()

    def test_notes_assignment_waits_for_activation_and_rejects_a_different_controller(self):
        active = self.active_assignment(self.job)
        pending = {k: v for k, v in active.items() if k != "active"}
        pending.update(state="pending_barrier", pending={k: v for k, v in active["active"].items() if k != "activatedAt"})
        self.runner.command = Mock(side_effect=[pending, active])
        with patch.object(acceptance.time, "sleep") as sleep:
            self.assertEqual(self.runner.wait_notes_assignment(self.console, self.job), acceptance.KIND_CONTROLLER)
        sleep.assert_called_once()
        self.assertEqual(self.runner.command.call_args_list, [call(
            self.console, ANY, "get", "assignment", "--env", self.job_ref, "-o", "json", notices=None, timeout=ANY
        )] * 2)
        for status in ({**active, "address": self.address}, {**active, "lastGeneration": "2"},
                       {**active, "active": {**active["active"], "controllerSubjectId": "sva" + "7" * 17}}):
            with self.subTest(status=status):
                self.runner.command = Mock(return_value=status)
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.wait_notes_assignment(self.console, self.job)
                self.runner.command.assert_called_once()
        for both in ({**active, "pending": pending["pending"]}, {**pending, "active": active["active"]}):
            with self.subTest(state=both["state"]), patch.object(acceptance.time, "sleep") as sleep:
                self.runner.command = Mock(side_effect=[both, active])
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.wait_notes_assignment(self.console, self.job)
                self.runner.command.assert_called_once()
                sleep.assert_not_called()

    def test_migration_rejects_a_preview_for_any_other_saved_target_before_approval(self):
        for field in self.preview:
            with self.subTest(field=field):
                self.prepare_migration()
                self.replies[self.preview_command] = {**self.preview, field: "different"}
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "migration preview"):
                    self.migrate()
                self.assertEqual(self.runner.command.call_args.args[2:], self.preview_command)
                self.runner.observe.assert_not_called()

    def test_migration_rejects_foreign_or_expired_approval_before_observation(self):
        for bad in (dict(environmentId=self.env), dict(targetDigest=self.spec_digest),
                    dict(decisionId="c4f89570-b814-49c0-99af-451b2ca8da0e"),
                    dict(expiresAt="2026-12-20T10:00:59Z"), dict(issuedAt="2026-12-20T10:01:01Z")):
            with self.subTest(bad=bad):
                self.prepare_migration()
                self.replies[self.approve_command] = {**self.approval, **bad}
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "migration approval"):
                    self.migrate()
                self.runner.observe.assert_not_called()

    def test_migration_requires_both_observations_of_the_exact_job_completed_after_approval(self):
        reported_image = {"imageDigest": self.image_digest, "runtimeImageDigest": self.runtime_digest}
        for evidence in ("lastObservation", "lastVerified"):
            for container, field, wrong in (
                ("evidence", "specRevision", "2"), ("evidence", "assignmentGeneration", "0"),
                ("evidence", "readyComponents", []), ("component", "state", "running"),
                ("component", "runKey", "notes-schema-002"), ("component", "kind", "worker"),
                ("component", "expectedImageDigest", self.spec_digest),
                ("component", "observedImages", [{**reported_image, "imageDigest": self.spec_digest}]),
                ("component", "observedImages", [{"imageDigest": self.image_digest}]),
                ("component", "observedImages", [{**reported_image, "runtimeImageDigest": "sha256:invalid"}]),
                ("component", "observedImages", [reported_image, reported_image]),
                ("component", "observedImages", [reported_image, {**reported_image, "imageDigest": self.spec_digest}]),
                ("component", "jobCompletedAt", "2026-12-20T09:59:59Z"),
                ("component", "jobCompletedAt", "2026-12-20T10:03:01Z"),
            ):
                with self.subTest(evidence=evidence, field=field, wrong=wrong):
                    self.prepare_migration()
                    status = deepcopy(self.job_status)
                    row = status[evidence]
                    (row if container == "evidence" else row["components"][0])[field] = wrong
                    self.runner.observe.return_value = status
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, "migration status"):
                        self.migrate()
                    self.runner.verify_notes_migration_logs.assert_not_called()

    def migration_log_page(self, *entries):
        issued = acceptance.verified_instant(self.approval["issuedAt"])
        observed = acceptance.verified_instant(self.job_status["lastVerified"]["observedAt"])
        return dict(start=int(issued.timestamp()), end=int(observed.timestamp()) + 1, limit=100, events=list(entries))

    def migration_log_event(self, **changes):
        return dict({
            "podName": "iori-job-fixture", "container": "app", "stream": "stderr", "timestamp": "2026-12-20T10:01:59Z",
            "message": "2026/12/20 10:01:59 iori-notes migration committed",
        }, **changes)

    def verify_migration_logs(self):
        self.runner.verify_notes_migration_logs(
            self.console, self.job_env, self.env, acceptance.verified_instant(self.approval["issuedAt"]),
            acceptance.verified_instant(self.job_status["lastVerified"]["observedAt"]),
        )

    def test_migration_logs_poll_for_the_exact_job_marker_then_read_the_same_application_window(self):
        event = self.migration_log_event()
        self.console.reply.side_effect = [
            self.migration_log_page(),
            self.migration_log_page({**event, "message": event["message"] + " suffix"}, {**event, "stream": "stdout"}),
            self.migration_log_page(event),
            self.migration_log_page(self.migration_log_event(podName="notes-web", message="ordinary app log")),
        ]
        with patch.object(acceptance.time, "sleep") as sleep:
            self.verify_migration_logs()
        page = self.migration_log_page()
        args = ("--source", "app", "--start", str(page["start"]), "--end", str(page["end"]), "--limit", "100", "-o", "json")
        self.assertEqual(self.console.command.call_args_list, [
            call("logs", self.job_ref, *args, timeout=15),
            call("logs", self.job_ref, *args, timeout=15),
            call("logs", self.job_ref, *args, timeout=15),
            call("logs", "env/" + self.env, *args, timeout=15),
        ])
        self.assertEqual(self.console.reply.call_args_list, [call(timeout=45, notices=None)] * 4)
        self.assertEqual(sleep.call_args_list, [call(5)] * 2)

    def test_migration_logs_include_the_last_second_only_once_it_has_ended(self):
        page = self.migration_log_page(self.migration_log_event())
        self.console.reply.side_effect = [page, self.migration_log_page()]
        end = page["end"]
        with (patch.object(acceptance.time, "time", side_effect=[end - 0.25, end]),
              patch.object(acceptance.time, "sleep") as sleep):
            self.verify_migration_logs()
        sleep.assert_called_once_with(0.25)
        self.assertEqual(self.console.command.call_count, 2)

    def test_migration_logs_require_a_complete_application_response_without_disclosing_logs(self):
        event = self.migration_log_event()
        private = "private fixture output"
        for page, expected in (
            (self.migration_log_page(self.migration_log_event(message=event["message"] + private)), "marker appeared"),
            (self.migration_log_page(*[self.migration_log_event(message=private)] * 100), "reached its limit"),
            ({**self.migration_log_page(self.migration_log_event(message=private)), "end": 0}, "invalid Notes application log page"),
            ({"error": private}, "invalid Notes application log page"),
        ):
            with self.subTest(expected=expected):
                self.console.reply.side_effect = [self.migration_log_page(event), page]
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, expected) as error:
                    self.verify_migration_logs()
                self.assertNotIn(private, str(error.exception))
                self.assertNotIn(event["message"], str(error.exception))

    def test_migration_logs_stop_polling_when_the_deadline_expires(self):
        self.console.reply.return_value = self.migration_log_page()
        with (patch.object(acceptance.time, "monotonic", side_effect=(0, 0, 0, 210)),
              patch.object(acceptance.time, "sleep") as sleep,
              self.assertRaisesRegex(acceptance.AcceptanceFailure, "timed out checking the Notes migration")):
            self.verify_migration_logs()
        self.console.command.assert_called_once()
        sleep.assert_not_called()

    def test_three_browser_mfa_logins_are_required_for_the_same_notes_user(self):
        runner, browser = acceptance.Acceptance(), Mock()
        runner.scenario = "notes"
        subject = "user:usr" + "6" * 17
        expiry = "2099-12-20T10:10:00Z"
        credential = dict(source="browser", state="verified", subjectId=subject, expiresAt=expiry, acr="2")
        status = dict(profile="default", verification="local", iori=credential, registration=credential, vault=credential)
        runner.command = Mock(return_value=status)
        runner.team_read = Mock(side_effect=[{"accounts": [{"accountId": self.account, "name": "personal"}]},
                                             {"projects": [{"accountId": self.account, "projectId": self.project,
                                                            "accountName": "personal", "name": "default"}]}])
        login_prompts = [f"Open {origin}/authorize\nConfirm the browser sign-in with code login-{name}.\n".encode()
                         for name, origin in acceptance.PORTALS]
        self.console.expect.side_effect = [b"iori> ", *login_prompts]
        self.console.reply.return_value = {"profile": "default", "expiresAt": expiry}
        with (redirect_stdout(io.StringIO()), patch.object(acceptance, "running", return_value=nullcontext(Mock())),
              patch.object(acceptance, "AdminStream", return_value=self.console)):
            with runner.open_console(("client",), browser) as stream:
                self.assertEqual(runner.admin_context_identity(stream, portals=acceptance.PORTALS),
                                 (subject, self.account, self.project))
                for portal in ("iori", "registration", "vault"):
                    for bad in (dict(acr="1"), dict(subjectId="user:usr" + "8" * 17), dict(state="not-signed-in")):
                        with self.subTest(portal=portal, bad=bad):
                            runner.command.return_value = {**status, portal: {**credential, **bad}}
                            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "same MFA browser user"):
                                runner.admin_context_identity(stream, portals=acceptance.PORTALS)
        self.assertEqual(self.console.command.call_args_list, [
            call("auth", "login", "--acr", "2", timeout=15),
            call("auth", "login", "--acr", "2", "--registration", timeout=15),
            call("auth", "login", "--acr", "2", "--vault", timeout=15),
            call("exit"),
        ])
        self.assertEqual(browser.approve.call_args_list, [
            call(origin + "/authorize", "login-" + name, origin, deadline=None) for name, origin in acceptance.PORTALS
        ])

    def test_notes_checks_the_new_job_then_writes_once_and_reads_the_same_record_through_rollback(self):
        runner, console = self.runner, self.console
        token = "deadbeef" * 8
        config, secret = "icf-" + "8" * 17, "ise-" + "9" * 17
        context = dict(profile="default", accountId=self.account, projectId=self.project)
        principal = "usr" + "6" * 17
        runner.admin_context_identity = Mock(return_value=("user:" + principal, self.account, self.project))
        runner.use_admin_context = Mock(return_value=context)
        runner.reserve_application = Mock(return_value=({"response": {"initialEnvironment": self.address}}, ()))
        runner.register_reservation = Mock(return_value={"operation": {"principalId": principal}})
        runner.assign_initial_environment = Mock()
        runner.wait_notes_assignment = Mock(return_value=acceptance.KIND_CONTROLLER)
        runner.verify_undeclared = Mock()
        runner.import_notes = Mock(return_value=self.image)
        runner.wait_database_order = Mock(return_value=self.source)
        runner.run_notes_migration = Mock()
        runner.service_account_uid = Mock(return_value="enrolled-workload-uid")
        runner.verify_database_controller = Mock()
        runner.managed_https_backend_uids = Mock(return_value=("namespace-uid", "deployment-uid"))
        runner.create_notes_item = Mock(side_effect=[config, secret])
        runner.update_notes_marker = Mock()
        runner.verify_notes_observation = Mock()
        reservation = {"id": "ior" + "7" * 17, "done": True, "response": {"environment": self.job}}
        destination_grants = [dict(roleId=role, bindingId="acb" + str(number) * 17, projectId=self.project,
                                   targets=[{"type": "iori.environment", "id": self.job_env}])
                              for number, role in enumerate(("role02c272c55c094e54", "rol862867c9af78ae1ff"), start=1)]
        spec = {"schemaVersion": "2", "databaseRequests": [{"id": "notes-db", "class": "postgres-small"}]}
        order = {**spec, "components": [{"componentId": "app", "kind": "worker", "image": self.image,
                                         "replicas": 1, "suspended": True}]}
        bindings = [dict(envName=env_name, kind=kind, key=key, ref={"id": ref, "version": version})
                    for env_name, kind, key, ref, version in (
                        ("APP_MARKER", "config", "marker", config, "1"),
                        ("APP_WRITE_TOKEN", "secret", "write_token", secret, "1"),
                        ("DATABASE_CA", "database", "ca", self.source, self.version),
                        ("DATABASE_URL", "database", "dsn", self.source, self.version),
                    )]
        declaration = {**spec, "components": [{"componentId": "app", "kind": "web", "image": self.image, "replicas": 1,
                                               "containerPort": 8080, "readinessProbe": {"port": 8080, "path": "/readyz"},
                                               "bindings": bindings}]}
        edited = deepcopy(declaration)
        edited["components"][0]["bindings"][0]["ref"]["version"] = "2"
        env_ref = "env/" + self.env
        console.reply_body.side_effect = [
            json.dumps(order, indent=2).encode() + f"\nApply the PostgreSQL order.\napply {env_ref} -f FILE --if-empty\n".encode(),
            json.dumps(declaration, indent=2).encode() + f"\nApply the Notes workload.\napply {env_ref} -f FILE --if-revision 1 --wait\n".encode(),
            json.dumps(declaration, indent=2).encode() + (f"\nIori declaration {env_ref} revision 2.\n"
                "Use --if-revision 2 when applying edits to this declaration.\n").encode(),
        ]
        note_id = "A" * 26
        note_ref = note_id + "@sha256:" + "e" * 64
        url = "https://fixture.test/readyz"
        def note_receipt(revision):
            return dict(url=url, revision=revision, httpStatus=200, markerMatched=True, noteId=note_id, noteRef=note_ref)

        runner.observe = Mock(return_value={"address": self.address})
        runner.current_web_target = Mock()
        runner.verify_managed_https = Mock(return_value=url)
        runner.history_digest = Mock(side_effect=[self.spec_digest, self.target, self.spec_digest])
        runner.write_revision = Mock(side_effect=[self.replace_receipt(self.address, str(i)) for i in range(1, 5)])
        replies = {
            ("context", "use", "--app", "app/" + self.app, "-o", "json"): dict(context, applicationId=self.app),
            ("context", "current", "-o", "json"): dict(context, applicationId=self.app),
            ("env", "create", "--app", self.app, "--name", "migration", "--reserve-only", "--intent-file", "second.intent.json"):
                {"operation": reservation},
            ("operation", "get", "--id", reservation["id"]): {"operation": reservation},
            ("project", "grant", "--project", self.project, "--confirm", self.project, "--reservation", reservation["id"],
             "--app", self.app): {"grants": destination_grants},
            ("get", "assignment", "--env", self.job_env, "-o", "json"):
                {"address": self.job, "state": "not_requested", "lastGeneration": "0"},
        }
        grants = {}
        for number, kind, item in ((1, "config", config), (2, "secret", secret), (3, "database", self.source)):
            target = ("--app", "app/" + self.app, "--env", env_ref, "--" + kind,
                      "notes-db" if kind == "database" else f"{kind}/{item}")
            binding = dict(environmentId=self.env, projectId=self.project, roleId=acceptance.WORKLOAD_USE_ROLE,
                           status="ACTIVE", bindingId="acb" + str(number) * 17, serviceAccountId="sva" + "7" * 17,
                           target={"type": "iori." + kind, "id": item})
            if kind == "database":
                binding["databaseVersion"] = self.version
            grants[kind] = dict(binding, operationId="iop" + str(number) * 17)
            replies[("workload", "grant", *target)] = grants[kind]
            replies[("workload", "get", *target)] = binding
        web = ("web", "check", "--env", self.env, "--component", "app")
        writes = ("--notes-token-file", "notes-token")
        reads = ("--note-ref", note_ref)
        replies[(*web, "--expect-marker", "notes-v1", *writes)] = note_receipt("2")
        note_reads = iter((marker, note_receipt(revision)) for marker, revision in
                          (("notes-v1", "2"), ("notes-v2", "3"), ("notes-v1", "4")))
        def read_command(_, phase, *args, **options):
            if args[:len(web)] == web and args[-2:] == reads:
                marker, receipt = next(note_reads)
                self.assertEqual(args, (*web, "--expect-marker", marker, *reads))
                return receipt
            return replies[args]

        runner.command = Mock(side_effect=read_command)
        steps = Mock()
        for name in ("admin_context_identity", "register_reservation", "command", "run_notes_migration",
                     "update_notes_marker", "write_revision", "verify_managed_https"):
            steps.attach_mock(getattr(runner, name), name)
        steps.attach_mock(console.put_notes_token, "put_notes_token")
        steps.attach_mock(console.command, "console_command")
        steps.attach_mock(console.put, "put")
        output, errors = io.StringIO(), io.StringIO()
        with (patch.object(acceptance.secrets, "token_hex", return_value=token),
              redirect_stdout(output), redirect_stderr(errors)):
            runner.deploy(console, {"accountId": self.account, "projectId": self.project})
        runner.admin_context_identity.assert_called_once_with(console, portals=acceptance.PORTALS)
        registration = call.register_reservation(console, self.job, "second.intent.json")
        job_read = call.command(console, ANY, "get", "assignment", "--env", self.job_env, "-o", "json", notices=None)
        migration = call.run_notes_migration(console, self.address, self.job, self.image, self.source,
                                            self.version, acceptance.KIND_CONTROLLER)
        self.assertLess(steps.mock_calls.index(registration), steps.mock_calls.index(job_read))
        self.assertLess(steps.mock_calls.index(job_read), steps.mock_calls.index(migration))
        runner.wait_database_order.assert_called_once_with(console, self.address, "1")
        self.assertEqual(runner.verify_database_controller.call_args_list, [
            call(self.address, revision, grants["database"], "enrolled-workload-uid") for revision in ("2", "4")
        ])
        revision_writes = {
            "1": call.write_revision(console, ANY, "apply", env_ref, "-f", "notes-order.json", "--if-empty",
                                     intent="notes-order.intent.json", timeout=110),
            "2": call.write_revision(console, ANY, "apply", env_ref, "-f", "notes-application.json", "--if-revision", "1",
                                     intent="notes-application.intent.json", timeout=110),
            "3": call.write_revision(console, ANY, "apply", env_ref, "-f", "notes-update.json", "--if-revision", "2",
                                     intent="notes-update.intent.json", timeout=110),
            "4": call.write_revision(console, ANY, "rollback", "--env", self.env, "--to", "2",
                                     intent="notes-rollback.intent.json", timeout=110),
        }
        self.assertEqual(console.put.call_args_list, [call("notes-order.json", order), call("notes-application.json", declaration),
                                                     call("notes-update.json", edited)])
        self.assertEqual(console.command.call_args_list, [
            call("spec", "render", "notes", env_ref, "--stage", "order", "-o", "json"),
            call("spec", "render", "notes", env_ref, "--stage", "application", "--config", "config/" + config,
                 "--secret", "secret/" + secret, "--config-version", "1", "--secret-version", "1", "-o", "json"),
            call("spec", "export", env_ref),
        ])
        expected = [revision_writes["1"]]
        previous = b""
        for revision, marker in (("2", b"notes-v1"), ("3", b"notes-v2"), ("4", b"notes-v1")):
            if revision == "2":
                expected.append(migration)
            elif revision == "3":
                expected.append(call.update_notes_marker(console, self.address, config, "notes-v2"))
            expected.append(revision_writes[revision])
            body = b'{"marker":"' + marker + b'","status":"ready"}\n'
            expected.append(call.verify_managed_https(console, self.address, revision, body, runner.current_web_target.return_value,
                backend_uids=None if revision == "2" else runner.managed_https_backend_uids.return_value,
                path="/readyz", component="app", previous_marker=previous))
            if revision == "2":
                expected.extend([call.put_notes_token(token), call.command(console, ANY, *web, "--expect-marker", marker.decode(), *writes)])
            expected.append(call.command(console, ANY, *web, "--expect-marker", marker.decode(), *reads))
            previous = body
        flow_steps = {"run_notes_migration", "update_notes_marker", "write_revision", "verify_managed_https", "put_notes_token"}
        actual = [step for step in steps.mock_calls if step[0] in flow_steps
                  or (step[0] == "command" and step.args[2:4] == ("web", "check"))]
        self.assertEqual(actual, expected)
        runner.create_notes_item.assert_any_call(console, self.address, "secret", "notes-writer", "write_token", token)
        runner.update_notes_marker.assert_called_once_with(console, self.address, config, "notes-v2")
        runner.verify_notes_observation.assert_called_once_with(console, self.address, "4")
        self.assertNotIn(token, repr(runner.command.mock_calls + console.command.mock_calls + console.put.mock_calls))
        self.assertNotIn(token, output.getvalue() + errors.getvalue())

    def test_existing_note_reads_refuse_a_changed_identity_digest_route_or_revision(self):
        url = "https://fixture.test/readyz"
        note_id = "A" * 26
        note_ref = note_id + "@sha256:" + "e" * 64
        receipt = dict(url=url, revision="3", httpStatus=200, markerMatched=True, noteId=note_id, noteRef=note_ref)
        for change in (dict(noteRef=note_ref[:-1] + "f"), dict(noteId="B" * 26), dict(revision="2"),
                       dict(url="https://other.test/readyz"), dict(httpStatus=201), dict(token="private"),
                       dict(markerMatched=False), dict(markerMatched=1), dict(markerMatched=None)):
            with self.subTest(change=change):
                self.runner.command = Mock(return_value={**receipt, **change})
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "Notes record identity"):
                    self.runner.check_notes_record(self.console, self.env, "3", url, "--note-ref", note_ref, marker="notes-v2")
                self.runner.command.assert_called_once_with(self.console, ANY, "web", "check", "--env", self.env,
                                                             "--component", "app", "--expect-marker", "notes-v2", "--note-ref", note_ref)

    def test_notes_web_check_rejects_invalid_flags_and_raw_tokens_before_console_dispatch(self):
        token = "deadbeef" * 8
        invalid_requests = (
            ("--notes-token", token), ("--notes-token-file", token), ("--notes-token-file", "other-file"),
            ("--note-ref", token), ("--note-ref", "a" * 26 + "@sha256:" + "e" * 64),
            ("--note-ref", "A" * 26 + "@sha256:" + "g" * 64),
        )
        for flag, value in invalid_requests:
            with self.subTest(flag=flag):
                self.runner.command = Mock(return_value={})
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    self.runner.check_notes_record(self.console, self.env, "2", "https://fixture.test/readyz", flag, value, marker="notes-v1")
                self.runner.command.assert_not_called()
                self.assertNotIn(token, str(error.exception))

    def test_notes_token_uses_private_input_and_a_reflected_token_is_never_reported(self):
        token = "deadbeef" * 8
        stream = acceptance.AdminStream.__new__(acceptance.AdminStream)
        trace = Mock()
        for name in ("command", "expect", "send", "reply_body"):
            setattr(stream, name, getattr(trace, name))
        stream.reply_body.return_value = b""
        stream.put_notes_token(token)
        self.assertEqual(trace.mock_calls, [call.command("put", "notes-token"), call.expect(acceptance.PUT_PROMPT),
                                            call.send(token + "\n."), call.reply_body(timeout=15)])
        stream.reply_body.return_value = token.encode() + b"\n"
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "private Notes token file was not written") as error:
            stream.put_notes_token(token)
        self.assertNotIn(token, str(error.exception))
        trace.reset_mock()
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "invalid synthetic Notes token"):
            stream.put_notes_token(token + "\nexit")
        self.assertEqual(trace.mock_calls, [])

    def test_notes_secret_passes_the_raw_token_only_as_a_private_file_value(self):
        token = "deadbeef" * 8
        secret = "ise-" + "9" * 17
        created = "ior" + "7" * 17
        actor = "usr" + "6" * 17

        def operation(operation_id, receipt_type, **receipt):
            return {"operation": {"id": operation_id, "done": True, "principalType": "user", "principalId": actor,
                                  "createdBy": actor, "response": {
                                      "@type": "type.googleapis.com/kacho.cloud.iori.v1." + receipt_type, **receipt,
                                  }}}

        self.runner.command = Mock(return_value=operation(created, "VaultItemMutationReceipt", result="created", item={
            "address": self.address, "kind": "secret", "id": secret, "name": "notes-writer", "version": "1",
            "registration": "pending", "keys": ["write_token"],
        }))
        self.runner.retry_catalog_command = Mock(return_value=operation(
            "ior" + "8" * 17, "VaultItemRegistrationReceipt", address=self.address, kind="secret",
            itemId=secret, createOperationId=created,
        ))
        self.assertEqual(self.runner.create_notes_item(self.console, self.address, "secret", "notes-writer",
                                                        "write_token", token), secret)
        self.console.put.assert_called_once_with("notes-writer-v1.json", {"write_token": token})
        self.console.command.assert_not_called()
        self.runner.command.assert_called_once_with(
            self.console, ANY, "secret", "create", "--env", self.env, "--name", "notes-writer",
            "--values-file", "notes-writer-v1.json", "--intent-file", "notes-writer-v1.intent.json",
            timeout=acceptance.VAULT_MUTATION_TIMEOUT, notices=acceptance.VAULT_MUTATION_NOTICE,
        )
        self.runner.retry_catalog_command.assert_called_once_with(self.console, ANY, "secret", "confirm-registration",
                                                                  "--operation", created)


class WorkerSpecTest(unittest.TestCase):
    def test_delivery_reads_only_the_ready_replica_of_the_bound_revision(self):
        check = acceptance.Acceptance()
        check.kubectl = ("kubectl",)
        check.carrier = "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@sha256:" + "b" * 64

        def pod(name, revision="2", generation="1", env="env", phase="Running", ready="True"):
            return {
                "metadata": {"name": name, "uid": "uid-" + name,
                             "labels": {"iori.pro-robotech.io/environment-id": env},
                             "annotations": {"iori.pro-robotech.io/spec-revision": revision,
                                             "iori.pro-robotech.io/assignment-generation": generation,
                                             "iori.pro-robotech.io/delivery-material-digest": "sha256:" + "a" * 64,
                                             "iori.pro-robotech.io/delivery-config-map": "config",
                                             "iori.pro-robotech.io/delivery-token-audience": "profile",
                                             "iori.pro-robotech.io/delivery-federation-token-audience": acceptance.KANAME,
                                             "iori.pro-robotech.io/vault-delivery": "kaname-jwt"}},
                "spec": {"serviceAccountName": "app", "automountServiceAccountToken": False,
                         "volumes": [{"name": "iori-delivery-input",
                                      "projected": {"defaultMode": 288, "sources": [
                                          {"configMap": {"name": "config", "items": [
                                              {"key": "delivery.json", "path": "delivery.json"},
                                              {"key": "delivery-owner-ca.pem", "path": "delivery-owner-ca.pem"}]}},
                                          {"downwardAPI": {"items": [
                                              {"path": "pod.uid", "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.uid"}},
                                              {"path": "pod.name", "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.name"}}]}},
                                          {"serviceAccountToken": {"path": "token", "audience": "profile", "expirationSeconds": 600}},
                                          {"serviceAccountToken": {"path": "federation-token", "audience": acceptance.KANAME,
                                                                   "expirationSeconds": 600}}]}},
                                     {"name": "launcher-bin", "emptyDir": {}},
                                     {"name": "vault-secrets", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}],
                         "initContainers": [{"name": "iori-launch-init", "image": check.carrier, "command": ["/iori-launch"],
                                             "args": ["--install", "--prepare-values", "/run/iori/delivery/delivery.json",
                                                      "sha256:" + "a" * 64],
                                             "volumeMounts": [
                                                 {"name": "launcher-bin", "mountPath": "/out"},
                                                 {"name": "iori-delivery-input", "mountPath": "/run/iori/delivery", "readOnly": True},
                                                 {"name": "vault-secrets", "mountPath": "/vault/secrets"}]}],
                         "containers": [{"name": "app", "image": "image", "command": ["/opt/iori-launch-bin/iori-launch"],
                                         "args": ["--value-file", "SMOKE_CONFIG=1:/vault/secrets/prepared/config", "--", "/app"],
                                         "volumeMounts": [
                                             {"name": "launcher-bin", "mountPath": "/opt/iori-launch-bin", "readOnly": True},
                                             {"name": "vault-secrets", "mountPath": "/vault/secrets", "readOnly": True}]}]},
                "status": {"phase": phase, "conditions": [{"type": "Ready", "status": ready}],
                           "initContainerStatuses": [{"name": "iori-launch-init", "imageID": check.carrier,
                                                       "state": {"terminated": {"exitCode": 0}}}]},
            }

        items = [pod("old", revision="1"), pod("superseded", generation="2"), pod("elsewhere", env="other"),
                 pod("stopped", phase="Succeeded"), pod("starting", ready="False")]
        with patch.object(check, "read_kube", return_value={"items": items}), patch.object(check, "phase"), \
                patch.object(acceptance, "output", return_value=b"iori-bindings-ok\n") as log:
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "no Pod successfully delivered"):
                check.verify_delivery("account", "app", "env", "2", "image")
            log.assert_not_called()
            items.append(pod("current"))
            items[-1]["spec"]["containers"][0]["args"] = ["--", "/bin/sleep", "3600"]
            check.verify_delivery("account", "app", "env", "2", "image", bound=False)
            log.assert_not_called()
            with self.assertRaises(acceptance.AcceptanceFailure):
                check.verify_delivery("account", "app", "env", "2", "image")
            items[-1] = pod("current")
            check.verify_delivery("account", "app", "env", "2", "image")
            log.assert_called_once_with("kubectl", "logs", "-n", "account", "current", "-c", "app", "--tail=8")

            items.append(pod("second"))
            items[-1]["status"]["initContainerStatuses"][0]["imageID"] = "docker-pullable://" + check.carrier
            expected = frozenset(("uid-current", "uid-second"))
            self.assertEqual(check.verify_delivery("account", "app", "env", "2", "image", replicas=2), expected)
            for change in (
                lambda p: p["metadata"].update(uid="uid-current"),
                lambda p: p["metadata"]["annotations"].update({"iori.pro-robotech.io/delivery-config-map": "other"}),
                lambda p: p["spec"].update(serviceAccountName="other"),
                lambda p: p["spec"].update(automountServiceAccountToken=True),
                lambda p: p["spec"]["containers"][0].update(volumeMounts=[{"name": "iori-delivery-input"}]),
                lambda p: p["status"]["conditions"][0].update(status="False"),
                lambda p: p["status"]["initContainerStatuses"][0]["state"]["terminated"].update(exitCode=1),
                lambda p: p["status"]["initContainerStatuses"][0].update(imageID="other"),
                lambda p: p["status"]["initContainerStatuses"][0].update(imageID="docker-pullable://other@" + check.carrier.split("@")[1]),
                lambda p: p["status"]["initContainerStatuses"][0].update(imageID=check.carrier.split("@")[1]),
                lambda p: p["status"]["initContainerStatuses"].pop(0),
                lambda p: p["spec"]["initContainers"][0].update(image="other"),
                lambda p: p["spec"]["initContainers"][0]["args"].pop(),
                lambda p: p["spec"]["initContainers"].append({"name": "iori-delivery"}),
                lambda p: p["spec"]["initContainers"][0]["volumeMounts"][1].update(readOnly=False),
                lambda p: p["spec"]["containers"][0]["volumeMounts"][1].update(readOnly=False),
                lambda p: p["spec"]["containers"][0].update(command=["/app"]),
                lambda p: p["spec"]["volumes"][0]["projected"]["sources"].pop(),
                lambda p: p["spec"]["volumes"][0]["projected"]["sources"][-1]["serviceAccountToken"].update(audience="profile"),
                lambda p: p["spec"]["volumes"][0]["projected"].update(defaultMode=420),
                lambda p: p["spec"]["volumes"][0]["projected"]["sources"][0]["configMap"].update(name="other"),
                lambda p: p["spec"]["volumes"][1].pop("emptyDir"),
                lambda p: p["spec"]["volumes"][2]["emptyDir"].pop("medium"),
                lambda p: p["spec"]["volumes"][2]["emptyDir"].pop("sizeLimit"),
                lambda p: p["metadata"]["annotations"].update({"iori.pro-robotech.io/delivery-federation-token-audience": "other"}),
            ):
                items[-1] = pod("second")
                change(items[-1])
                with self.assertRaises(acceptance.AcceptanceFailure):
                    check.verify_delivery("account", "app", "env", "2", "image", replicas=2)

    def test_scaling_requires_the_original_active_grant(self):
        runner = acceptance.Acceptance()
        grant = dict(bindingId="binding", environmentId="env", serviceAccountId="sa", status="ACTIVE",
                     projectId="project", roleId="role", target={"type": "iori.secret", "id": "item"})
        target = ("--env", "env", "--secret", "item")
        with patch.object(runner, "command", return_value=grant.copy()) as read:
            runner.verify_existing_grant(None, "secret", target, grant)
            self.assertEqual(read.call_args.args[2:], ("workload", "grant", *target, "--binding", "binding"))
            for field in grant:
                read.return_value = {**grant, field: "changed"}
                with self.subTest(field=field), self.assertRaises(acceptance.AcceptanceFailure):
                    runner.verify_existing_grant(None, "secret", target, grant)
        scaled, = acceptance.worker_spec("image", bindings=[{"envName": "SMOKE_CONFIG"}], replicas=2)["components"]
        self.assertEqual(scaled["replicas"], 2)

    def test_first_revision_runs_without_delivery(self):
        worker, = acceptance.worker_spec("image")["components"]
        self.assertNotIn("bindings", worker)
        self.assertNotIn("readinessProbe", worker)
        self.assertEqual(worker["command"]["values"], ["/bin/sleep"])

    def test_delivery_requires_both_versions_before_serving_readiness(self):
        bindings = [{"envName": name} for name in ("SMOKE_SECRET", "SMOKE_CONFIG")]
        worker, = acceptance.worker_spec("image", bindings=bindings)["components"]
        self.assertEqual(worker["bindings"], bindings)
        self.assertEqual(worker["readinessProbe"], {"port": 8080, "path": "/ready"})
        self.assertEqual(worker["command"]["values"], ["/bin/sh"])
        flags, script, name, *command = worker["args"]["values"]
        self.assertEqual(flags, "-ec")
        checks, listener = script.split("unset SMOKE_SECRET SMOKE_CONFIG; ")
        self.assertIn('test "${#SMOKE_SECRET}" -eq 32;', checks)
        self.assertIn('test "${#SMOKE_CONFIG}" -eq 8;', checks)
        self.assertNotIn("SMOKE_", listener)
        self.assertLess(listener.index("iori-bindings-ok"), listener.index('exec "$@"'))
        self.assertEqual(name, "readiness")
        self.assertEqual(command, acceptance.readiness_listener(""))


class PrivateConsoleCleanupTest(unittest.TestCase):
    def test_plain_deployments_do_not_open_or_renew_the_vault_portal(self):
        for scenario in ("web", "web-update", "promote", "job", "worker", "catalog", "revocation"):
            with self.subTest(scenario=scenario), redirect_stdout(io.StringIO()):
                runner, console = acceptance.Acceptance(), Mock()
                runner.scenario, runner.sign_in = scenario, Mock()
                expected = acceptance.PORTALS[:2] if scenario in ("web", "web-update", "promote", "job") else acceptance.PORTALS
                with patch.object(acceptance, "running", return_value=nullcontext(Mock())), \
                        patch.object(acceptance, "AdminStream", return_value=console):
                    with runner.open_console(("client",), object()) as stream:
                        self.assertEqual(runner.sign_in.call_args_list, [call(console, *portal) for portal in expected])
                        runner.sign_in.reset_mock()
                        console.reply.return_value = {"projects": []}
                        runner.command(stream, "read projects", "project", "list")
                        self.assertEqual(runner.sign_in.call_args_list,
                                         [call(console, *portal, deadline=None) for portal in expected])

    def test_failed_assertion_releases_the_session_only_at_an_idle_prompt(self):
        for prompt in (True, False):
            process, console = Mock(), Mock()
            console.at_prompt = prompt
            process.wait.return_value = 4
            runner = acceptance.Acceptance()
            with self.subTest(prompt=prompt), redirect_stdout(io.StringIO()), \
                    patch.object(acceptance, "running", return_value=nullcontext(process)), \
                    patch.object(acceptance, "AdminStream", return_value=console):
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "first failure"):
                    with runner.open_console(("client",), object(), portals=()):
                        runner.phase("check recipient")
                        raise acceptance.AcceptanceFailure("first failure")
                self.assertEqual(runner.stage, "check recipient")
                if prompt:
                    console.command.assert_called_once_with("exit")
                    process.wait.assert_called_once_with(timeout=10)
                else:
                    console.command.assert_not_called()
                    process.wait.assert_not_called()

    def test_cleanup_failure_never_replaces_the_original_denial_or_prints_untrusted_text(self):
        runner = acceptance.Acceptance()

        def revoke(_failed):
            runner.phase("revoke viewer")
            raise ValueError("private material")

        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "hidden application"):
                with runner.checked_cleanup(revoke):
                    runner.phase("verify viewer")
                    raise acceptance.AcceptanceFailure("hidden application")
        self.assertEqual(runner.stage, "verify viewer")
        self.assertEqual(errors.getvalue(), "RECOVERY FAILED revoke viewer ValueError\n")
        with self.assertRaises(ValueError), redirect_stdout(io.StringIO()):
            with runner.checked_cleanup(revoke):
                pass


class AdminStreamTest(unittest.TestCase):
    revision_intent = b"Iori intent file /work/tunnel-20/session-30/bound.intent.json\n"
    revision_503 = b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)\n"
    request_id = b"Iori request ID 00000000-0000-4000-8000-000000000027\n"
    binding_id = "acb00000000000000001"
    binding_notice = b"Kaname workload binding " + binding_id.encode() + b"\n"

    def test_an_input_request_is_not_an_idle_prompt(self):
        stream, writer = self.stream()
        writer.write(b"iori> ")
        stream.expect(acceptance.CONSOLE_PROMPT)
        self.assertTrue(stream.at_prompt)
        writer.write(b"Kaname password required on stdin.\n")
        stream.expect(acceptance.PASSWORD_PROMPT)
        self.assertFalse(stream.at_prompt)

    def test_grant_failures_identify_only_the_failed_step(self):
        for marker, expected in acceptance.GRANT_FAILURES.items():
            with self.subTest(marker=marker):
                stream, writer = self.stream()
                writer.write(b"Kaname workload binding acb00000000000000001\n" +
                             marker + b" private diagnostic\niori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.COMMAND_NOTICE)
                self.assertEqual(str(error.exception), expected)

    def test_exact_grant_reports_the_stock_503_without_resending(self):
        target = ("workload", "grant", "--app-intent", "first.intent.json", "--env", "ien-00000000000000001",
                  "--secret", "ise-00000000000000001")
        for command, message in (
            ((*target, "--binding", self.binding_id),
             "Iori dependency unavailable during workload grant verification (HTTP 503)"),
            (target, "expected one JSON response from the console"),
            (("workload", "revoke", *target[2:], "--binding", self.binding_id),
             "expected one JSON response from the console"),
        ):
            with self.subTest(command=command[:2], has_binding="--binding" in command):
                runner = acceptance.Acceptance()
                stream, writer = self.stream()
                writer.write(self.revision_503 + b'iori> {"status":"ACTIVE"}\niori> ')
                with patch.object(runner, "ensure_sign_in"), patch.object(stream, "command") as send, \
                        redirect_stdout(io.StringIO()), self.assertRaises(acceptance.AcceptanceFailure) as error:
                    runner.command(stream, "check grant", *command)
                self.assertEqual(str(error.exception), message)
                send.assert_called_once_with(*command)
                self.assertEqual(stream.reply(), {"status": "ACTIVE"})

    def test_exact_grant_classifies_preflight_and_binding_failures(self):
        for frame, message in (
            (b"workload commands require the current Kaname registration login at ACR 2\n",
             "workload verification requires Kaname sign-in at ACR 2"),
            (b"invalid current Iori workload enrollment response\n", "Iori returned an invalid current workload enrollment"),
            (b"Iori request transport is unavailable\n", "the workload verification read transport was unavailable"),
            (self.binding_notice + b"Kaname rejected the credential\n",
             "Kaname rejected the workload verification credential (HTTP 401)"),
            (self.binding_notice + b"workload_grant_read_failed during the exact binding GET. Kaname denied the request\n",
             "Kaname denied the workload verification read (HTTP 403)"),
            (self.binding_notice + b"workload_grant_read_failed during the exact binding GET. private diagnostic\n",
             "the exact Kaname workload binding could not be read"),
            (self.binding_notice + b"materialization_pending for the exact ACTIVE workload binding without materializedAt. "
             b"Confirm with --binding. context deadline exceeded\n", "the ACTIVE Kaname binding still has no materializedAt"),
            (self.binding_notice + b"Kaname revoked the exact workload grant\n", "the exact Kaname workload grant was revoked"),
        ):
            with self.subTest(message=message):
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.COMMAND_NOTICE, workload_binding_id=self.binding_id)
                self.assertEqual(str(error.exception), message)

    def test_registration_diagnostic_is_scoped_and_keeps_kaname_details_private(self):
        unavailable = dict(status="ACTIVE", bindingId=self.binding_id, databaseVersionStatus="unavailable",
                           target=dict(type="iori.database", id="db-" + "d" * 64))
        for updates in ({}, {"status": "REVOKED"}, {"databaseVersion": "initial-1"},
                        {"bindingId": "acb" + "2" * 17}, {"target": {"type": "iori.secret"}}):
            with self.subTest(updates=updates):
                stream, writer = self.stream()
                writer.write(b"PostgreSQL registration version is unavailable. private diagnostic\n" +
                             json.dumps(dict(unavailable, **updates)).encode() + b"\niori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.COMMAND_NOTICE, workload_binding_id=self.binding_id)
                expected = ("unrecognized workload binding read reply" if updates else
                            "Kaname confirmed the database grant but could not verify the registration version")
                self.assertEqual(str(error.exception), expected)

    def test_exact_grant_rejects_extra_output_and_unexpected_notices(self):
        success = b'{"status":"ACTIVE"}\n'
        revoked = b"Kaname revoked the exact workload grant\n"
        for frame in (b"private diagnostic\n", self.revision_503[:-1] + b" private diagnostic\n",
                      self.revision_503 + self.request_id, self.revision_503 + success,
                      self.binding_notice + self.revision_503, self.binding_notice + success,
                      self.binding_notice.replace(b"00001", b"00002") + revoked,
                      self.binding_notice + revoked + b"private diagnostic\n", self.binding_notice + self.binding_notice + revoked,
                      success + success):
            stream, writer = self.stream()
            writer.write(frame + b"iori> ")
            with self.assertRaises(acceptance.AcceptanceFailure) as error:
                stream.reply(notices=acceptance.COMMAND_NOTICE, workload_binding_id=self.binding_id)
            self.assertEqual(str(error.exception), "unrecognized workload binding read reply")

        for frame in (b"", self.revision_503.replace(b"\n", b"\r\n")):
            stream, writer = self.stream()
            writer.write(frame + b"iori> ")
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "^incomplete workload binding read reply$"):
                stream.reply(workload_binding_id=self.binding_id)

        stream, writer = self.stream()
        writer.write(success + b"iori> ")
        self.assertEqual(stream.reply(workload_binding_id=self.binding_id), {"status": "ACTIVE"})

    def test_revoked_grant_check_accepts_only_the_exact_refusal(self):
        target = ("--app-intent", "first.intent.json", "--env", "ien-00000000000000001",
                  "--secret", "ise-00000000000000001")
        revoked = b"Kaname revoked the exact workload grant\n"
        cases = {
            "exact revocation": (self.binding_notice + revoked, None),
            "success": (b'{"status":"ACTIVE"}\n', "unexpectedly succeeded after revocation"),
            "dependency unavailable": (self.revision_503, "HTTP 503"),
            "authentication failure": (self.binding_notice + b"Kaname rejected the credential\n", "HTTP 401"),
            "read denied": (self.binding_notice +
                            b"workload_grant_read_failed during the exact binding GET. Kaname denied the request\n",
                            "HTTP 403"),
            "missing binding": (self.binding_notice +
                                b"workload_grant_read_failed during the exact binding GET. Kaname resource was not found\n",
                                "HTTP 404"),
            "different binding": (self.binding_notice.replace(b"00001", b"00002") + revoked, "unrecognized"),
            "missing binding notice": (revoked, "unrecognized"),
            "missing response": (b"", "incomplete"),
            "additional diagnostic": (self.binding_notice + revoked + b"private diagnostic\n", "unrecognized"),
        }
        for case, (frame, failure) in cases.items():
            with self.subTest(case=case):
                runner = acceptance.Acceptance()
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                log = io.StringIO()
                with patch.object(runner, "ensure_sign_in") as sign_in, patch.object(stream, "command") as send, \
                        redirect_stdout(log):
                    grant = {"bindingId": self.binding_id}
                    if failure is None:
                        runner.verify_revoked_grant(stream, "secret", target, grant)
                    else:
                        with self.assertRaisesRegex(acceptance.AcceptanceFailure, failure) as error:
                            runner.verify_revoked_grant(stream, "secret", target, grant)
                        self.assertNotIn("private diagnostic", str(error.exception))
                sign_in.assert_called_once_with(stream, acceptance.PORTALS)
                send.assert_called_once_with("workload", "grant", *target, "--binding", self.binding_id)
                self.assertNotIn("private diagnostic", log.getvalue())

    def stream(self):
        streams = ExitStack()
        self.addCleanup(streams.close)
        reader, writer = os.pipe()
        read_pipe = streams.enter_context(os.fdopen(reader, "rb", buffering=0))
        write_pipe = streams.enter_context(os.fdopen(writer, "wb", buffering=0))
        stdin = streams.enter_context(open(os.devnull, "wb", buffering=0))
        return acceptance.AdminStream(SimpleNamespace(stdin=stdin, stdout=read_pipe)), write_pipe

    def test_reservation_notice_must_match_the_requested_intent_and_completed_json(self):
        op = b"ior00000000000000001"
        prefix = b"Iori intent file /work/tunnel-20/session-30/"
        notice = b"Iori reservation operation " + op + b"\n"
        receipt = b'{"operation":{"id":"' + op + b'","done":true}}\n'
        for intent in ("first.intent.json", acceptance.TEAM_APP_INTENT, "second.intent.json"):
            with self.subTest(intent=intent):
                stream, writer = self.stream()
                writer.write(prefix + intent.encode() + b"\n" + notice + receipt + b"iori> ")
                self.assertEqual(stream.reply(reservation_intent=intent), json.loads(receipt))
        header = prefix + b"first.intent.json\n"
        valid = header + notice + receipt
        for bad in (header + receipt, notice + receipt, header + notice * 2 + receipt,
                    valid.replace(b"first.", b"second."), valid.replace(b"tunnel-20", b".."),
                    valid.replace(op, b"ior00000000000000002", 1), valid.replace(op, b"iorINVALID"),
                    valid.replace(b"true", b"false"), valid.replace(b'"done"', b'"error":null,"done"'),
                    valid.replace(b'"done"', b'"done":true,"done"'), valid + b"untrusted output\n",
                    header + receipt + notice, valid[:-1], valid.replace(b"\n", b"\r\n")):
            with self.subTest(bad=bad):
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.reservation_reply(bad, "first.intent.json")
        stream, writer = self.stream()
        writer.write(valid + b"iori> ")
        with self.assertRaises(acceptance.AcceptanceFailure):
            stream.reply(notices=acceptance.COMMAND_NOTICE)

    def test_keeps_reply_when_prompt_and_receipt_arrive_together(self):
        stream, writer = self.stream()
        writer.write(b"Open https://iori.example.test/cli/v1/sessions/test\n"
                     b"Confirm the browser sign-in with code sample.\n"
                     b'{"profile":"default"}\niori> ')
        prompt = stream.expect(acceptance.LOGIN_PROMPT)
        self.assertEqual(acceptance.LOGIN_PROMPT.search(prompt)[2], b"sample")
        self.assertEqual(stream.reply(), {"profile": "default"})

    def test_timeout_with_partial_output_on_an_open_pipe(self):
        stream, writer = self.stream()
        writer.write(b"partial response")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "timed out waiting for the CLI reply"):
            stream.expect(acceptance.LOGIN_PROMPT, timeout=0.05)

    def test_status_can_retry_only_a_complete_recognized_unavailable_reply(self):
        stream, writer = self.stream()
        writer.write(b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)\n"
                     b"Iori request ID 00000000-0000-4000-8000-000000000000\niori> "
                     b'{"result":"ready"}\niori> ')
        with self.assertRaises(acceptance.StatusUnavailable):
            stream.reply(status_read=True)
        self.assertEqual(stream.reply(status_read=True), {"result": "ready"})

    def test_status_rate_limit_is_terminal_and_uses_a_safe_diagnostic(self):
        for notice in (b"", self.request_id):
            with self.subTest(notice=bool(notice)):
                stream, writer = self.stream()
                writer.write(acceptance.IORI_RATE_LIMITED + b"\n" + notice + b"iori> ")
                with self.assertRaisesRegex(acceptance.StatusRateLimited, r"^Iori status read rate limited \(HTTP 429, RATE_LIMITED\)$") as error:
                    stream.reply(status_read=True)
                self.assertNotIsInstance(error.exception, acceptance.StatusUnavailable)
                self.assertNotIn("request ID", str(error.exception))
        stream, writer = self.stream()
        writer.write(acceptance.IORI_RATE_LIMITED + b"\nprivate fixture contents\niori> ")
        with self.assertRaises(acceptance.AcceptanceFailure) as error:
            stream.reply(status_read=True)
        self.assertNotIsInstance(error.exception, acceptance.StatusRateLimited)
        self.assertNotIn("private fixture contents", str(error.exception))

    def test_cross_account_failure_requires_an_exact_404_frame(self):
        failure = b"Iori request failed (HTTP 404, TARGET_NOT_FOUND)\n"
        for body in (failure, failure + self.request_id):
            with self.subTest(body=body):
                stream, writer = self.stream()
                writer.write(body + b"iori> ")
                stream.expect_target_not_found()
        for body in (
            failure.replace(b"404, TARGET_NOT_FOUND", b"403, FORBIDDEN_ACTION"),
            failure.replace(b"TARGET_NOT_FOUND", b"REVISION_NOT_FOUND"),
            failure.replace(b"\n", b"\r\n"),
            failure + b"\n", failure + b"private response\n",
            b"private response\n" + failure, b'{"private":"response"}\n',
            self.request_id + failure, failure + self.request_id * 2,
            failure + self.request_id.replace(b"-4000-", b"-3000-"),
        ):
            with self.subTest(body=body):
                stream, writer = self.stream()
                writer.write(body + b"iori> ")
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected cross-account read response") as error:
                    stream.expect_target_not_found()
                self.assertNotIn("private", str(error.exception))

    def test_status_refuses_unexpected_frames_without_exposing_contents(self):
        for frame in (
            b'Iori request transport is unavailable\nprivate response\n',
            b'private response\n{"result":"ready"}\n',
            b'{private response}\n',
            b'{"result":"wait","result":"ready","detail":"private response"}\n',
            b'{"result":"ready"}\n{"error":"private response"}\n',
        ):
            with self.subTest():
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(status_read=True)
                self.assertNotIsInstance(error.exception, acceptance.StatusUnavailable)
                self.assertNotIn("private response", str(error.exception))

    def test_status_authentication_failure_is_not_retryable(self):
        stream, writer = self.stream()
        writer.write(b"Iori credential verification failed\niori> ")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "verify the active Iori credential") as error:
            stream.reply(status_read=True)
        self.assertNotIsInstance(error.exception, acceptance.StatusUnavailable)

    def test_image_publication_diagnostics_do_not_replay_or_expose_unrecognized_data(self):
        stream, writer = self.stream()
        writer.write(b"Iori image publication returned HTTP 503\niori> "
                     b"Iori image publication returned HTTP 503\nprivate\niori> "
                     b'{"image":"ok"}\niori> ')
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "publication dependency unavailable .*503"):
            stream.reply()
        with self.assertRaises(acceptance.AcceptanceFailure) as error:
            stream.reply()
        self.assertNotIn("private", str(error.exception))
        self.assertNotIn("503", str(error.exception))
        self.assertEqual(stream.reply(), {"image": "ok"})

    def test_spec_validation_classifies_only_the_complete_dependency_failure(self):
        for correlation in (b"", self.request_id):
            with self.subTest(request_id=bool(correlation)):
                stream, writer = self.stream()
                failure = self.revision_503 + correlation + b"iori> "
                writer.write(failure + failure + b'{"valid":true}\niori> ')
                with self.assertRaises(acceptance.SpecValidationUnavailable) as error:
                    stream.reply(spec_validation=True)
                self.assertNotIn(self.request_id.decode().split()[-1], str(error.exception))
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.COMMAND_NOTICE)
                self.assertNotIsInstance(error.exception, acceptance.SpecValidationUnavailable)
                self.assertEqual(stream.reply(spec_validation=True), {"valid": True})

    def test_spec_validation_refuses_unsafe_frames_without_exposing_contents(self):
        unavailable = self.revision_503
        cases = {
            "transport": b"Iori request transport is unavailable\n",
            "authentication": b"Iori credential verification failed\n",
            "invalid spec": b"Iori request failed (HTTP 400, SPEC_INVALID)\n",
            "unauthenticated": b"Iori request failed (HTTP 401, AUTHN_REQUIRED)\n",
            "forbidden": b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)\n",
            "missing target": b"Iori request failed (HTTP 404, TARGET_NOT_FOUND)\n",
            "conflict": b"Iori request failed (HTTP 409, SPEC_CONFLICT)\n",
            "rate limited": b"Iori request failed (HTTP 429, RATE_LIMITED)\n",
            "other 503": b"Iori request failed (HTTP 503, OTHER_FAILURE)\n",
            "other HTTP status": unavailable.replace(b"503", b"502"),
            "foreign notice": self.revision_intent + unavailable,
            "malformed error": unavailable.rstrip() + b" private-spec-detail\n",
            "mixed with JSON": unavailable + b'{"detail":"private-spec-detail"}\n',
            "extra line": unavailable + b"private-spec-detail\n",
            "extra blank line": unavailable + b"\n",
            "malformed request ID": unavailable + b"Iori request ID private-spec-detail\n",
            "wrong request ID version": unavailable + self.request_id.replace(b"-4000-", b"-1000-"),
            "late request ID": unavailable + b"\n" + self.request_id,
            "duplicate request ID": unavailable + self.request_id * 2,
            "duplicate error": unavailable * 2,
        }
        for case, frame in cases.items():
            with self.subTest(case=case):
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(spec_validation=True)
                self.assertNotIsInstance(error.exception, acceptance.SpecValidationUnavailable)
                self.assertNotIn("private-spec-detail", str(error.exception))
                self.assertNotIn("/work/", str(error.exception))
                self.assertNotIn(self.request_id.decode().split()[-1], str(error.exception))

    def test_project_grant_distinguishes_a_rejected_reservation_from_invalid_output(self):
        stream, writer = self.stream()
        writer.write(b"the Iori reservation does not match this user, Project, parent or registration profile. "
                     b"Check the reservation ID and auth status, then use the original profile\niori> ")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "reservation scope or registration profile"):
            stream.project_grant_reply("prj00000000000000001")

    def test_project_grant_guidance_is_bound_to_each_confirmed_step(self):
        project = "prj00000000000000001"
        grants, lines = [], []
        for n, subject in enumerate((acceptance.REGISTRATION_READER, acceptance.KIND_CONTROLLER), 1):
            op, binding = "iop" + str(n) * 17, "acb" + str(n) * 17
            grants.append({"projectId": project, "roleId": acceptance.PROJECT_VIEWER, "subjectId": subject,
                           "operationId": op, "bindingId": binding, "targets": [{"type": "iam.project", "id": project}]})
            lines.extend([f"Submitting grant step iam.project.view/{subject} for Project {project}",
                          f"Kaname project grant operation {op}",
                          f"Check iam.project.view with get grant/{binding} --project {project}"])
        receipt = {"grants": grants}
        frame = "\n".join([*lines, json.dumps(receipt), ""])
        stream, writer = self.stream()
        writer.write(frame.encode() + b"iori> ")
        self.assertEqual(stream.project_grant_reply(project), receipt)
        for bad in (frame.replace("iam.project.view", "iori.controller", 1),
                    frame.replace(grants[0]["bindingId"], grants[1]["bindingId"], 1),
                    frame.replace(grants[1]["operationId"], grants[0]["operationId"]),
                    frame.replace(grants[1]["subjectId"], grants[0]["subjectId"], 1),
                    frame.replace(project, "prj00000000000000002"), frame + "private-detail\n",
                    frame.replace(lines[0], "private-detail"), frame.split("\n", 1)[1], frame[:-1]):
            stream, writer = self.stream()
            writer.write(bad.encode() + b"iori> ")
            with self.assertRaises(acceptance.AcceptanceFailure) as error:
                stream.project_grant_reply(project, timeout=0.1)
            self.assertNotIn("private-detail", str(error.exception))

    def test_known_command_progress_can_accompany_a_receipt(self):
        stream, writer = self.stream()
        writer.write(b"Kaname project grant operation iop00000000000000001\n"
                     b"Iori intent file /workspace/private/first.intent.json\n"
                     b'{"grants":[]}\niori> ')
        self.assertEqual(stream.reply(notices=acceptance.COMMAND_NOTICE), {"grants": []})


    def test_vault_retry_notice_only_accompanies_a_single_vault_receipt(self):
        frame = (b"Iori intent file /workspace/session/vault.intent.json\n"
                 b"Iori Vault retrying the saved intent\n")
        receipt = b'{"operation":{"done":true}}\n'
        stream, writer = self.stream()
        writer.write(frame + receipt + b"iori> ")
        self.assertEqual(stream.reply(notices=acceptance.VAULT_MUTATION_NOTICE), {"operation": {"done": True}})
        for notices, suffix in (
            (acceptance.COMMAND_NOTICE, receipt),
            (acceptance.VAULT_MUTATION_NOTICE, receipt + receipt),
            (acceptance.VAULT_MUTATION_NOTICE, b"private response\n" + receipt),
            (acceptance.VAULT_MUTATION_NOTICE, b"Iori Vault recovery stopped after 5 request(s)\n"),
        ):
            with self.subTest(notices=notices, suffix=suffix):
                stream, writer = self.stream()
                writer.write(frame + suffix + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=notices)
                self.assertNotIn("private response", str(error.exception))

    def test_recovery_reports_bounded_503_without_exposing_console_contents(self):
        failure = (b"Iori Vault recovery stopped after 5 request(s), "
                   b"another full request does not fit in the remaining time: "
                   b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)")
        for suffix in (b"", b" private response", b"\nunexpected"):
            with self.subTest(suffix=suffix):
                stream, writer = self.stream()
                writer.write(b"Iori intent file /workspace/session/original.intent.json\n"
                             b"Iori Vault retrying the saved intent\n" + failure + suffix +
                             b"\nIori request ID 00000000-0000-4000-8000-000000000000\niori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.VAULT_MUTATION_NOTICE)
                message = str(error.exception)
                self.assertNotIn("private response", message)
                self.assertNotIn("/workspace", message)
                self.assertEqual("after 5 requests (HTTP 503)" in message, not suffix)

    def test_catalog_retries_only_a_complete_dependency_failure(self):
        intent = b"Iori intent file /workspace/session/secret-delete.intent.json\n"
        exhausted = (b"Iori Vault retrying the saved intent\n"
                     b"Iori Vault recovery stopped after 4 request(s), time budget reached: " + self.revision_503)
        for frame, filename, saved in (
            (self.revision_503 + self.request_id, None, None),
            (intent + self.revision_503, "secret-delete.intent.json", "/workspace/session/secret-delete.intent.json"),
            (intent + exhausted + self.request_id, "secret-delete.intent.json",
             "/workspace/session/secret-delete.intent.json"),
        ):
            stream, writer = self.stream()
            writer.write(frame + b"iori> ")
            with self.assertRaises(acceptance.CatalogUnavailable) as error:
                stream.reply(catalog_retry=True, catalog_delete_intent=filename)
            self.assertEqual(error.exception.intent_path, saved)
            self.assertNotIn("/workspace", str(error.exception))
            self.assertNotIn("00000000", str(error.exception))

        for frame, filename in (
            (self.revision_503, "secret-delete.intent.json"),
            (intent + self.revision_503, "config-delete.intent.json"),
            (intent + self.revision_503, "/different/session/secret-delete.intent.json"),
            (intent + self.revision_503 + b'{"operation":{}}\n', "secret-delete.intent.json"),
            (intent + b"private response\n" + self.revision_503, "secret-delete.intent.json"),
            (b'{"operation":{}}\n', "secret-delete.intent.json"),
            (self.revision_503.replace(b"503", b"502"), None),
            (b"Iori request transport is unavailable\n", None),
            (b"private response\n" + self.revision_503, None),
            (self.revision_503 + b'{"operation":{}}\n', None),
        ):
            with self.subTest(filename=filename, frame=frame):
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(catalog_retry=True, catalog_delete_intent=filename)
                self.assertNotIsInstance(error.exception, acceptance.CatalogUnavailable)
                for private in ("/workspace", "/different", "private response"):
                    self.assertNotIn(private, str(error.exception))

        stream, writer = self.stream()
        writer.write(b'{"operation":{}}\niori> ')
        self.assertEqual(stream.reply(catalog_retry=True,
                                      catalog_delete_intent="/workspace/session/secret-delete.intent.json"),
                         {"operation": {}})

    def test_catalog_metadata_diagnoses_complete_cli_errors_without_resending(self):
        command = ("config", "list", "--env", "ien-" + "0" * 17)
        for body, expected in (
            (self.revision_503 + self.request_id,
             "catalog metadata dependency remained unavailable (HTTP 503, DEPENDENCY_UNAVAILABLE)"),
            (acceptance.IORI_RATE_LIMITED + b"\n" + self.request_id, "catalog request was rate limited (HTTP 429, RATE_LIMITED)"),
            (b"Iori request failed (HTTP 429, RESOURCE_LIMIT)\n", "catalog resource limit reached (HTTP 429, RESOURCE_LIMIT)"),
            (b"Iori request failed (HTTP 401, AUTHN_REQUIRED)\n", "Iori rejected catalog authentication (HTTP 401, AUTHN_REQUIRED)"),
            (b"Iori request failed (HTTP 401, Unauthenticated)\n" + self.request_id
             + b"Use iori auth login --acr ACR with one of these ACR values: 2, 3\n",
             "catalog access requires stronger Iori authentication (HTTP 401, Unauthenticated)"),
            (b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)\n" + self.request_id,
             "Iori denied catalog access (HTTP 403, FORBIDDEN_ACTION)"),
            (b"Iori request failed (HTTP 409, VAULT_VERSION_CONFLICT)\n" + self.request_id,
             "catalog item version changed (HTTP 409, VAULT_VERSION_CONFLICT)"),
            (b"Iori request failed (HTTP 409, NAME_CONFLICT)\n", "catalog item name is already reserved (HTTP 409, NAME_CONFLICT)"),
            (b"Iori request failed (HTTP 409, IDEMPOTENCY_CONFLICT)\n",
             "catalog intent conflicts with the original request (HTTP 409, IDEMPOTENCY_CONFLICT)"),
            (b"Iori credential verification failed\n", "catalog command could not verify the active Iori credential"),
            (b"Iori request transport is unavailable\n" + self.request_id,
             "catalog request transport is unavailable without a confirmed API response"),
        ):
            with self.subTest(expected=expected):
                runner = acceptance.Acceptance()
                runner.ensure_sign_in = Mock()
                stream, writer = self.stream()
                writer.write(body + b"iori> ")
                with (patch.object(stream, "command") as send, patch.object(acceptance.time, "sleep") as sleep,
                      redirect_stdout(io.StringIO()) as log, self.assertRaises(acceptance.AcceptanceFailure) as error):
                    runner.read_catalog_metadata(stream, "list the registered config", *command)
                self.assertEqual(str(error.exception), expected)
                self.assertNotIn(self.request_id.strip().decode(), log.getvalue() + str(error.exception))
                send.assert_called_once_with(*command)
                sleep.assert_not_called()

    def test_catalog_metadata_rejects_mixed_and_unrecognized_console_replies(self):
        command = ("secret", "get", "--secret", "ise-" + "0" * 17)
        for frame in (
            self.revision_503 + b"private-response\n",
            acceptance.IORI_RATE_LIMITED + b'\n{"values":{"token":"private-response"}}\n',
            self.revision_503 + b"Iori request ID catalog-fixture@example.test secret-password\n",
            b"Iori request failed (HTTP 503, private-response)\n",
            b'{"configs":[]}\n' + self.request_id,
            b"Iori request failed (HTTP 401, Unauthenticated)\n"
            b"Use iori auth login --acr ACR with one of these ACR values: private-response\n",
        ):
            with self.subTest(frame=frame):
                runner = acceptance.Acceptance()
                runner.ensure_sign_in = Mock()
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with (patch.object(stream, "command") as send, patch.object(acceptance.time, "sleep") as sleep,
                      redirect_stdout(io.StringIO()) as log, self.assertRaisesRegex(
                          acceptance.AcceptanceFailure, "expected one JSON response|unexpected output alongside",
                      ) as error):
                    runner.read_catalog_metadata(stream, "get secret metadata", *command)
                for private in ("private-response", "catalog-fixture@example.test", "secret-password", command[-1]):
                    self.assertNotIn(private, log.getvalue() + str(error.exception))
                send.assert_called_once_with(*command)
                sleep.assert_not_called()
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "incomplete catalog console reply"):
            acceptance.catalog_reply_lines(self.revision_503.rstrip(b"\n"), None)

    def test_catalog_assignment_suppresses_the_request_id(self):
        stream, writer = self.stream()
        writer.write(b"Iori intent file /workspace/session/assignment.intent.json\n"
                     b"Iori assignment response http=503 phase=response retry=true\n" + self.revision_503 +
                     self.request_id + b"iori> ")
        with self.assertRaises(acceptance.AssignmentUnavailable) as error:
            stream.reply(assignment_intent=acceptance.ASSIGNMENT_INTENT, include_assignment_request_id=False)
        self.assertNotIn("request ID", str(error.exception))
        self.assertNotIn("/workspace", str(error.exception))

    def test_workload_federation_reports_only_pinned_failure_categories(self):
        for status, payload, diagnosis in (
            (200, b"Kaname rejected the workload service account operation (gRPC code 0)",
             "Kaname service account operation failed (gRPC code 0)"),
            (200, b"Kaname rejected the workload service account operation (gRPC code 7)",
             "Kaname service account operation failed (gRPC code 7)"),
            (200, b"Kaname workload federation operation failed (gRPC code 16)",
             "Kaname federation operation failed (gRPC code 16)"),
            (401, b"Kaname rejected the credential", "Kaname authentication rejected"),
            (403, b"Kaname denied the request", "Kaname permission denied"),
        ):
            with self.subTest(status=status, payload=payload):
                stream, writer = self.stream()
                notice = f"Iori registration stage=workload phase=federate-response http={status} retry=false\n"
                writer.write(notice.encode() + payload + b"\n" + self.request_id + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(registration_intent="first.intent.json", notices=acceptance.COMMAND_NOTICE)
                self.assertEqual(str(error.exception),
                                 f"registration workload federate failed (HTTP {status}, response). {diagnosis}")

    def test_workload_federation_does_not_echo_unrecognized_payloads(self):
        notice = b"Iori registration stage=workload phase=federate-response http=200 retry=false\n"
        generic = "registration workload federate failed (HTTP 200, response)"
        for payload in (
            b"Kaname workload federation operation failed (gRPC code 17)",
            b"Kaname workload federation operation failed (gRPC code -1)",
            b"Kaname workload federation operation failed (gRPC code 07)",
            b"Kaname workload federation operation failed (gRPC code 7) private-response",
            b"session-key: Kaname workload federation operation failed (gRPC code 7)",
            b"Kaname workload service account operation failed (gRPC code 7)",
            b"Kaname denied the request 00000000-0000-4000-8000-000000000027",
            b'{"key":"private-response","reason":"Kaname denied the request"}',
            b"Kaname returned an unknown type",
        ):
            with self.subTest(payload=payload):
                stream, writer = self.stream()
                writer.write(notice + payload + b"\niori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(registration_intent="first.intent.json", notices=acceptance.COMMAND_NOTICE)
                self.assertEqual(str(error.exception), generic)
        for header, payload, message in (
            (notice, b"Kaname denied the request\nprivate-response\n", "expected one JSON response from the console"),
            (notice.replace(b"stage=workload", b"stage=environment"), b"Kaname denied the request\n",
             "registration environment federate failed (HTTP 200, response)"),
            (notice.replace(b"phase=federate", b"phase=enroll"), b"Kaname denied the request\n",
             "registration workload enroll failed (HTTP 200, response)"),
        ):
            with self.subTest(header=header, payload=payload):
                stream, writer = self.stream()
                writer.write(header + payload + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(registration_intent="first.intent.json", notices=acceptance.COMMAND_NOTICE)
                self.assertEqual(str(error.exception), message)

    def test_workload_federation_never_resumes_an_ambiguous_mutation(self):
        for status, phase in ((0, "transport"), (200, "body"), (503, "response")):
            with self.subTest(status=status, phase=phase):
                stream, writer = self.stream()
                runner = acceptance.Acceptance()
                notice = f"Iori registration stage=workload phase=federate-{phase} http={status} retry=true\n"
                writer.write(notice.encode() + b"Iori mutation outcome is unknown\niori> ")
                with (patch.object(runner, "ensure_sign_in"), patch.object(stream, "command") as send,
                      patch.object(acceptance.time, "sleep") as sleep, redirect_stdout(io.StringIO()),
                      self.assertRaises(acceptance.AcceptanceFailure) as error):
                    runner.register_reservation(stream, {}, "first.intent.json")
                self.assertEqual(str(error.exception), f"registration workload federate failed (HTTP {status}, {phase}). "
                                                       "mutation outcome unknown")
                send.assert_called_once_with("resume", "--intent-file", "first.intent.json", timeout=15)
                sleep.assert_not_called()

    def test_workload_resume_requires_the_exact_idempotent_enrollment_and_journal(self):
        notice = b"Iori registration stage=workload phase=enroll-response http=503 retry=true\n"
        first = "first.intent.json"
        for header, payload, intent, retry in (
            (notice, self.revision_503, first, True),
            (notice, self.revision_503 + self.request_id, first, True),
            (notice, self.revision_503, "second.intent.json", False),
            (notice.replace(b"enroll", b"federate"), self.revision_503, first, False),
            (notice.replace(b"enroll", b"confirm"), self.revision_503, first, False),
            (notice.replace(b"workload", b"environment"), self.revision_503, first, False),
            (notice.replace(b"true", b"false"), self.revision_503, first, False),
            (notice, self.revision_503 + b'{"operation":{}}\n', first, False),
            (notice, self.revision_503 + b"private body\n", first, False),
        ):
            with self.subTest(header=header, intent=intent):
                stream, writer = self.stream()
                writer.write(header + payload + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(registration_intent=intent, notices=acceptance.COMMAND_NOTICE)
                self.assertEqual(isinstance(error.exception, acceptance.ConfirmationUnavailable), retry)
                self.assertNotIn("private body", str(error.exception))

    def test_workload_recovery_errors_are_terminal_and_never_echo_the_cause(self):
        for phase, status in (("recover", "503"), ("verify", "0")):
            for by_operation in (True, False):
                with self.subTest(phase=phase, by_operation=by_operation):
                    stream, writer = self.stream()
                    prefix = self.revision_intent if by_operation else b""
                    notice = f"Iori registration stage=workload phase={phase} http={status} retry=false\n".encode()
                    writer.write(prefix + notice + b"private detail\n" + self.request_id + b"iori> ")
                    with self.assertRaises(acceptance.AcceptanceFailure) as error:
                        stream.reply(registration_intent=None if by_operation else "first.intent.json",
                                     recovery_operation=by_operation, notices=acceptance.COMMAND_NOTICE)
                    expected = "no HTTP response" if status == "0" else "HTTP " + status
                    self.assertEqual(str(error.exception), f"workload registration {phase} failed ({expected})")
                    self.assertNotIsInstance(error.exception, acceptance.ConfirmationUnavailable)

    def test_only_classified_registration_failures_can_resume(self):
        retry = b"Iori registration stage=environment phase=confirm-response http=503 retry=true\n"
        failure = b"Iori mutation outcome is unknown\n"
        dial = b"Iori request transport is unavailable\n"
        register = retry.replace(b"confirm", b"register")
        for frame in (retry + self.revision_503, retry + failure + self.request_id,
                      register + failure, register.replace(b"503", b"500") + failure,
                      register.replace(b"response http=503", b"transport http=0") + dial,
                      retry.replace(b"response http=503", b"transport http=0") + dial,
                      retry.replace(b"response http=503", b"transport http=0") + failure,
                      retry.replace(b"response http=503", b"body http=200") + failure):
            stream, writer = self.stream()
            writer.write(frame + b"iori> ")
            with self.assertRaises(acceptance.ConfirmationUnavailable):
                stream.reply(registration_intent="second.intent.json")
        for frame in (failure, retry + dial, retry.replace(b"response http=503", b"body http=200") + dial,
                      retry + failure + b"extra\n", retry + self.revision_503 + b'{"operation":{}}\n',
                      retry + b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)\n",
                      retry.replace(b"503", b"200") + failure, retry.replace(b"503", b"409") + failure,
                      retry.replace(b"true", b"false") + failure, register + self.revision_503,
                      register.replace(b"503", b"409") + failure, register.replace(b"true", b"false") + failure,
                      register.replace(b"503", b"200") + failure, retry.replace(b"503", b"500") + failure,
                      retry.replace(b"environment", b"application") + failure,
                      retry + failure + b"private body\n"):
            stream, writer = self.stream()
            writer.write(frame + b"iori> ")
            with self.assertRaises(acceptance.AcceptanceFailure) as error:
                stream.reply(registration_intent="second.intent.json", notices=acceptance.COMMAND_NOTICE)
            self.assertNotIsInstance(error.exception, acceptance.ConfirmationUnavailable)
            self.assertNotIn("private body", str(error.exception))

    def test_assignment_unavailability_requires_exact_saved_intent_and_frame(self):
        stream, writer = self.stream()
        writer.write(b"Iori intent file /workspace/session/assignment.intent.json\n"
                     b"Iori assignment response http=503 phase=response retry=true\n"
                     b"Iori mutation outcome is unknown\n"
                     b"Iori request ID 00000000-0000-4000-8000-000000000027\niori> "
                     b'{"operation":{"done":true}}\niori> ')
        with self.assertRaisesRegex(acceptance.AssignmentUnavailable, "00000000-0000-4000-8000-000000000027"):
            stream.reply(notices=acceptance.COMMAND_NOTICE, assignment_intent=acceptance.ASSIGNMENT_INTENT)
        self.assertEqual(stream.reply(assignment_intent=acceptance.ASSIGNMENT_INTENT), {"operation": {"done": True}})

    def test_destination_assignment_only_accepts_its_own_journal(self):
        intent = acceptance.SECOND_ASSIGNMENT_INTENT
        prefix = b"Iori intent file /workspace/session/"
        notice = prefix + intent.encode() + b"\n"
        retry = b"Iori assignment response http=503 phase=response retry=true\nIori mutation outcome is unknown\n"
        success = b'{"operation":{"done":true}}\n'
        for other in (b"assignment.intent.json", b"../assignment-second.intent.json"):
            for frame in (retry, success):
                with self.subTest(other=other, frame=frame):
                    stream, writer = self.stream()
                    writer.write(prefix + other + b"\n" + frame + b"iori> ")
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, "different or invalid journal") as error:
                        stream.reply(notices=acceptance.COMMAND_NOTICE, assignment_intent=intent)
                    self.assertNotIsInstance(error.exception, acceptance.AssignmentUnavailable)
        stream, writer = self.stream()
        writer.write(notice + retry + b"iori> " + notice + success + b"iori> ")
        with self.assertRaises(acceptance.AssignmentUnavailable):
            stream.reply(assignment_intent=intent)
        self.assertEqual(stream.reply(assignment_intent=intent), {"operation": {"done": True}})

    def test_assignment_never_resumes_ambiguous_or_denied_console_frames(self):
        intent = b"Iori intent file /workspace/session/assignment.intent.json\n"
        retry = b"Iori assignment response http=503 phase=response retry=true\n"
        failure = b"Iori mutation outcome is unknown\n"
        for frame in (
            retry + failure,
            intent.replace(b"assignment.intent.json", b"other.intent.json", 1) + retry + failure,
            intent + retry + failure + b"private response\n",
            intent + retry + b'{"operation":{"done":true}}\n',
            intent + retry.replace(b"503", b"403", 1) + failure,
            intent + retry.replace(b"503", b"200", 1) + failure,
            intent + retry.replace(b"true", b"false", 1) + failure,
        ):
            with self.subTest():
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.COMMAND_NOTICE, assignment_intent=acceptance.ASSIGNMENT_INTENT)
                self.assertNotIsInstance(error.exception, acceptance.AssignmentUnavailable)
                self.assertNotIn("private response", str(error.exception))


    def test_revision_429_reports_phase_without_disclosing_or_replaying_an_intent(self):
        limited = b"Iori request failed (HTTP 429, RATE_LIMITED)\n"
        for prefix, expected, phase in (
            (b"", "bound.intent.json", "before the saved intent notice"),
            (self.revision_intent, "bound.intent.json", "after the saved intent notice"),
            (b"", "/work/tunnel-20/session-30/bound.intent.json", "during resume"),
        ):
            with self.subTest(phase=phase):
                stream, writer = self.stream()
                writer.write(prefix + limited + self.request_id + b"iori> ")
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, phase) as error:
                    stream.reply(revision_intent=expected)
                self.assertNotIsInstance(error.exception, acceptance.RevisionUnavailable)
                self.assertNotIn("bound.intent.json", str(error.exception))
                self.assertNotIn("/work", str(error.exception))

    def test_revision_503_requires_the_complete_saved_intent_frame(self):
        for correlation in (b"", self.request_id):
            with self.subTest(correlation=bool(correlation)):
                stream, writer = self.stream()
                writer.write(self.revision_intent + self.revision_503 + correlation + b"iori> " +
                             self.revision_intent + b'{"revision":"2"}\niori> ')
                with self.assertRaisesRegex(acceptance.RevisionUnavailable, "HTTP 503") as error:
                    stream.reply(revision_intent="bound.intent.json")
                path = "/work/tunnel-20/session-30/bound.intent.json"
                self.assertEqual(error.exception.intent_path, path)
                self.assertNotIn(path, str(error.exception))
                self.assertEqual(stream.reply(revision_intent=path), {"revision": "2"})

    def test_revision_rejects_unrelated_or_mixed_frames_without_logging_private_output(self):
        saved, unavailable = self.revision_intent, self.revision_503
        cases = (
            (unavailable, "without a saved intent notice"),
            (saved.replace(b"bound", b"other") + unavailable, "different or invalid intent"),
            (saved.replace(b"session-30/", b"session-30/../"), "different or invalid intent"),
            (saved + saved + unavailable, "unrecognized or incomplete"),
            (saved + unavailable + self.request_id + b"private-token\n", "unrecognized or incomplete"),
            (saved + unavailable + b'{"revision":"2"}\n', "unrecognized or incomplete"),
            (saved + unavailable + b"\n", "unrecognized or incomplete"),
            (saved + unavailable + b"Iori request ID private-token\n", "unrecognized or incomplete"),
            (saved + unavailable.replace(b"503", b"504"), "unrecognized or incomplete"),
            (saved + b"Iori mutation outcome is unknown\n", "did not confirm the outcome"),
            (saved + b"Iori request transport is unavailable\n", "transport was unavailable"),
            (saved + b"Iori request failed (HTTP 409, SPEC_CONFLICT)\n", "write precondition"),
            (saved + b"Iori request failed (HTTP 409, IDEMPOTENCY_CONFLICT)\n", "idempotency key"),
            (saved + b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)\n", "denied"),
            (saved + b"Iori request failed (HTTP 400, REFERENCE_UNAVAILABLE_TO_TARGET)\n", "unavailable revision binding"),
            (b"Iori intent has a recorded terminal conflict (SPEC_CONFLICT)\n", "saved revision intent"),
            (b"Iori intent origin or Kaname identity does not match\n", "different origin or identity"),
            (b"Iori intent target or stable request body does not match\n", "different target or request body"),
        )
        for frame, message in cases:
            with self.subTest(message=message):
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, message) as error:
                    stream.reply(revision_intent="bound.intent.json")
                self.assertNotIsInstance(error.exception, acceptance.RevisionUnavailable)
                self.assertNotIn("private-token", str(error.exception))
                self.assertNotIn("/work", str(error.exception))

    def test_revision_does_not_resume_when_the_prompt_is_lost_or_the_path_changes(self):
        stream, writer = self.stream()
        writer.write(self.revision_intent + self.revision_503)
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "timed out waiting"):
            stream.reply(timeout=0.05, revision_intent="bound.intent.json")
        writer.write(b"iori> ")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "different or invalid intent"):
            stream.reply(revision_intent="/work/tunnel-20/session-21/bound.intent.json")

    def test_only_resume_can_read_the_saved_operation_without_a_new_intent_notice(self):
        stream, writer = self.stream()
        writer.write(b'{"revision":"2"}\niori> {"revision":"2"}\niori> ')
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "did not report the saved intent"):
            stream.reply(revision_intent="bound.intent.json")
        self.assertEqual(stream.reply(revision_intent="/work/tunnel-20/session-30/bound.intent.json"), {"revision": "2"})


class SpecValidationTest(unittest.TestCase):
    args = ("--env", "ien-00000000000000001", "--spec", "bindings.yaml")
    unavailable = b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)\niori> "
    success = b'{"valid":true}\niori> '

    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.console = Mock(spec=acceptance.AdminStream)
        self.console.reply_body.side_effect = lambda timeout: acceptance.AdminStream.reply_body(self.console, timeout)
        self.console.reply.side_effect = lambda **options: acceptance.AdminStream.reply(self.console, **options)
        self.runner.ensure_sign_in = Mock()
        self.events = Mock()
        self.events.attach_mock(self.runner.ensure_sign_in, "sign_in")
        self.events.attach_mock(self.console.command, "command")
        self.log = io.StringIO()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(redirect_stdout(self.log))
        stack.enter_context(redirect_stderr(self.log))
        self.sleep = stack.enter_context(patch.object(acceptance.time, "sleep"))
        self.events.attach_mock(self.sleep, "sleep")

    def validate(self, *frames):
        self.console.expect.side_effect = frames
        return self.runner.validate_spec(self.console, "validate the pinned bindings", *self.args)

    def test_retries_the_same_validation_after_checking_sign_in(self):
        self.assertEqual(self.validate(self.unavailable, self.unavailable, self.success), {"valid": True})
        self.assertEqual([record[0] for record in self.events.mock_calls],
                         ["sign_in", "command", "sleep", "sign_in", "command", "sleep", "sign_in", "command"])
        self.assertEqual([record.args for record in self.runner.ensure_sign_in.call_args_list],
                         [(self.console, acceptance.PORTALS)] * 3)
        self.assertEqual([record.args for record in self.console.command.call_args_list],
                         [("spec", "validate", *self.args)] * 3)
        self.assertEqual([record.args for record in self.sleep.call_args_list], [(2,), (5,)])

    def test_stops_after_four_unavailable_replies(self):
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "HTTP 503") as error:
            self.validate(*([self.unavailable] * 4), self.success)
        self.assertNotIsInstance(error.exception, acceptance.SpecValidationUnavailable)
        self.assertEqual([record.args for record in self.console.command.call_args_list],
                         [("spec", "validate", *self.args)] * 4)
        self.assertEqual(self.runner.ensure_sign_in.call_count, 4)
        self.assertEqual([record.args for record in self.sleep.call_args_list], [(2,), (5,), (10,)])

    def test_stops_on_an_unsafe_reply_after_a_transient_failure(self):
        mixed = self.unavailable[:-len(b"iori> ")] + b'{"detail":"private-spec-detail"}\niori> '
        with self.assertRaises(acceptance.AcceptanceFailure) as error:
            self.validate(self.unavailable, mixed, self.success)
        self.assertNotIsInstance(error.exception, acceptance.SpecValidationUnavailable)
        self.assertEqual(self.console.command.call_count, 2)
        self.sleep.assert_called_once_with(2)
        self.assertNotIn("private-spec-detail", str(error.exception) + self.log.getvalue())

    def test_failed_sign_in_prevents_another_command(self):
        self.runner.ensure_sign_in.side_effect = [None, acceptance.AcceptanceFailure("sign-in failed")]
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "sign-in failed"):
            self.validate(self.unavailable, self.success)
        self.console.command.assert_called_once_with("spec", "validate", *self.args)
        self.assertEqual(self.runner.ensure_sign_in.call_count, 2)
        self.sleep.assert_called_once_with(2)

    def test_other_spec_commands_do_not_retry_the_same_http_503(self):
        self.console.expect.side_effect = [self.unavailable, self.success]
        command = ("spec", "show", "--env", self.args[1], "--revision", "1")
        with self.assertRaises(acceptance.AcceptanceFailure) as error:
            self.runner.command(self.console, "read the exact revision", *command)
        self.assertNotIsInstance(error.exception, acceptance.SpecValidationUnavailable)
        self.console.command.assert_called_once_with(*command)
        self.sleep.assert_not_called()


class RevisionWriteTest(unittest.TestCase):
    intent_dir = "/work/tunnel-20/session-30/"

    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.ensure_sign_in = Mock()
        self.console = Mock()
        self.start = 100
        self.now = self.start

    def advance(self, seconds):
        self.now += seconds

    def run_revision(self, *args, intent="bound.intent.json", timeout=110):
        if not args:
            args = ("deploy", "--env", "env", "--spec", "bindings.yaml")
        log = io.StringIO()
        with (
            redirect_stdout(log),
            patch.object(acceptance.time, "monotonic", side_effect=lambda: self.now),
            patch.object(acceptance.time, "sleep", side_effect=self.advance),
        ):
            receipt = self.runner.write_revision(self.console, "write revision", *args, intent=intent, timeout=timeout)
        return receipt, log.getvalue()

    def test_every_revision_mutation_replays_its_original_intent(self):
        for command, filename in (
            (("deploy", "--env", "env", "--spec", "spec.yaml"), "deploy.intent.json"),
            (("deploy", "--env", "env", "--spec", "bindings.yaml"), "bound.intent.json"),
            (("rollback", "--env", "env", "--to", "1"), "revert.intent.json"),
            (("promote", "--from-env", "source", "--revision", "1", "--env", "target",
              "--spec", "target.yaml"), "promote.intent.json"),
        ):
            with self.subTest(command=command):
                self.setUp()
                path = self.intent_dir + filename
                result = {"operation": {"done": True}, "revision": "2"}
                self.console.reply.side_effect = [acceptance.RevisionUnavailable(path)] * 2 + [result]
                receipt, log = self.run_revision(*command, intent=filename)
                self.assertIs(receipt, result)
                self.assertEqual([call.args for call in self.console.command.call_args_list],
                                 [(*command, "--intent-file", filename)] + [("resume", "--intent-file", path)] * 2)
                self.assertEqual([call.kwargs["revision_intent"] for call in self.console.reply.call_args_list],
                                 [filename, path, path])
                deadlines = [call.kwargs["deadline"] for call in self.runner.ensure_sign_in.call_args_list]
                self.assertEqual(deadlines, [self.start + acceptance.REVISION_MUTATION_BUDGET] * 3)
                self.assertEqual(self.now - self.start, sum(acceptance.REVISION_RETRY_DELAYS[:2]))
                self.assertEqual(log.count("resume the saved revision intent after HTTP 503"), 2)
                self.assertNotIn(path, log)

    def test_revision_retry_count_is_bounded(self):
        self.console.reply.side_effect = acceptance.RevisionUnavailable(self.intent_dir + "bound.intent.json")
        retries = len(acceptance.REVISION_RETRY_DELAYS)
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, f"after {retries} resume attempts"):
            self.run_revision()
        self.assertEqual(self.console.command.call_count, retries + 1)
        self.assertEqual(self.now - self.start, sum(acceptance.REVISION_RETRY_DELAYS))

    def test_sign_in_and_replies_share_the_revision_deadline(self):
        self.runner.ensure_sign_in.side_effect = lambda *args, **kwargs: self.advance(10)

        def late_reply(*, timeout, revision_intent):
            self.advance(min(80, timeout))
            raise acceptance.RevisionUnavailable(self.intent_dir + "bound.intent.json")

        self.console.reply.side_effect = late_reply
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "exceeded its time budget"):
            self.run_revision()
        self.assertEqual(self.console.command.call_count, 2)
        self.assertEqual([call.kwargs["timeout"] for call in self.console.reply.call_args_list],
                         [110, acceptance.REVISION_MUTATION_BUDGET - 100 - acceptance.REVISION_RETRY_DELAYS[0]])

    def test_authentication_cannot_use_extra_time_before_a_resume(self):
        def renew(*args, **kwargs):
            if self.now > self.start:
                self.advance(acceptance.REVISION_MUTATION_BUDGET)

        self.runner.ensure_sign_in.side_effect = renew
        self.console.reply.side_effect = acceptance.RevisionUnavailable(self.intent_dir + "bound.intent.json")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "exceeded its time budget"):
            self.run_revision()
        self.assertEqual(self.console.command.call_count, 1)

    def test_terminal_failure_or_invalid_receipt_cannot_trigger_resume(self):
        for response, message in (
            (acceptance.AcceptanceFailure("Iori rejected the original revision write precondition"), "write precondition"),
            ({"operation": {"done": False}, "revision": "2"}, "invalid Iori revision write receipt"),
            ({"operation": {"done": True}, "revision": "02"}, "invalid Iori revision write receipt"),
            ({"operation": {"done": True, "error": {"private": "value"}}, "revision": "2"}, "invalid Iori revision write receipt"),
        ):
            with self.subTest(message=message):
                self.setUp()
                self.console.reply.side_effect = [
                    acceptance.RevisionUnavailable(self.intent_dir + "bound.intent.json"),
                    response,
                    {"operation": {"done": True}, "revision": "2"},
                ]
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, message) as error:
                    self.run_revision()
                self.assertNotIn("private", str(error.exception))
                self.assertEqual(self.console.command.call_count, 2)


class BrowserRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.browser = object.__new__(acceptance.Browser)
        self.steps = Mock()
        self.browser.cookies = self.steps.cookies
        self.browser.login = self.steps.login
        self.browser.submit = self.steps.submit
        self.browser.login.return_value = "1"
        self.browser.submit.side_effect = [{}, {"session": {"assuranceLevel": "2", "emailVerified": True}}]

    def recover(self):
        self.browser.sign_in_with_backup_code("verified", "test-password", "0123456789")

    def test_recovery_requires_a_new_password_login_before_step_up(self):
        self.recover()
        self.assertEqual(self.steps.mock_calls, [
            call.submit("logout", "logout"), call.cookies.clear(), call.login("verified", "test-password"),
            call.submit("step-up", "step-up", method="lookup_secret", code="0123456789"),
        ])

    def test_already_elevated_session_does_not_exercise_the_backup_code(self):
        self.browser.login.return_value = "2"
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "password-only"):
            self.recover()
        self.browser.submit.assert_called_once_with("logout", "logout")

    def test_step_up_must_confirm_both_acr_and_verified_address(self):
        for session in ({"assuranceLevel": "1", "emailVerified": True},
                        {"assuranceLevel": "2", "emailVerified": False}, {}):
            with self.subTest(session=session):
                self.browser.submit.side_effect = [{}, {"session": session}]
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "ACR 2"):
                    self.recover()

    def test_ten_unique_backup_codes_are_required_without_echoing_them(self):
        browser = self.browser
        seed = base64.b32encode(b"synthetic").decode()
        browser.submit.side_effect = None
        browser.submit.return_value = {"secret": seed}
        values = [f"{number:010d}" for number in range(10)]
        for codes in (values, [values[0]] * 10, values[1:], ["I" * 10, *values[1:]], None):
            browser.kaname = Mock(side_effect=[
                {"totp": {"enrolled": False}}, {"csrfToken": "form"},
                {"session": {"assuranceLevel": "2"}, "backupCodes": codes},
            ])
            with patch.object(acceptance.time, "time", return_value=43), redirect_stdout(io.StringIO()) as output:
                if codes == values:
                    self.assertEqual(browser.enroll_second_factor(), values[0])
                else:
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, "^expected ten distinct Kaname backup codes$"):
                        browser.enroll_second_factor()
            self.assertEqual(output.getvalue(), "")


class RegistrationTest(unittest.TestCase):
    def setUp(self):
        self.address = {"accountId": "account", "projectId": "project", "applicationId": "app", "environmentId": "env"}
        self.op = {"id": "ior00000000000000001", "done": True, "principalId": "user", "createdBy": "user",
                   "principalType": "user", "response": {
                       "@type": "type.googleapis.com/kacho.cloud.iori.v1.RegistrationReceipt",
                       "result": "confirmed", "address": self.address,
                   }}
        self.runner = acceptance.Acceptance()
        self.runner.ensure_sign_in = Mock()
        self.stream = Mock()

    def run_registration(self, replies):
        self.stream.reply.side_effect = replies
        with patch.object(acceptance.time, "sleep"), redirect_stdout(io.StringIO()):
            self.runner.register_reservation(self.stream, self.address, "first.intent.json")

    def test_confirmation_recovery_reads_back_the_same_operation(self):
        result = {"operation": self.op}
        self.run_registration([acceptance.ConfirmationUnavailable("interrupted"), result, result])
        self.assertEqual([c.args for c in self.stream.command.call_args_list], [
            ("resume", "--intent-file", "first.intent.json"), ("resume", "--intent-file", "first.intent.json"),
            ("operation", "get", "--id", self.op["id"]),
        ])
        first, second, _ = self.runner.ensure_sign_in.call_args_list
        self.assertEqual(first.kwargs["deadline"], second.kwargs["deadline"])

    def test_mismatched_confirmation_or_actor_never_passes(self):
        for field in ({"done": False}, {"error": {}}, {"createdBy": "someone"},
                      {"response": {**self.op["response"], "address": {**self.address, "environmentId": "other"}}}):
            with self.subTest(field=field):
                self.stream.reset_mock()
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.run_registration([{"operation": {**self.op, **field}}])
                self.assertEqual(self.stream.command.call_count, 1)
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "read-back"):
            self.run_registration([{"operation": self.op}, {"operation": {**self.op, "id": "ior00000000000000002"}}])

    def test_register_500_only_replays_the_same_reservation_once(self):
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "HTTP 500 again"):
            self.run_registration(acceptance.ChildRegistrationServerError("HTTP 500"))
        self.assertEqual([c.args for c in self.stream.command.call_args_list],
                         [("resume", "--intent-file", "first.intent.json")] * 2)

    def test_retry_budget_and_unknown_outcomes(self):
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "three resumes"):
            self.run_registration(acceptance.ConfirmationUnavailable("interrupted"))
        self.assertEqual(self.stream.command.call_count, 4)
        self.stream.reset_mock()
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unknown"):
            self.run_registration([acceptance.AcceptanceFailure("unknown")])
        self.assertEqual(self.stream.command.call_count, 1)

    def test_audit_requires_exact_scope_and_the_requested_revision(self):
        def event(action, **fields):
            return {"address": self.address, "eventId": action, "action": action, **fields}

        first = {"auditEvents": [event("ConfirmEnvironmentRegistration"), event("AssignController")],
                 "nextPageToken": "next"}
        second = {"auditEvents": [event("ReportStatus", revision="1"), event("ReplaceSpec", revision="1")]}
        with redirect_stdout(io.StringIO()):
            self.runner.command = Mock(side_effect=[first, second])
            self.runner.verify_audit(self.stream, self.address, "1")
            self.assertEqual(self.runner.command.call_args.args[-2:], ("--page-token", "next"))
            for page in (first, {"auditEvents": [event("ReportStatus", revision="2"), second["auditEvents"][1]]},
                         {"auditEvents": [event("ReportStatus", address={}, revision="1"), second["auditEvents"][1]]}):
                self.runner.command = Mock(side_effect=[first, page])
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.verify_audit(self.stream, self.address, "1")

    def test_web_probe_uses_only_the_pinned_application(self):
        component, = acceptance.web_spec("image")["components"]
        self.assertEqual((component["kind"], component["componentId"], component["image"]), ("web", "app", "image"))
        self.assertNotIn("route", component)
        self.assertEqual(component["containerPort"], component["readinessProbe"]["port"])
        argv = component["command"]["values"] + component["args"]["values"]
        self.assertEqual(argv[:-1], ["/usr/bin/nc", "-lk", "-p", "8080", "-e", "/bin/busybox", "timeout", "3",
                                     "/bin/busybox", "awk"])
        self.assertIn("iori-ready", argv[-1])
        self.assertIn(r"^GET \/ready HTTP\/1\.[01]\r$", argv[-1])
        with self.assertRaises(ValueError):
            acceptance.readiness_listener("unexpected")


class WebUpdateTest(unittest.TestCase):
    address = {"accountId": "account", "projectId": "project", "applicationId": "app", "environmentId": "env"}
    image = "zot/app@" + acceptance.ALPINE_DIGEST

    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.phase = Mock()
        self.runner.observe = Mock()
        self.runner.verify_audit = Mock()
        self.runner.validate_spec = Mock(return_value={"valid": True})
        self.console = Mock()
        self.statuses = [
            {"address": self.address, "revision": old, "desiredRevision": new, "result": "superseded", "state": "superseded"}
            for old, new in [("1", "2"), ("2", "3")]
        ]
        self.history = {"specRevisions": [{"revision": rev, "specDigest": digest}
                                         for rev, digest in [("3", "A"), ("2", "B"), ("1", "A")]]}

    def update(self, revisions=("2", "3"), digests=("A", "B", "A")):
        self.runner.managed_https_backend_uids = Mock(return_value=("service", "policy", "route"))
        self.runner.write_revision = Mock(side_effect=[{"revision": revision} for revision in revisions])
        self.runner.history_digest = Mock(side_effect=digests)
        self.runner.verify_web = Mock(side_effect=("pod2", "pod3"))
        self.runner.verify_managed_https = Mock()
        self.runner.command = Mock(side_effect=[*self.statuses, self.history])
        self.runner.web_update(self.console, self.address, self.image, "1")

    def test_web_update_and_rollback_require_exact_history_and_audits(self):
        self.update()
        self.assertEqual([c.args[2:] for c in self.runner.write_revision.call_args_list], [
            ("deploy", "--env", "env", "--spec", "web-next.yaml"),
            ("rollback", "--env", "env", "--to", "1"),
        ])
        self.assertEqual(self.runner.verify_web.call_args_list, [
            call("account", "app", "env", "2", self.image, b"iori-next2", app_port=8081),
            call("account", "app", "env", "3", self.image, b"iori-ready", app_port=8080),
        ])
        self.runner.managed_https_backend_uids.assert_called_once_with(self.address, 8080)
        backend_uids = self.runner.managed_https_backend_uids.return_value
        self.assertEqual(self.runner.verify_managed_https.call_args_list, [
            call(self.console, self.address, "2", b"iori-next2", "pod2", backend_uids=backend_uids),
            call(self.console, self.address, "3", b"iori-ready", "pod3", backend_uids=backend_uids),
        ])
        for check in (self.runner.observe, self.runner.verify_audit):
            self.assertEqual([c.args[-1] for c in check.call_args_list], ["2", "3"])
        name, spec = self.console.put.call_args.args
        self.assertEqual(name, "web-next.yaml")
        component, = spec["components"]
        self.assertEqual(component["image"], self.image)
        self.assertEqual((component["containerPort"], component["readinessProbe"]["port"]), (8081, 8081))
        self.assertEqual(component["args"]["values"][:4], ["-lk", "-p", "8081", "-e"])
        self.assertIn(r"Content-Length: 10\r\nConnection: close\r\n\r\niori-next2", component["args"]["values"][-1])

    def test_managed_https_backend_port_requires_every_live_resource(self):
        route = "iori-web-" + "a" * 32
        scope = "/".join(self.address[key] for key in acceptance.ADDRESS_KEYS)
        self.runner.confirmed_managed_https_routes[scope] = route + acceptance.MANAGED_HTTPS_ENVOY_DNS
        kinds = ("Service", "NetworkPolicy", "HTTPRoute")
        names = (route + "-upstream", route, route)
        uids = tuple(f"00112233-4455-4677-8899-aabbccddee0{i}" for i in range(1, 4))
        specs = (
            {"ports": [{"port": 8081, "targetPort": 8081}]},
            {"ingress": [{"ports": [{"port": 8081, "protocol": "TCP"}]}]},
            {"rules": [{"backendRefs": [{"name": names[0], "port": 8081}]}]},
        )
        objects = [{"apiVersion": api, "kind": kind, "metadata": {"name": name, "namespace": "account", "uid": uid}, "spec": spec}
                   for api, kind, name, uid, spec in zip(("v1", "networking.k8s.io/v1", acceptance.MANAGED_HTTPS_GATEWAY_VERSION),
                                                        kinds, names, uids, specs, strict=True)]
        self.runner.read_kube = Mock(side_effect=objects)
        self.assertEqual(self.runner.managed_https_backend_uids(self.address, 8081), uids)
        specs[2]["rules"][0]["backendRefs"][0]["port"] = 8080
        self.runner.read_kube = Mock(side_effect=objects)
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "did not adopt the current backend port"):
            self.runner.managed_https_backend_uids(self.address, 8081)

    def test_wrong_revision_stale_status_or_unrestored_digest_fails(self):
        for args in ({"revisions": ("1", "3")}, {"digests": ("A", "B", "C")}, {"digests": ("A", "A", "A")}):
            with self.subTest(args=args), self.assertRaises(acceptance.AcceptanceFailure):
                self.update(**args)
        self.statuses[0]["desiredRevision"] = "1"
        with self.assertRaises(acceptance.AcceptanceFailure):
            self.update()
        self.statuses[0]["desiredRevision"] = "2"
        self.history["specRevisions"].pop()
        with self.assertRaises(acceptance.AcceptanceFailure):
            self.update()

    def test_probe_requires_pinned_image_and_exact_response_for_this_revision(self):
        self.runner.kubectl = ["kubectl"]
        uid = "00112233-4455-4677-8899-aabbccddee01"
        pod = {"apiVersion": "v1", "kind": "Pod",
               "metadata": {"name": "pod", "namespace": "account", "uid": uid,
                            "labels": {"iori.pro-robotech.io/environment-id": "env"},
                            "annotations": {"iori.pro-robotech.io/spec-revision": "2",
                                            "iori.pro-robotech.io/assignment-generation": "1"}},
               "spec": {"serviceAccountName": "app", "containers": [{"name": "app", "image": self.image,
                         "ports": [{"containerPort": 8080, "protocol": "TCP"}]}]},
               "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}}
        self.runner.read_kube = Mock(return_value={"items": [pod]})
        args = ("account", "app", "env", "2", self.image, b"iori-next2")
        with patch.object(acceptance, "port_forward") as forward, \
                patch.object(acceptance.http.client, "HTTPConnection") as connection:
            forward.return_value.__enter__.return_value = 1234
            first, second = Mock(), Mock()
            connection.side_effect = [first, second] * 4
            timeline = Mock()
            timeline.attach_mock(first, "first")
            timeline.attach_mock(second, "second")
            for client in (first, second):
                response = client.getresponse.return_value
                response.status = 200
                response.read.return_value = b"iori-next2"
            self.assertEqual(self.runner.verify_web(*args), acceptance.ReadyWebPod("account", "pod", uid, self.image, 8080))
            forward.assert_called_once_with(["kubectl"], "account", "pod/pod", 8080)
            self.assertEqual(timeline.mock_calls[:4], [
                call.first.connect(), call.second.connect(),
                call.first.request("GET", "/ready"), call.second.request("GET", "/ready"),
            ])
            response.read.return_value = b"iori-ready"
            with self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.verify_web(*args)
            response.read.return_value = b"iori-next2"
            response.status = 503
            with self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.verify_web(*args)
            second.getresponse.side_effect = acceptance.http.client.RemoteDisconnected("private detail")
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "transport failed: RemoteDisconnected$"):
                self.runner.verify_web(*args)
            for client in (first, second):
                self.assertEqual(client.close.call_count, 4)
                self.assertEqual(client.getresponse.call_count, 4)
            pod["spec"]["containers"][0]["image"] = "other"
            with self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.verify_web(*args)
            self.assertEqual(forward.call_count, 4)


class ManagedHTTPSProbeTest(unittest.TestCase):
    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.kubectl = ("kubectl", "--context", "kind-isolated")
        self.scope, self.documents, pair = managed_https_profile()
        self.address = dict(zip(acceptance.ADDRESS_KEYS, self.scope.split("/")))
        self.issuer, self.certificate = pair
        self.issuer["status"] = deepcopy(self.issuer["status"])
        self.certificate["status"]["revision"] = 7
        self.route = self.certificate["metadata"]["name"].removesuffix("-tls")
        self.dns = self.route + ".prt-envoy.svc.cluster.local"
        self.root = trust.pem("root")
        self.pem_leaf = b"-----BEGIN CERTIFICATE-----\nbGVhZg==\n-----END CERTIFICATE-----\n"
        self.requester_uid = "00000000-0000-4000-8000-000000000006"
        self.issued = {
            "apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest",
            "metadata": {"name": self.route + "-tls-7", "namespace": self.address["accountId"],
                         "uid": "00000000-0000-4000-8000-000000000007",
                         "annotations": {"cert-manager.io/certificate-name": self.route + "-tls",
                                         "cert-manager.io/certificate-revision": "7"},
                         "ownerReferences": [{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "controller": True,
                                              "name": self.route + "-tls", "uid": self.certificate["metadata"]["uid"]}]},
            "spec": {"issuerRef": self.certificate["spec"]["issuerRef"],
                     "username": "system:serviceaccount:prt-cert-manager:cert-manager", "uid": self.requester_uid},
            "status": {"certificate": base64.b64encode(self.pem_leaf).decode("ascii"), "conditions": [
                {"type": "Ready", "status": "True", "reason": "Issued"}, {"type": "Approved", "status": "True"}]},
        }
        gateway_uid = "00000000-0000-4000-8000-000000000008"
        self.gateway = {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
                        "metadata": {"name": "envoy", "uid": gateway_uid},
                        "spec": {"controllerName": "gateway.envoyproxy.io/prt-envoy"}}
        labels = {"gateway.envoyproxy.io/owning-gateway-name": self.route,
                  "gateway.envoyproxy.io/owning-gateway-namespace": self.address["accountId"]}
        self.service = {"apiVersion": "v1", "kind": "Service",
                        "metadata": {"namespace": "prt-envoy", "name": self.route, "labels": labels,
                                     "uid": "00000000-0000-4000-8000-000000000009", "ownerReferences": [
                                         {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "name": "envoy",
                                          "uid": gateway_uid, "controller": True}]},
                        "spec": {"type": "ClusterIP", "selector": labels, "clusterIP": "10.96.4.1", "clusterIPs": ["10.96.4.1"],
                                 "ports": [{"port": 443, "protocol": "TCP", "targetPort": 10443}]}}
        account = self.address["accountId"]
        self.requests = [("certificaterequests.cert-manager.io", self.route + "-tls-7", "-n", account)]
        self.documents.update({
            ("serviceaccount", "cert-manager", "-n", "prt-cert-manager"): {"kind": "ServiceAccount", "metadata": {
                "name": "cert-manager", "namespace": "prt-cert-manager", "uid": self.requester_uid}},
            ("gatewayclasses.gateway.networking.k8s.io", "envoy"): self.gateway,
            ("issuers.cert-manager.io", "bao-" + self.route, "-n", account): self.issuer,
            ("certificates.cert-manager.io", self.route + "-tls", "-n", account): self.certificate,
            ("service", self.route, "-n", "prt-envoy"): self.service,
            self.requests[0]: self.issued,
        })

        self.install_backend_documents()

    def install_backend_documents(self, port=8081, revision="2"):
        account, _, app, env = self.scope.split("/")
        group = "gateway.networking.k8s.io"
        version = group + "/v1"
        prefix = "00000000-0000-4000-8000-0000000000"

        def meta(name, index, **fields):
            return {"name": name, "namespace": account, "uid": f"{prefix}{index:02d}", **fields}

        def owner(api, kind, meta, controller):
            return {"apiVersion": api, "kind": kind, "name": meta["name"], "uid": meta["uid"], "controller": controller}

        def condition(kind, generation):
            return {"type": kind, "status": "True", "observedGeneration": generation}

        def route_meta(name, index, generation):
            return meta(name, index, generation=generation, annotations=route_annotations, ownerReferences=[
                owner("apps/v1", "Deployment", deployment["metadata"], False),
            ])

        self.revision = revision
        route_generation = int(revision)
        deployment = self.documents["deployment", env, "-n", account]
        namespace = self.documents["namespace", account]
        selector = {"iori.pro-robotech.io/environment-id": env}
        revision_annotations = {"iori.pro-robotech.io/spec-revision": self.revision,
                                "iori.pro-robotech.io/assignment-generation": "1"}
        route_annotations = {acceptance.MANAGED_HTTPS_APPLICATION: app, "iori.pro-robotech.io/managed-route-id": self.route,
                             acceptance.MANAGED_HTTPS_NAMESPACE_UID: namespace["metadata"]["uid"]}
        self.replica_set = {
            "apiVersion": "apps/v1", "kind": "ReplicaSet",
            "metadata": meta(env + "-rs", 10, ownerReferences=[owner("apps/v1", "Deployment", deployment["metadata"], True)]),
            "spec": {"template": {"metadata": {"annotations": revision_annotations},
                                  "spec": {"serviceAccountName": app}}},
        }
        self.selected_pod = {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": meta(env + "-pod", 11, annotations=deepcopy(revision_annotations), labels=selector, ownerReferences=[
                owner("apps/v1", "ReplicaSet", self.replica_set["metadata"], True),
            ]),
            "spec": {"serviceAccountName": app, "nodeName": "worker", "containers": [
                {"name": "app", "image": "fixture", "ports": [{"containerPort": port, "protocol": "TCP"}]},
            ]},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                       "podIP": "10.244.0.17", "podIPs": [{"ip": "10.244.0.17"}]},
        }
        self.pod = acceptance.ReadyWebPod(account, self.selected_pod["metadata"]["name"],
                                         self.selected_pod["metadata"]["uid"], "fixture", port)
        service_name = self.route + "-upstream"
        self.backend = {
            "apiVersion": "v1", "kind": "Service", "metadata": route_meta(service_name, 12, 1),
            "spec": {"type": "ClusterIP", "selector": selector, "ipFamilies": ["IPv4"],
                     "ports": [{"name": "http", "protocol": "TCP", "port": port, "targetPort": port}]},
        }
        self.policy = {
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": route_meta(self.route, 13, 2),
            "spec": {"ingress": [{"ports": [{"protocol": "TCP", "port": port}]}]},
        }
        parent = {"group": group, "kind": "Gateway", "name": self.route, "namespace": account, "sectionName": "https"}
        self.http_route = {
            "apiVersion": version, "kind": "HTTPRoute", "metadata": route_meta(self.route, 14, route_generation),
            "spec": {"parentRefs": [deepcopy(parent)], "hostnames": [self.dns], "rules": [
                {"backendRefs": [{"name": service_name, "kind": "Service", "group": "", "port": port, "weight": 1}]},
            ]},
            "status": {"parents": [{"parentRef": parent, "controllerName": "gateway.envoyproxy.io/prt-envoy",
                                    "conditions": [condition("Accepted", route_generation), condition("ResolvedRefs", route_generation)]}]},
        }
        self.listener_gateway = {
            "apiVersion": version, "kind": "Gateway", "metadata": route_meta(self.route, 15, 1),
            "spec": {"gatewayClassName": "envoy", "listeners": [
                {"name": "https", "hostname": self.dns, "protocol": "HTTPS", "port": 443,
                 "tls": {"mode": "Terminate", "certificateRefs": [{"name": self.route + "-tls", "kind": "Secret", "group": ""}]}},
            ]},
            "status": {"conditions": [condition("Accepted", 1), condition("Programmed", 1)], "listeners": [
                {"name": "https", "attachedRoutes": 1,
                 "conditions": [condition("Accepted", 1), condition("ResolvedRefs", 1), condition("Programmed", 1)]},
            ]},
        }
        self.endpoint = {
            "addresses": ["10.244.0.17"], "nodeName": "worker",
            "targetRef": {"kind": "Pod", "namespace": account, "name": self.pod.name, "uid": self.pod.uid},
            "conditions": {"ready": True, "serving": True, "terminating": False},
        }
        self.slice = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": meta(service_name + "-abcd1", 16, labels={
                "kubernetes.io/service-name": service_name,
                "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io",
            }, ownerReferences=[owner("v1", "Service", self.backend["metadata"], True)]),
            "ports": [{"name": "http", "protocol": "TCP", "port": port}], "endpoints": [self.endpoint],
        }
        create_id = "ba049129-e8d8-4866-ae56-208213196a22"
        self.http_route["metadata"]["managedFields"] = [{
            "manager": "iori-managed-https-" + create_id, "operation": "Update", "apiVersion": version,
            "fieldsType": "FieldsV1", "fieldsV1": {"f:metadata": {"f:annotations": {
                "f:gateway.envoyproxy.io/iori-observability-binding": {}}}},
        }, {"manager": "iori-managed-https-update", "fieldsV1": {"f:spec": {}}}]
        base = ["iori.gateway.access.v2", "iori-mvp", "iori-kind", *self.scope.split("/"), "app",
                namespace["metadata"]["uid"], self.route]
        for obj, suffix in ((self.http_route, ["HTTPRoute", deployment["metadata"]["uid"], create_id]),
                            (self.listener_gateway, ["Gateway"])):
            binding = hashlib.sha256("\0".join(base + suffix).encode("ascii")).hexdigest()
            obj["metadata"]["annotations"] = {**route_annotations, acceptance.MANAGED_ACCESS_BINDING: binding}
        self.backend_uids = tuple(obj["metadata"]["uid"] for obj in (self.backend, self.policy, self.http_route))
        self.documents.update({
            ("service", service_name, "-n", account): self.backend,
            ("networkpolicy", self.route, "-n", account): self.policy,
            ("httproutes.gateway.networking.k8s.io", self.route, "-n", account): self.http_route,
            ("gateways.gateway.networking.k8s.io", self.route, "-n", account): self.listener_gateway,
            ("pod", self.pod.name, "-n", account): self.selected_pod,
            ("replicaset", self.replica_set["metadata"]["name"], "-n", account): self.replica_set,
            ("endpointslices.discovery.k8s.io", "-n", account, "-l", "kubernetes.io/service-name=" + service_name):
                {"kind": "List", "items": [self.slice]},
        })

    def wait(self, **kwargs):
        deadline = acceptance.time.monotonic() + acceptance.MANAGED_HTTPS_ISSUANCE_TIMEOUT
        return self.runner.wait_managed_https(self.scope, self.revision, self.pod, deadline=deadline, **kwargs)

    def read(self, *args, timeout):
        self.assertEqual(args[:4], (*self.runner.kubectl, "get"))
        self.assertEqual(args[-2:], ("-o", "json"))
        self.assertTrue(0 < timeout <= 10)
        self.assertEqual("--show-managed-fields=true" in args, args[4] == "httproutes.gateway.networking.k8s.io")
        fields = tuple(arg for arg in args[4:-2] if arg not in ("--ignore-not-found=true", "--show-managed-fields=true"))
        body = self.documents[fields]
        return json.dumps(body).encode() if body is not None else b""

    def test_waits_for_current_approved_issuance_and_service_ip(self):
        service = ("service", self.route, "-n", "prt-envoy")
        issued = self.requests[0]
        self.documents[service] = None
        self.documents[issued] = {"kind": "List", "items": []}
        created = iter(((service, self.service), (issued, self.issued)))
        with (patch.object(acceptance, "output", side_effect=self.read), patch.object(acceptance.time, "sleep") as sleep,
              redirect_stdout(io.StringIO()) as log):
            sleep.side_effect = lambda _: self.documents.update((next(created),))
            self.assertEqual(self.wait(), (self.route, self.root, b"leaf"))
            self.assertEqual(sleep.call_count, 2)
        self.assertEqual([line.split()[4] for line in log.getvalue().splitlines()],
                         ["stage=envoy_service", "stage=certificate_request"])

    def test_reports_absent_creation_steps_and_limits_diagnostic_reads(self):
        account = self.address["accountId"]
        keys = (("networkpolicy", self.route, "-n", account),
                ("service", self.route + "-upstream", "-n", account),
                ("certificates.cert-manager.io", self.route + "-tls", "-n", account))
        missing = dict(zip(keys, (self.policy, self.backend, self.certificate)))
        self.documents.update(dict.fromkeys(keys))
        now = 100
        arrivals = dict(zip((106, 112, 118), keys))

        def advance(seconds):
            nonlocal now
            now += seconds
            if now in arrivals:
                key = arrivals[now]
                self.documents[key] = missing[key]

        with (patch.object(acceptance, "output", side_effect=self.read) as output,
              patch.object(acceptance.time, "monotonic", side_effect=lambda: now),
              patch.object(acceptance.time, "sleep", side_effect=advance),
              redirect_stdout(io.StringIO()) as log):
            self.assertEqual(self.wait(), (self.route, self.root, b"leaf"))
        self.assertEqual([line.split()[4] for line in log.getvalue().splitlines()],
                         ["stage=network_policy_missing", "stage=backend_service_missing", "stage=certificate_missing"])
        reads = [tuple(entry.args[4:8]) for entry in output.call_args_list]
        self.assertEqual([reads.count(key) for key in keys], [4, 3, 10])

    def test_issuer_distinguishes_token_policy_from_vault_login_without_printing_messages(self):
        ready = self.issuer["status"]["conditions"][0]
        good = ready.copy()
        key = ("issuers.cert-manager.io", "bao-" + self.route, "-n", self.address["accountId"])
        policy = ("while requesting a token for the service account private/account: "
                  "serviceaccounts \"private\" is forbidden: ValidatingAdmissionPolicy "
                  "'managed-https-issuer-token.iori.pro-robotech.io' with binding "
                  "'managed-https-issuer-token.iori.pro-robotech.io' denied request: private policy text")
        login = ("while requesting a Vault token using the Kubernetes auth: "
                 "error calling Vault server: HTTP 403\nAuthorization: private token")
        self.documents[key] = None

        def report(message):
            self.documents[key] = self.issuer
            ready.update(status="False", reason="VaultError", message=message)

        changes = iter((lambda: report(policy), lambda: report(login), lambda: ready.update(good)))
        with (patch.object(acceptance, "output", side_effect=self.read),
              patch.object(acceptance.time, "sleep", side_effect=lambda _: next(changes)()),
              redirect_stdout(io.StringIO()) as log):
            self.assertEqual(self.wait(), (self.route, self.root, b"leaf"))
        self.assertEqual([line.split()[4:7] for line in log.getvalue().splitlines()[1:]], [
            ["stage=token_request_policy", "reason=VaultError", "code=403"],
            ["stage=vault_login", "reason=VaultError", "code=403"],
        ])
        self.assertIn("stage=issuer_missing", log.getvalue())
        self.assertNotIn("private", log.getvalue())

    def test_certificate_reports_only_its_current_certificate_request(self):
        for scenario in ("current", "stale_generation", "foreign_owner", "foreign_name", "previous_key"):
            with self.subTest(scenario=scenario):
                self.setUp()
                certificate = self.certificate
                status = certificate["status"]
                saved = deepcopy(status)
                generation = certificate["metadata"]["generation"]
                status["conditions"][0].update(status="False", reason="DoesNotExist")
                status["conditions"].append({"type": "Issuing", "status": "True",
                                             "observedGeneration": generation - (scenario == "stale_generation")})
                status["nextPrivateKeySecretName"] = "current-key"
                pending = deepcopy(self.issued)
                name = self.route + "-tls-8"
                meta = pending["metadata"]
                meta["name"] = name if scenario != "foreign_name" else "another-request"
                meta["annotations"].update({"cert-manager.io/certificate-revision": "8",
                                            "cert-manager.io/private-key-secret-name":
                                                "previous-key" if scenario == "previous_key" else "current-key"})
                if scenario == "foreign_owner":
                    meta["ownerReferences"][0]["uid"] = self.requester_uid
                pending["status"]["conditions"][0].update(
                    status="False", reason="Failed",
                    message="Vault failed to sign certificate: failed to sign certificate by vault: Code: 403\nprivate CSR")
                key = ("certificaterequests.cert-manager.io", name, "-n", self.address["accountId"])
                self.documents[key] = pending
                with (patch.object(acceptance, "output", side_effect=self.read) as output,
                      patch.object(acceptance.time, "sleep", side_effect=lambda _: status.update(saved)),
                      redirect_stdout(io.StringIO()) as log):
                    self.assertEqual(self.wait(), (self.route, self.root, b"leaf"))
                if scenario == "current":
                    self.assertIn("stage=vault_sign reason=Failed code=403", log.getvalue())
                else:
                    self.assertIn("stage=certificate_pending reason=DoesNotExist", log.getvalue())
                    self.assertNotIn("stage=vault_sign", log.getvalue())
                reads = [tuple(entry.args[4:8]) for entry in output.call_args_list]
                self.assertEqual(reads.count(key), 0 if scenario == "stale_generation" else 1)
                self.assertNotIn("private CSR", log.getvalue())

    def test_managed_https_discards_unlisted_condition_text_and_codes(self):
        for reason, message, expected in (
            ("private reason", "private message", "issuer_pending"),
            ("VaultError", "while requesting a Vault token using the Kubernetes auth: HTTP 418",
             "vault_login reason=VaultError"),
            ("Pending", "while requesting a token for the service account private/account: serviceaccounts "
                        "is forbidden: RBAC details", "token_request reason=Pending code=403"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(acceptance.managed_https_condition_diagnostic(
                    "issuer_pending", {"reason": reason, "message": message}), expected)

    def test_enforces_the_independent_gateway_and_route_access_log_bindings(self):
        for change in (
                lambda r, g: r["annotations"].pop(acceptance.MANAGED_ACCESS_BINDING),
                lambda r, g: g["annotations"].update({acceptance.MANAGED_ACCESS_BINDING: "0" * 64}),
                lambda r, g: r["annotations"].update({acceptance.MANAGED_ACCESS_BINDING: g["annotations"][acceptance.MANAGED_ACCESS_BINDING]}),
                lambda r, g: r["annotations"].update({"unexpected": "value"}),
                lambda r, g: r.pop("managedFields"),
                lambda r, g: r["managedFields"].append(r["managedFields"][0]),
                lambda r, g: r["managedFields"][0].update(manager="iori-managed-https-update"),
                lambda r, g: r["managedFields"][0].update(manager="iori-managed-https-ba049129-e8d8-4866-ae56-208213196a23"),
                lambda r, g: r["managedFields"][0].update(subresource="status"),
                lambda r, g: r["managedFields"][0].update(fieldsV1={})):
            self.install_backend_documents()
            change(self.http_route["metadata"], self.listener_gateway["metadata"])
            with patch.object(acceptance, "output", side_effect=self.read), self.assertRaisesRegex(
                acceptance.AcceptanceFailure, "access log|field ownership"
            ):
                self.wait()

    def test_admits_the_exact_first_revision_and_rollback_backends(self):
        for revision in ("1", "3"):
            with self.subTest(revision=revision):
                self.setUp()
                self.install_backend_documents(port=8080, revision=revision)
                with (patch.object(acceptance, "output", side_effect=self.read),
                      patch.object(acceptance.time, "sleep", side_effect=AssertionError("unexpected polling"))):
                    self.assertEqual(self.wait(backend_uids=self.backend_uids), (self.route, self.root, b"leaf"))

    def test_waits_for_new_ports_generations_and_the_privately_verified_pod(self):
        service_port = self.backend["spec"]["ports"][0]
        policy_port = self.policy["spec"]["ingress"][0]["ports"][0]
        route_port = self.http_route["spec"]["rules"][0]["backendRefs"][0]
        route_conditions = self.http_route["status"]["parents"][0]["conditions"]
        gateway_programmed = self.listener_gateway["status"]["conditions"][1]
        endpoint_port = self.slice["ports"][0]
        endpoint_ref = self.endpoint["targetRef"]
        service_port.update(port=8080, targetPort=8080)
        policy_port.update(port=8080)
        route_port.update(port=8080)
        route_conditions[1]["observedGeneration"] = 1
        gateway_programmed["observedGeneration"] = 0
        endpoint_port["port"] = 8080
        endpoint_ref["uid"] = "00000000-0000-4000-8000-000000000023"

        def current_ports():
            service_port.update(port=8081, targetPort=8081)
            policy_port.update(port=8081)
            route_port.update(port=8081)

        changes = iter((current_ports, lambda: gateway_programmed.update(observedGeneration=1),
                        lambda: route_conditions[1].update(observedGeneration=2),
                        lambda: endpoint_port.update(port=8081), lambda: endpoint_ref.update(uid=self.pod.uid)))
        with (patch.object(acceptance, "output", side_effect=self.read), patch.object(acceptance.time, "sleep") as sleep,
              redirect_stdout(io.StringIO()) as log):
            sleep.side_effect = lambda _: next(changes)()
            self.assertEqual(self.wait(backend_uids=self.backend_uids), (self.route, self.root, b"leaf"))
            self.assertEqual(sleep.call_count, 5)
        stages = [line.split()[4] for line in log.getvalue().splitlines()]
        self.assertEqual(stages, ["stage=backend_port", "stage=gateway_status", "stage=http_route_status", "stage=endpoint_slice"])
        self.assertNotIn(self.scope, log.getvalue())
        self.assertNotIn(self.pod.uid, log.getvalue())

    def test_stale_endpoint_exhausts_the_same_deadline_before_any_tls_connection(self):
        self.endpoint["targetRef"]["uid"] = "00000000-0000-4000-8000-000000000023"
        now = 100
        def advance(seconds):
            nonlocal now
            now += seconds
        with (patch.object(acceptance, "MANAGED_HTTPS_ISSUANCE_TIMEOUT", 5),
              patch.object(acceptance.time, "monotonic", side_effect=lambda: now),
              patch.object(acceptance.time, "sleep", side_effect=advance) as sleep,
              patch.object(acceptance, "output", side_effect=self.read),
              patch.object(acceptance.socket, "create_connection") as connection,
              patch.object(acceptance, "port_forward") as forward, redirect_stdout(io.StringIO()) as log):
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, r"did not become ready before the deadline \(stage=endpoint_slice\)$"):
                self.runner.verify_managed_https(Mock(), self.address, self.revision, b"iori-next2", self.pod)
            self.assertEqual(sleep.call_args_list, [call(2), call(2), call(1)])
            connection.assert_not_called()
            forward.assert_not_called()
        self.assertEqual(log.getvalue().count("stage=endpoint_slice"), 1)
        self.assertIn("remaining_ms=5000", log.getvalue())

    def test_kubernetes_read_timeout_identifies_only_the_current_stage(self):
        def output(*args, timeout):
            if args[4] == "endpointslices.discovery.k8s.io":
                raise acceptance.subprocess.TimeoutExpired(args, timeout, output=b"private fixture contents")
            return self.read(*args, timeout=timeout)

        with (patch.object(acceptance, "output", side_effect=output),
              patch.object(acceptance.time, "sleep") as sleep,
              self.assertRaisesRegex(acceptance.AcceptanceFailure, r"^managed HTTPS Kubernetes read timed out \(stage=endpoint_slice\)$") as error):
            self.wait()
        sleep.assert_not_called()
        self.assertNotIn("private fixture contents", str(error.exception))

    def test_rejects_recreated_backend_and_foreign_endpoint_or_workload_owners(self):
        for mutate, message in (
            (lambda: self.backend["metadata"].update(uid="00000000-0000-4000-8000-000000000023"), "resources were replaced"),
            (lambda: self.policy["metadata"]["ownerReferences"][0].update(uid=self.pod.uid), "different workload owner"),
            (lambda: self.slice["metadata"]["ownerReferences"][0].update(uid=self.pod.uid), "different Service owner"),
            (lambda: self.selected_pod["metadata"].update(uid=self.backend_uids[0]), "Pod changed"),
            (lambda: self.replica_set["metadata"]["ownerReferences"][0].update(uid=self.pod.uid), "different workload owner or revision"),
        ):
            with self.subTest(message=message):
                self.setUp()
                mutate()
                with (patch.object(acceptance, "output", side_effect=self.read),
                      patch.object(acceptance.time, "sleep", side_effect=AssertionError("unexpected polling")),
                      self.assertRaisesRegex(acceptance.AcceptanceFailure, message)):
                    self.wait(backend_uids=self.backend_uids)

    def test_missing_route_does_not_survive_the_deadline(self):
        with patch.object(acceptance, "MANAGED_HTTPS_ISSUANCE_TIMEOUT", 0), patch.object(acceptance, "output") as output:
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "did not become ready before the deadline"):
                self.wait()
            output.assert_not_called()

    def test_rejects_foreign_service_issuer_or_root(self):
        for mutate in (
            lambda: self.service["spec"].update(type="ExternalName"),
            lambda: self.service["spec"]["ports"][0].update(port=80),
            lambda: self.service["metadata"]["ownerReferences"][0].update(uid=self.requester_uid),
            lambda: self.issued["spec"].update(uid=self.service["metadata"]["uid"]),
            lambda: self.issued["metadata"]["annotations"].update({"cert-manager.io/certificate-revision": "1"}),
            lambda: self.issued["status"]["conditions"].append({"type": "Denied", "status": "True"}),
            lambda: self.documents[TRUST_SOURCE_READ]["data"].update({"root.crt": "other"}),
        ):
            with self.subTest(mutate=mutate):
                self.setUp()
                mutate()
                with patch.object(acceptance, "output", side_effect=self.read), self.assertRaises(acceptance.AcceptanceFailure):
                    self.wait()

    def probe(self, *, der=b"leaf", san=None, responses=None, reported=None, readiness=None):
        context = Mock()
        if readiness is None:
            readiness = [(200, b"iori-next2")]
        count = len(readiness) + 2
        tcp = [Mock() for _ in range(count)]
        tls = [Mock() for _ in range(count)]
        timeline = Mock()
        for index, connection in enumerate(tls):
            timeline.attach_mock(connection, f"tls{index}")
            connection.getpeercert.side_effect = lambda binary_form=False: der if binary_form else {
                "subjectAltName": (("DNS", self.dns if san is None else san),),
            }
        context.wrap_socket.side_effect = [nullcontext(connection) for connection in tls]
        if responses is None:
            responses = [(200, b"iori-next2")] * 2
        reply = [Mock(status=status, read=Mock(return_value=body)) for status, body in readiness + responses]
        with (patch.object(self.runner, "wait_managed_https", return_value=(self.route, self.root, b"leaf")) as wait,
              patch.object(acceptance, "port_forward", return_value=nullcontext(54321)) as forward,
              patch.object(acceptance.socket, "create_connection", side_effect=[nullcontext(client) for client in tcp]) as sockets,
              patch.object(acceptance.ssl, "SSLContext", return_value=context),
              patch.object(acceptance.http.client, "HTTPResponse", side_effect=[nullcontext(response) for response in reply]) as http_response,
              redirect_stdout(io.StringIO()) as log):
            console = Mock()
            self.runner.command = Mock(return_value={
                "url": "https://" + self.dns + "/ready", "revision": "2", "httpStatus": 200, **(reported or {}),
            })
            self.runner.verify_managed_https(console, self.address, "2", b"iori-next2", self.pod)
            self.assertEqual(self.runner.command.call_args.args[0], console)
            self.assertEqual(self.runner.command.call_args.args[2:], ("web", "check", "--env", self.address["environmentId"]))
        wait.assert_called_once_with(self.scope, "2", self.pod, deadline=ANY, backend_uids=None)
        forward.assert_called_once_with(self.runner.kubectl, "prt-envoy", "svc/" + self.route, 443)
        self.assertEqual(sockets.call_args_list, [call(("127.0.0.1", 54321), timeout=10)] * count)
        context.load_verify_locations.assert_called_once_with(cadata=self.root)
        self.assertFalse(context.hostname_checks_common_name)
        self.assertEqual(context.wrap_socket.call_args_list, [call(client, server_hostname=self.dns) for client in tcp])
        self.assertEqual(http_response.call_args_list, [call(connection) for connection in tls])
        wire = f"GET /ready HTTP/1.1\r\nHost: {self.dns}\r\nConnection: close\r\n\r\n".encode()
        self.assertEqual(timeline.mock_calls[-2:], [getattr(call, f"tls{i}").sendall(wire) for i in (count - 2, count - 1)])
        return log.getvalue()

    def test_envoy_convergence_precedes_two_new_final_connections(self):
        with patch.object(acceptance.time, "sleep") as sleep:
            log = self.probe(readiness=[(503, b""), (200, b"iori-ready"), (200, b"iori-next2")])
        self.assertEqual(sleep.call_args_list, [call(2), call(2)])
        self.assertEqual(log.count("stage=envoy_response"), 1)
        self.assertEqual(log.count("MANAGED_HTTPS_ROUTE"), 1)

    def test_envoy_never_retries_unexpected_content_or_access_failures(self):
        for response in ((200, b"other"), (403, b""), (301, b""), (200, b"iori-next2!")):
            with (self.subTest(response=response), patch.object(acceptance.time, "sleep") as sleep,
                  self.assertRaises(acceptance.AcceptanceFailure)):
                self.probe(readiness=[response])
            sleep.assert_not_called()
            self.assertFalse(self.runner.confirmed_managed_https_routes)

    def test_unprogrammed_listener_uses_only_the_remaining_budget(self):
        connect = Mock(side_effect=ConnectionResetError)
        with (patch.object(acceptance.time, "monotonic", side_effect=[100, 100.75, 101]),
              patch.object(acceptance.time, "sleep") as sleep, redirect_stdout(io.StringIO())):
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "stage=envoy_response"):
                acceptance.wait_envoy_response(101, connect, 443, b"request", b"iori-ready", "1")
        sleep.assert_called_once_with(0.25)
        connect.assert_called_once_with(ANY, 443, 1)

    def test_probes_two_connections_and_records_the_exact_route_once(self):
        self.assertIn(f"MANAGED_HTTPS_ROUTE {self.scope} {self.dns}", self.probe())
        self.assertEqual(self.runner.confirmed_managed_https_routes, {self.scope: self.dns})
        self.assertNotIn("MANAGED_HTTPS_ROUTE", self.probe())

    def test_rejects_mismatched_serving_leaf_hostname_and_either_response(self):
        for options in ({"der": b"other"}, {"san": "foreign.invalid"},
                        {"reported": {"url": "https://other.invalid/ready"}}, {"reported": {"revision": "1"}},
                        {"reported": {"httpStatus": 503}}, {"responses": [(200, b"iori-next2"), (503, b"iori-next2")]},
                        {"responses": [(200, b"iori-next2extra"), (200, b"iori-next2")]},
                        {"responses": [(200, b"iori-next2"), (200, b"iori-ready")]}):
            with self.subTest(options=options), self.assertRaises(acceptance.AcceptanceFailure):
                self.probe(**options)
            self.assertEqual(self.runner.confirmed_managed_https_routes, {})


class WebObservationTest(unittest.TestCase):
    start = 1700000000
    env = "ien-" + "1" * 17
    dns = "fixture-route.example.test"

    def ingress_event(self, elapsed=0, **fields):
        stamp = acceptance.datetime.fromtimestamp(self.start + elapsed, acceptance.timezone.utc)
        return {"timestamp": stamp.strftime("%Y-%m-%dT%H:%M:%S.123456789Z"), "method": "GET", "status": 200,
                "durationMs": 4, "bytesReceived": 0, "bytesSent": len(acceptance.WEB_OBSERVATION_BODY), **fields}

    def ingress_page(self, end, *events):
        return {"start": self.start, "end": end, "limit": acceptance.WEB_OBSERVATION_LOG_LIMIT, "events": list(events)}

    def metrics(self, end, requests=(), errors=()):
        return {"environmentId": self.env, "series": [
            {"metric": metric, "start": self.start, "end": end, "step": acceptance.WEB_OBSERVATION_STEP,
             "samples": [{"timestamp": self.start + elapsed, "value": value} for elapsed, value in samples]}
            for metric, samples in (("request-rate", requests), ("http-5xx-rate", errors))
        ]}

    def test_ingress_ignores_ready_responses_and_events_outside_the_probe_intervals(self):
        end = self.start + 30
        second = acceptance.NANOSECONDS_PER_SECOND
        probes = [(self.start * second + 100_000_000, (self.start + 2) * second),
                  ((self.start + 15) * second, (self.start + 17) * second)]
        other = [self.ingress_event(bytesSent=len(b"iori-ready")), self.ingress_event(5),
                 self.ingress_event(timestamp="2023-11-14T22:13:20.01Z"),
                 self.ingress_event(15, method="POST"), self.ingress_event(15, status=201),
                 self.ingress_event(15, bytesReceived=1)]
        for events in ([], other):
            self.assertIsNone(acceptance.web_probe_ingress_time(self.ingress_page(end, *events), self.start, end, probes))
        self.assertEqual(acceptance.web_probe_ingress_time(self.ingress_page(end, *other, self.ingress_event(16)),
                                                         self.start, end, probes), self.start + 16)
        for bad in (self.ingress_event(-1), self.ingress_event(30), self.ingress_event(durationMs=True),
                    self.ingress_event(timestamp="2023-99-23T22:13:20Z"), self.ingress_event(podName="private-pod")):
            with self.subTest(bad=bad), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.web_probe_ingress_time(self.ingress_page(end, self.ingress_event(), bad), self.start, end, probes)

    def test_metrics_require_a_positive_rate_and_measured_zero_at_the_same_new_point(self):
        end = self.start + 30
        valid = self.metrics(end, [(15, 0.25)], [(15, 0)])
        for response in (self.metrics(end), self.metrics(end, [(15, 1)]), self.metrics(end, [(15, 0)], [(15, 0)]),
                         self.metrics(end, [(15, 1)], [(30, 0)]), self.metrics(end, [(15, 1)], [(15, 1)]),
                         self.metrics(end, [(0, 1)], [(0, 0)])):
            self.assertFalse(acceptance.web_probe_metrics(response, self.env, self.start, end, self.start))
        self.assertTrue(acceptance.web_probe_metrics(valid, self.env, self.start, end, self.start))
        self.assertFalse(acceptance.web_probe_metrics(valid, self.env, self.start, end, self.start + 15))
        for response in ({**valid, "environmentId": "private-other-environment"},
                         self.metrics(end, [(14, 0.25)], [(15, 0)]), self.metrics(end, [(15, 0.25)], [(15, False)]),
                         self.metrics(end, [(15, float("inf"))], [(15, 0)]),
                         self.metrics(end, [(15, 1), (15, 1)], [(15, 0)])):
            with self.subTest(response=response), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.web_probe_metrics(response, self.env, self.start, end, self.start)

    def test_metrics_accept_partial_coverage_and_reject_unconfirmed_samples(self):
        step = acceptance.WEB_OBSERVATION_STEP
        end = self.start + 3 * step
        result = self.metrics(end, [(2 * step, 0.25)], [(2 * step, 0)])
        coverage = [{"start": self.start + step, "end": self.start + 2 * step}]
        for series in result["series"]:
            series["coverage"] = deepcopy(coverage)
        self.assertTrue(acceptance.web_probe_metrics(result, self.env, self.start, end, self.start))
        for invalid in (None, [], [{"start": self.start + 2 * step, "end": end}],
                        coverage + [{"start": self.start + 2 * step, "end": end}],
                        [{"start": self.start + 1, "end": self.start + 2 * step}]):
            response = deepcopy(result)
            response["series"][0]["coverage"] = invalid
            with self.subTest(coverage=invalid), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.web_probe_metrics(response, self.env, self.start, end, self.start)

    def verify_probe(self, frames, *, expected_error=None, probe_body=None):
        runner, console, connection = acceptance.Acceptance(), Mock(), Mock()
        runner.ensure_sign_in = Mock()
        console.reply_body.side_effect = [frame if isinstance(frame, bytes) else json.dumps(frame).encode() + b"\n"
                                          for frame in frames]
        connect = Mock(return_value=connection)
        elapsed = 0

        def sleep(seconds):
            nonlocal elapsed
            self.assertEqual(seconds, acceptance.WEB_OBSERVATION_STEP)
            elapsed += seconds

        # Model a 4 ms round trip around an Envoy start at .123456789.
        offsets = iter([120_000_000, 124_000_000] * acceptance.WEB_OBSERVATION_ATTEMPTS)
        body = acceptance.WEB_OBSERVATION_BODY if probe_body is None else probe_body
        response = Mock(status=200, read=Mock(return_value=body))
        with (patch.object(acceptance.http.client, "HTTPResponse", return_value=nullcontext(response)),
              patch.object(acceptance.time, "monotonic", side_effect=lambda: elapsed),
              patch.object(acceptance.time, "time", side_effect=lambda: self.start + elapsed),
              patch.object(acceptance.time, "time_ns", side_effect=lambda: (self.start + elapsed) * 1_000_000_000 + next(offsets)),
              patch.object(acceptance.time, "sleep", side_effect=sleep), redirect_stdout(io.StringIO()) as log):
            if expected_error:
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, expected_error) as failure:
                    runner.verify_web_observation(console, self.env, connect, 43210, self.dns)
                self.assertNotIn("private-", str(failure.exception))
            else:
                runner.verify_web_observation(console, self.env, connect, 43210, self.dns)
        self.assertNotIn(self.env, log.getvalue())
        self.assertNotIn(self.dns, log.getvalue())
        self.assertNotIn("private-", log.getvalue())
        wire = f"GET /observe HTTP/1.1\r\nHost: {self.dns}\r\nConnection: close\r\n\r\n".encode()
        self.assertEqual(connection.sendall.call_args_list, [call(wire)] * connect.call_count)
        self.assertTrue(all(entry.args[1] == 43210 and 0 < entry.args[2] <= 10 for entry in connect.call_args_list))
        self.assertTrue(all(entry.args == (console, acceptance.PORTALS[:1]) for entry in runner.ensure_sign_in.call_args_list))
        return [entry.args for entry in console.command.call_args_list], connect.call_count

    def test_observation_uses_the_paired_cli_commands_after_separate_https_requests(self):
        first, second = self.start + 15, self.start + 30
        frames = [self.ingress_page(first), self.metrics(first),
                  self.ingress_page(second, self.ingress_event(15)), self.metrics(second, [(30, 0.2)], [(30, 0)])]
        commands, probes = self.verify_probe(frames)
        self.assertEqual(probes, 2)
        expected = []
        for end in (first, second):
            args = ("env/" + self.env, "--start", str(self.start), "--end", str(end))
            target, *window = args
            expected.extend([("logs", target, "--source", "ingress", *window, "--limit", "20", "-o", "json"),
                             ("top", *args, "--step", "15s", "-o", "json")])
        self.assertEqual(commands, expected)

    def test_delayed_independent_projections_preserve_first_request_and_require_fresh_metrics(self):
        frames = []
        for count in range(1, 10):
            end = self.start + count * 15
            # The reader sees the initial event at 90s. The collector publishes
            # a complete paired sample only after both projections converge.
            events = [self.ingress_event(0)] if count >= 6 else []
            metrics = self.metrics(end, [(135, 0.2)], [(135, 0)]) if count == 9 else self.metrics(end)
            frames.extend([self.ingress_page(end, *events), metrics])
        commands, probes = self.verify_probe(frames)
        self.assertEqual((len(commands), probes), (18, 9))
        for command in commands:
            self.assertEqual(command[command.index("--start") + 1], str(self.start))

    def test_ingress_rejects_cri_flush_outside_completed_requests(self):
        frames = []
        for i in range(acceptance.WEB_OBSERVATION_ATTEMPTS):
            end = self.start + (i + 1) * acceptance.WEB_OBSERVATION_STEP
            late = self.ingress_event(i * acceptance.WEB_OBSERVATION_STEP,
                                      timestamp=acceptance.datetime.fromtimestamp(end - 15, acceptance.timezone.utc)
                                      .strftime("%Y-%m-%dT%H:%M:%S.500000000Z"))
            frames.extend([self.ingress_page(end, late),
                           self.metrics(end, [(15, 0.2)], [(15, 0)])])
        self.verify_probe(frames, expected_error="did not contain the HTTPS observation probe")

    def test_only_short_web_reads_observations_inside_the_verified_envoy_forward(self):
        route = "iori-web-" + "1" * 32
        dns = route + acceptance.MANAGED_HTTPS_ENVOY_DNS
        address = {key: prefix + "1" * 17 for key, prefix in
                   zip(acceptance.ADDRESS_KEYS, ("acc", "prj", "iap-", "ien-"))}
        for scenario in ("web", "web-update", "account-replay"):
            with self.subTest(scenario=scenario):
                runner, timeline, console, pod = acceptance.Acceptance(), Mock(), Mock(), Mock()
                runner.scenario = scenario
                runner.kubectl = ("kubectl",)
                runner.wait_managed_https = Mock(return_value=(route, "root", b"leaf"))
                runner.verify_web_metrics_binding = timeline.verify_binding
                runner.verify_web_observation = timeline.observe
                runner.command = timeline.command
                timeline.command.return_value = {"url": "https://" + dns + "/ready", "revision": "1", "httpStatus": 200}
                tcp, tls, context = Mock(), Mock(), Mock()
                tls.getpeercert.side_effect = lambda binary_form=False: (
                    b"leaf" if binary_form else {"subjectAltName": (("DNS", dns),)})
                context.wrap_socket.return_value = nullcontext(tls)
                response = Mock(status=200, read=Mock(return_value=b"iori-ready"))
                timeline.attach_mock(response.begin, "begin_response")
                with (patch.object(acceptance, "port_forward", return_value=nullcontext(43210)),
                      patch.object(acceptance.socket, "create_connection", return_value=nullcontext(tcp)),
                      patch.object(acceptance.ssl, "SSLContext", return_value=context),
                      patch.object(acceptance.http.client, "HTTPResponse", return_value=nullcontext(response)),
                      redirect_stdout(io.StringIO())):
                    runner.verify_managed_https(console, address, "1", b"iori-ready", pod)
                expected = [call.begin_response()] * 3
                if scenario == "web":
                    expected.append(call.verify_binding(address, route, "1"))
                    expected.append(call.observe(console, self.env, ANY, 43210, dns))
                expected.append(call.command(console, ANY, "web", "check", "--env", self.env))
                self.assertEqual(timeline.mock_calls, expected)

    def test_short_web_requires_the_operator_and_browser_session_to_match_the_deployment_owner(self):
        account, project, app = (prefix + "1" * 17 for prefix in ("acc", "prj", "iap-"))
        address = dict(zip(acceptance.ADDRESS_KEYS, (account, project, app, self.env)))
        owner = "usr" + "1" * 17
        registry = "192.0.2.1:5050"
        image = f"zot.prt-zot.svc.cluster.local:5000/iori/apps/{account}--{app}@{acceptance.ALPINE_DIGEST}"
        pair = [{"type": "iori.application", "id": app}, {"type": "iori.environment", "id": self.env}]
        for grantee, signed_in, targets, error in (
                (owner, owner, pair, None),
                ("private-other", owner, pair, "scoped operator grant"),
                (owner, owner, pair[:1], "scoped operator grant"),
                (owner, owner, [pair[0], {**pair[1], "id": "ien-" + "9" * 17}], "scoped operator grant"),
                (owner, "private-other", pair, "signed in as the web owner")):
            with self.subTest(error=error), redirect_stdout(io.StringIO()):
                runner, console = acceptance.Acceptance(), Mock()
                runner.scenario, runner.registry = "web", registry
                runner.register_reservation, runner.assign_initial_environment, runner.observe = Mock(), Mock(), Mock()
                runner.validate_spec = Mock(return_value={"valid": True})
                runner.write_revision = Mock(return_value={"revision": "1"})
                runner.verify_replace_receipt = Mock(return_value={"principalId": owner})
                runner.read_kube = Mock(return_value={"status": {"availableReplicas": 1}, "spec": {"template": {
                    "spec": {"serviceAccountName": app, "containers": [{"image": image}]},
                }}})
                runner.verify_web, runner.verify_managed_https, runner.verify_audit = Mock(), Mock(), Mock()
                runner.command = Mock(side_effect=[
                    {"grants": [{"projectId": project, "bindingId": "fixture", "subjectId": subject}
                                for subject in (acceptance.REGISTRATION_READER, acceptance.KIND_CONTROLLER)]},
                    {"operation": {"id": "reservation", "response": {"application": address, "initialEnvironment": address}}},
                    {"grants": [{"bindingId": "fixture", "roleId": role, "projectId": project, "subjectId": grantee,
                                 "targets": targets if acceptance.PROJECT_GRANT_ROLES[role] == "iori.operator" else
                                            pair[1:] if acceptance.PROJECT_GRANT_ROLES[role] == "iori.controller" else pair[:1]}
                                for role in acceptance.APPLICATION_ROLES]},
                    {"image": image},
                    {"profile": "default", "verification": "local",
                     "vault": {"source": "browser", "state": "not-signed-in"},
                     "iori": {"subjectId": "user:" + signed_in,
                              "source": "browser", "state": "verified", "acr": "2"}},
                ])
                if error:
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, error):
                        runner.deploy(console, address)
                    runner.verify_managed_https.assert_not_called()
                else:
                    runner.deploy(console, address)
                    console.put.assert_called_once_with("spec.yaml", acceptance.web_spec(image, observation=True))
                    runner.verify_managed_https.assert_called_once_with(console, address, "1", b"iori-ready",
                                                                        runner.verify_web.return_value)

    def test_empty_data_exhausts_only_the_bounded_requests_and_access_errors_stop_immediately(self):
        frames = []
        for count in range(1, acceptance.WEB_OBSERVATION_ATTEMPTS + 1):
            end = self.start + count * acceptance.WEB_OBSERVATION_STEP
            frames.extend([self.ingress_page(end, self.ingress_event(bytesSent=len(b"iori-ready"))), self.metrics(end)])
        commands, probes = self.verify_probe(frames, expected_error="did not contain the HTTPS observation probe")
        self.assertEqual((len(commands), probes), (2 * acceptance.WEB_OBSERVATION_ATTEMPTS, acceptance.WEB_OBSERVATION_ATTEMPTS))
        first = self.start + 15
        for frame, error in ((b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)\n", "denied the console action"),
                             (acceptance.TARGET_NOT_FOUND + b"\n", "HTTP 404"),
                             (acceptance.REVISION_DEPENDENCY_UNAVAILABLE + b"\n", "HTTP 503"),
                             (b'{"private-name":1}\nprivate-output\n', "one JSON"),
                             (b'{"private-name":1,"private-name":2}\n', "duplicate fields")):
            commands, probes = self.verify_probe([self.ingress_page(first), frame], expected_error=error)
            self.assertEqual((len(commands), probes), (2, 1))
        commands, probes = self.verify_probe([], expected_error="did not return its expected response", probe_body=b"iori-ready")
        self.assertEqual((commands, probes), ([], 1))


class AccountReplayTest(unittest.TestCase):
    attach = ("/fixture/bin/iori", "admin", "attach", "--port", "17240")
    settings = ("public CA", 443, 9096)
    address = {key: prefix + "1" * 17 for key, prefix in
               zip(acceptance.ADDRESS_KEYS, ("acc", "prj", "iap-", "ien-"))}
    other_address = {key: value[:-17] + "2" * 17 for key, value in address.items()}
    committed = "2030-01-01T00:00:00Z"

    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.scenario = "account-replay"
        self.runner.phase = Mock()
        self.runner.command = Mock()
        self.console = Mock()
        self.env = self.address["environmentId"]

    def receipt(self, outcome, digit):
        return {"revision": "1", "operation": {
            "id": "ior" + digit * 17, "done": True, "principalType": "user",
            "principalId": "private-user", "createdBy": "private-user",
            "response": {"@type": acceptance.REPLACE_RECEIPT, "address": self.address,
                         "revision": "1", "result": outcome, "committedAt": self.committed},
        }}

    def ready(self):
        return {"address": self.address, "revision": "1", "desiredRevision": "1",
                "currentAssignmentGeneration": "1", "result": "ready", "state": "ready"}

    def replay_fixtures(self):
        saved, current = self.receipt("saved", "1"), self.receipt("already_current", "2")
        row = {"revision": "1", "specDigest": "sha256:" + "a" * 64, "createdAt": self.committed}
        history = {"specRevisions": [row]}
        replies = [history, self.ready(), saved, history, self.ready(), {"operation": current["operation"]},
                   history, self.ready()]
        # Each command reads its own reply, even when it should be equal to an earlier reply.
        return saved, current, [deepcopy(reply) for reply in replies]

    def verify_replay(self, saved, current, replies):
        self.runner.command = Mock(side_effect=replies)
        self.runner.write_revision = Mock(return_value=current)
        return self.runner.verify_deployment_replay(self.console, self.address, saved)

    def test_initial_assignment_has_no_declaration(self):
        status = {**self.ready(), "revision": "0", "desiredRevision": "0", "result": "wait", "state": "spec_absent"}
        for reported, history, error in (
            (status, {"specRevisions": []}, None),
            ({**status, "desiredRevision": "1"}, {"specRevisions": []}, "did not report an absent declaration"),
            (status, {"specRevisions": [], "nextPageToken": "cursor"}, "history was incomplete"),
            (status, {"specRevisions": [{"revision": "1"}]}, "already has history"),
        ):
            with self.subTest(error=error):
                self.runner.command = Mock(side_effect=[reported, history])
                if error:
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, error):
                        self.runner.verify_undeclared(self.console, self.address)
                else:
                    self.runner.verify_undeclared(self.console, self.address)
                    self.assertEqual([entry.args[2:] for entry in self.runner.command.call_args_list],
                                     [("status", "--env", self.env),
                                      ("spec", "history", "--env", self.env, "--page-size", "2")])

    def test_replay_reuses_the_original_intent_and_checks_the_separate_operation(self):
        saved, current, replies = self.replay_fixtures()
        deployment = self.verify_replay(saved, current, replies)
        self.assertEqual(deployment, acceptance.ReplayDeployment(self.address, "1", "private-user"))
        status = ("status", "--env", self.env)
        history = ("spec", "history", "--env", self.env, "--page-size", "2")
        self.assertEqual([entry.args[2:] for entry in self.runner.command.call_args_list], [
            history, status, ("resume", "--intent-file", "deploy.intent.json"), history, status,
            ("operation", "get", "--id", current["operation"]["id"]), history, status,
        ])
        self.assertIsNone(self.runner.command.call_args_list[2].kwargs["notices"])
        write = self.runner.write_revision.call_args
        self.assertEqual(write.args[2:], ("deploy", "--env", self.env, "--spec", "spec.yaml"))
        self.assertEqual(write.kwargs, {"intent": "deploy-current.intent.json", "timeout": 100})

    def test_deployment_checks_the_absent_declaration_before_writing_and_probes_private_web(self):
        account, project, app, env = (self.address[key] for key in acceptance.ADDRESS_KEYS)
        self.runner.registry = "192.0.2.1:5050"
        image = f"zot.prt-zot.svc.cluster.local:5000/iori/apps/{account}--{app}@{acceptance.ALPINE_DIGEST}"
        receipt = self.receipt("saved", "1")
        self.runner.command.side_effect = [
            {"grants": [{"projectId": project, "bindingId": "fixture", "subjectId": subject}
                        for subject in (acceptance.REGISTRATION_READER, acceptance.KIND_CONTROLLER)]},
            {"operation": {"id": "reservation", "response": {"application": self.address,
                                                              "initialEnvironment": self.address}}},
            {"grants": [{"bindingId": "fixture", "roleId": role} for role in acceptance.APPLICATION_ROLES]},
            {"image": image},
        ]
        flow = Mock()
        for name in ("register_reservation", "assign_initial_environment", "verify_undeclared", "validate_spec",
                     "write_revision", "observe", "read_kube", "verify_web", "verify_managed_https", "verify_audit", "verify_deployment_replay"):
            setattr(self.runner, name, getattr(flow, name))
        flow.assign_initial_environment.return_value = {"operation": {"response": {"address": self.address}}}
        flow.validate_spec.return_value = {"valid": True}
        flow.write_revision.return_value = receipt
        flow.read_kube.return_value = {"status": {"availableReplicas": 1}, "spec": {"template": {
            "spec": {"serviceAccountName": app, "containers": [{"image": image}]},
        }}}
        self.assertIs(self.runner.deploy(self.console, self.address), flow.verify_deployment_replay.return_value)
        self.assertEqual([entry[0] for entry in flow.mock_calls], [
            "register_reservation", "assign_initial_environment", "verify_undeclared", "validate_spec",
            "write_revision", "observe", "read_kube", "verify_web", "verify_managed_https", "verify_audit", "verify_deployment_replay",
        ])
        self.console.put.assert_called_once_with("spec.yaml", acceptance.web_spec(image))
        flow.verify_undeclared.assert_called_once_with(self.console, self.address)
        flow.verify_web.assert_called_once_with(account, app, env, "1", image)
        flow.verify_managed_https.assert_called_once_with(self.console, self.address, "1", b"iori-ready",
                                                        flow.verify_web.return_value)
        flow.verify_deployment_replay.assert_called_once_with(self.console, self.address, receipt)

    def test_replay_rejects_any_change_to_the_original_revision(self):
        for index, corrupt, error in (
            (0, lambda reply: reply["specRevisions"][0].update(createdAt="other"), "exactly the original declaration"),
            (2, lambda reply: reply["operation"].update(description="other"), "resume changed the original operation"),
            (3, lambda reply: reply["specRevisions"][0].update(specDigest="sha256:" + "b" * 64),
             "resume changed declaration history"),
            (4, lambda reply: reply.update(desiredRevision="2"), "original ready revision"),
            (5, lambda reply: reply["operation"]["response"].update(result="saved"), "differs from its read-back"),
            (6, lambda reply: reply["specRevisions"].append({"revision": "2"}), "already-current deploy changed declaration history"),
            (7, lambda reply: reply.update(currentAssignmentGeneration="2"), "original ready revision"),
        ):
            with self.subTest(index=index):
                saved, current, replies = self.replay_fixtures()
                corrupt(replies[index])
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, error):
                    self.verify_replay(saved, current, replies)
                self.assertEqual(self.runner.command.call_count, index + 1)

    def test_replay_ready_diagnoses_expired_evidence_from_one_status_read(self):
        operation_id = "ior" + "8" * 17
        observation = {"observedAt": "2030-01-01T00:00:00Z", "reportOperationId": operation_id}
        self.runner.command.return_value = {
            **self.ready(), "result": "wait", "state": "stale", "evaluatedAt": "2030-01-01T00:03:00Z",
            "freshUntil": "2030-01-01T00:02:00Z", "lastObservation": observation, "lastVerified": observation,
            "pendingRouteRetirements": 0,
        }
        phase = "read own current status"
        with self.assertRaises(acceptance.AcceptanceFailure) as failed:
            self.runner.verify_replay_ready(self.console, self.address, "1", phase)
        message = str(failed.exception)
        for item in (
            "address=match", "assignment_generation=match", "revision=match", "desired_revision=match",
            "result=wait", "state=stale", "last_observation_age_ms=180000", "last_verified_age_ms=180000",
            "freshness_remaining_ms=-60000", "last_vs_verified_report=same", "route_retirements=none",
        ):
            self.assertIn(item, message)
        self.assertRegex(message, r"checked_at=[0-9T:.+\-]+")
        self.assertNotIn(operation_id, message)
        self.assertNotIn("2030-01-01", message)
        self.runner.command.assert_called_once_with(self.console, phase, "status", "--env", self.env)

    def test_replay_ready_diagnoses_distinct_partial_evidence_without_exposing_components(self):
        first, second = "ior" + "6" * 17, "ior" + "7" * 17
        self.runner.command.return_value = {
            **self.ready(), "result": "wait", "state": "partial", "evaluatedAt": "2030-01-01T00:02:00Z",
            "lastObservation": {"observedAt": "2030-01-01T00:01:30Z", "reportOperationId": second,
                                "components": [{"id": "private-component", "verifiedEndpoint": "private-endpoint"}]},
            "lastVerified": {"observedAt": "2030-01-01T00:01:00Z", "reportOperationId": first},
            "contradictingObservation": {"observedAt": "2030-01-01T00:01:15Z"},
            "pendingRouteRetirements": 1,
            "diagnostics": [{"code": "WORKLOAD_RETIREMENT_PENDING", "message": "private-details"}],
        }
        with self.assertRaises(acceptance.AcceptanceFailure) as failed:
            self.runner.verify_replay_ready(self.console, self.address, "1", "read own current status")
        message = str(failed.exception)
        for item in ("state=partial", "last_observation_age_ms=30000", "last_verified_age_ms=60000",
                     "last_vs_verified_report=different", "contradicting_observation=reported",
                     "route_retirements=pending", "workload_retirement=reported"):
            self.assertIn(item, message)
        for item in (first, second, "private", *self.address.values()):
            self.assertNotIn(item, message)
        self.assertEqual(self.runner.command.call_count, 1)

    def test_replay_ready_reports_only_fixed_labels_for_mismatched_or_malformed_fields(self):
        unsafe = "customer-secret\nEvil log line"
        self.runner.command.return_value = {
            **self.ready(), "address": {**self.address, "applicationId": unsafe, unsafe: unsafe},
            "currentAssignmentGeneration": "2", "revision": "0", "desiredRevision": 11,
            "result": unsafe, "state": [unsafe], "freshUntil": unsafe, "evaluatedAt": unsafe,
            "lastObservation": {"observedAt": unsafe, "reportOperationId": unsafe},
        }
        with self.assertRaises(acceptance.AcceptanceFailure) as failed:
            self.runner.verify_replay_ready(self.console, self.address, "1", "read own current status")
        message = str(failed.exception)
        for item in ("address=different(applicationId,shape)", "assignment_generation=newer", "revision=older",
                     "desired_revision=invalid", "result=unknown", "state=unknown", "freshness_remaining_ms=unavailable"):
            self.assertIn(item, message)
        for item in ("customer-secret", "Evil log line", *self.address.values()):
            self.assertNotIn(item, message)
        self.assertEqual(self.runner.command.call_count, 1)

    def test_replay_ready_does_not_repeat_success_or_an_unavailable_command(self):
        phase = "read own current status"
        self.runner.command.return_value = self.ready()
        self.runner.verify_replay_ready(self.console, self.address, "1", phase)
        self.runner.command.assert_called_once_with(self.console, phase, "status", "--env", self.env)
        self.runner.command.reset_mock()
        self.runner.command.side_effect = acceptance.AcceptanceFailure("Iori dependency unavailable")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "^Iori dependency unavailable$"):
            self.runner.verify_replay_ready(self.console, self.address, "1", phase)
        self.runner.command.assert_called_once_with(self.console, phase, "status", "--env", self.env)

    def test_already_current_must_report_the_same_revision_and_a_distinct_operation_for_the_same_user(self):
        for corrupt, error in (
            (lambda reply: reply.update(revision="2"), "unexpected deploy response or revision"),
            (lambda reply: reply["operation"].update(id="ior" + "1" * 17), "separate operation for the same user"),
            (lambda reply: reply["operation"].update(principalId="other", createdBy="other"),
             "separate operation for the same user"),
            (lambda reply: reply["operation"]["response"].update(address=self.other_address), "unexpected deploy receipt"),
        ):
            with self.subTest(error=error):
                saved, current, replies = self.replay_fixtures()
                current = deepcopy(current)
                corrupt(current)
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, error):
                    self.verify_replay(saved, current, replies)
                self.assertEqual(self.runner.command.call_count, 5)

    def test_two_browser_sessions_check_own_status_and_audit_and_both_cross_account_directions(self):
        first, second = Mock(), Mock()
        first_browser, second_browser = Mock(), Mock()
        self.runner.open_console = Mock(side_effect=[nullcontext(first), nullcontext(second)])
        self.runner.verify_team_access = Mock()
        self.runner.ensure_sign_in = Mock()
        self.runner.verify_replay_ready = Mock()
        self.runner.verify_audit = Mock()
        self.runner.deploy_as_fresh_user = Mock(side_effect=[
            acceptance.ReplayDeployment(self.address, "1", "first-user"),
            acceptance.ReplayDeployment(self.other_address, "1", "second-user"),
        ])
        with patch.object(acceptance, "Browser", side_effect=[first_browser, second_browser]) as browser:
            self.runner.account_replay(self.attach, self.settings)
        self.assertEqual(browser.call_args_list, [call(*self.settings), call(*self.settings)])
        sessions = [call(self.attach, first_browser), call(self.attach, second_browser)]
        self.assertEqual(self.runner.deploy_as_fresh_user.call_args_list, sessions)
        self.runner.verify_team_access.assert_called_once_with(
            self.attach, first_browser, second_browser,
            acceptance.ReplayDeployment(self.address, "1", "first-user"),
            acceptance.ReplayDeployment(self.other_address, "1", "second-user"),
        )
        self.assertEqual(self.runner.open_console.call_args_list, sessions)
        self.assertEqual(self.runner.verify_audit.call_args_list,
                         [call(first, self.address, "1"), call(second, self.other_address, "1")])
        self.assertEqual([entry.args[:3] for entry in self.runner.verify_replay_ready.call_args_list],
                         [(first, self.address, "1")] * 2 + [(second, self.other_address, "1")] * 2)
        for console, foreign in ((first, self.other_address), (second, self.address)):
            env = foreign["environmentId"]
            self.assertEqual(console.method_calls, [
                call.command("status", "--env", env), call.expect_target_not_found(),
                call.command("audit", "list", "--env", env), call.expect_target_not_found(),
            ])

    def test_colliding_principals_or_addresses_cannot_count_as_cross_account_checks(self):
        self.runner.open_console = Mock()
        for address, principal, error in (
            (self.other_address, "private-user", "fixture user collision"),
            ({**self.other_address, "projectId": self.address["projectId"]}, "other-user", "deployment address collision"),
            ({**self.other_address, "environmentId": ""}, "other-user", "deployment address collision"),
        ):
            with self.subTest(error=error):
                self.runner.deploy_as_fresh_user = Mock(side_effect=[
                    acceptance.ReplayDeployment(self.address, "1", "private-user"),
                    acceptance.ReplayDeployment(address, "1", principal),
                ])
                with patch.object(acceptance, "Browser"), self.assertRaisesRegex(acceptance.AcceptanceFailure, error):
                    self.runner.account_replay(self.attach, self.settings)
        self.runner.open_console.assert_not_called()


class TeamAccessTest(unittest.TestCase):
    attach = AccountReplayTest.attach
    account = "acc" + "3" * 17
    sibling = "prj" + "3" * 17
    project = "prj" + "4" * 17
    user = "usr" + "2" * 17
    binding = "acb" + "4" * 17
    observer_binding = "acb" + "5" * 17
    operator_binding = "acb" + "6" * 17
    operation = "iop" + "4" * 17
    app = "iap-" + "5" * 17
    env = "ien-" + "5" * 17
    neighbor = "ien-" + "6" * 17
    reservation = "ior" + "5" * 17
    registration = "ior" + "6" * 17
    neighbor_reservation = "ior" + "7" * 17
    neighbor_registration = "ior" + "8" * 17
    stamp = "2026-01-01T00:00:00.120Z"
    now = 1767225602
    name = "iori-accept-team-" + "5" * 16
    email = "iori-" + "a" * 32 + "@kaname-helm.test"
    hidden = acceptance.TEAM_PROJECT_HIDDEN + b"\n"
    denied = b"Iori request failed (HTTP 403, FORBIDDEN_ACTION)\n" + AdminStreamTest.request_id
    target_hidden = acceptance.TARGET_NOT_FOUND + b"\n" + AdminStreamTest.request_id
    get_project = ("get", "project", project, "-o", "json")
    get_sibling = ("get", "project", sibling, "-o", "json")
    get_catalog = ("get", "projects", "--account", account, "-o", "json")
    get_apps = ("get", "apps", "--project", project, "--page-size", "1", "-o", "json")
    get_grant = ("get", "grant/" + binding, "--project", project, "-o", "json")
    create_grant = ("grant", "create", "--account", account, "--project", project, "--user", user,
                    "--role", "iam.project.view", "--intent-file", "team-view.intent.json", "-o", "json")
    revoke_grant = ("grant", "revoke", binding, "--project", project, "--confirm", binding,
                    "--intent-file", "team-revoke.intent.json", "-o", "json")
    get_observer = ("get", "grant/" + observer_binding, "--project", project, "-o", "json")
    create_observer = ("grant", "create", "--account", account, "--project", project, "--user", user,
                       "--role", "iori.observer", "--app", app, "--env", env, "--intent-file", "observe.json",
                       "-o", "json")
    revoke_observer = ("grant", "revoke", observer_binding, "--project", project, "--confirm", observer_binding,
                       "--intent-file", "observe-revoke.json", "-o", "json")
    get_operator = ("get", "grant/" + operator_binding, "--project", project, "-o", "json")
    create_operator = ("grant", "create", "--account", account, "--project", project, "--user", user,
                       "--role", "iori.operator", "--app", app, "--env", env, "--intent-file", "operator.json",
                       "-o", "json")
    revoke_operator = ("grant", "revoke", operator_binding, "--account", account, "--project", project,
                       "--app", app, "--env", env, "--confirm", operator_binding,
                       "--intent-file", "operator-revoke.json", "-o", "json")
    history = ("spec", "history", "--env", env, "-o", "json")
    neighbor_history = ("spec", "history", "--env", neighbor, "-o", "json")

    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.ensure_sign_in = Mock()
        self.owner = SimpleNamespace()
        self.recipient = SimpleNamespace(verified_email=self.email)
        self.first = acceptance.ReplayDeployment(AccountReplayTest.address, "1", "usr" + "1" * 17)
        self.second = acceptance.ReplayDeployment(AccountReplayTest.other_address, "1", self.user)
        self.team = {"accountId": self.account, "name": self.name}
        self.shared = {"accountId": self.account, "accountName": self.name, "projectId": self.project,
                       "name": "shared"}
        self.active = {"bindingId": self.binding, "projectId": self.project, "roleId": "rol7ad445624b1d0e9a1",
                       "subjectType": "user", "subjectId": self.user, "targetType": "resources",
                       "targets": [{"type": "iam.project", "id": self.project}], "status": "ACTIVE"}
        self.revoked = {**self.active, "status": "REVOKED"}
        self.app_scope = {"accountId": self.account, "projectId": self.project, "applicationId": self.app}
        self.env_scope = {**self.app_scope, "environmentId": self.env}
        self.neighbor_scope = {**self.app_scope, "environmentId": self.neighbor}
        self.application = {"id": self.app, "accountId": self.account, "projectId": self.project,
                            "name": "observer-smoke", "registration": "confirmed", "createdAt": self.stamp}
        self.environment = {**self.application, "id": self.env, "name": "staging", "applicationId": self.app}
        self.restricted = {"environment": self.environment, "specState": "restricted"}
        self.full_view = {"environment": self.environment, "specState": "absent"}
        self.description = {**self.restricted, "environment": {**self.environment, "createdAt": "2026-01-01T00:00:00.12Z"},
                            "state": "spec_absent", "result": "wait", "nextAction": "wait",
                            "hint": "No revision has been deployed. Ask the environment owner to deploy the application."}
        self.targets = [{"type": "iori.application", "id": self.app}, {"type": "iori.environment", "id": self.env}]
        self.observer = {**self.active, "bindingId": self.observer_binding, "roleId": "rol3fefd7d72cd8f3a8b",
                         "targets": self.targets}
        self.observer_revoked = {**self.observer, "status": "REVOKED"}
        self.operator = {**self.active, "bindingId": self.operator_binding, "roleId": acceptance.TEAM_OPERATOR_ROLE,
                         "targets": self.targets[1:]}
        self.operator_revoked = {**self.operator, "status": "REVOKED"}
        self.operator_revoke_command = " ".join(("iori", *self.revoke_operator[:-4]))
        self.empty_history = {"specRevisions": []}
        self.member = {"accountId": self.account, "userId": self.user, "membershipId": "mbr-" + "6" * 17,
                       "state": "ACTIVE"}
        target = "env/" + self.env
        end = self.now - 2
        start = end - 60
        window = ("--start", str(start), "--end", str(end))
        self.observer_commands = [(*args, "-o", "json") for args in (
            ("get", target), ("describe", target), ("get", "app/" + self.app),
            ("get", "envs", "--app", self.app, "--page-size", "2"), ("top", target, *window, "--step", "15s"),
            ("logs", target, "--source", "ingress", *window, "--limit", "1"),
        )]
        self.observer_replies = [self.restricted, self.description, self.application, {"environments": [self.environment]},
                                 {"environmentId": self.env, "series": [
                                     {"metric": metric, "start": start, "end": end, "step": 15, "samples": []}
                                     for metric in ("request-rate", "http-5xx-rate")]},
                                 {"start": start, "end": end, "limit": 1, "events": []}]
        top_denial = self.target_hidden + acceptance.TEAM_TOP_HIDDEN_HINT + b"\n"
        self.observer_denials = [self.target_hidden] * 4 + [top_denial, self.target_hidden]

    @staticmethod
    def frame(data):
        return json.dumps(data, separators=(",", ":")).encode() + b"\n"

    def receipt(self, data, **metadata):
        return self.frame({**metadata, "operationId": self.operation, "status": "succeeded", "result": data})

    def console(self, *replies):
        console = object.__new__(acceptance.AdminStream)
        console.reply_body = Mock(side_effect=[value if isinstance(value, bytes) else self.frame(value)
                                               for value in replies])
        console.command = Mock()
        console.expect = Mock()
        console.send = Mock()
        return console

    @staticmethod
    def commands(console):
        return [entry.args for entry in console.command.call_args_list]

    def grant_reply(self, grant, *, revoke_command=None):
        notice = (f"Kaname operation {self.operation}. Check iori get grant/{grant['bindingId']}"
                  f" --project {self.project} --profile default\n").encode()
        receipt = {"operationId": self.operation, "grant": grant}
        if revoke_command is not None:
            receipt["revokeCommand"] = revoke_command
        return notice + self.frame(receipt)

    def project_grant_reply(self, rows):
        roles = {name: role for role, name in acceptance.PROJECT_GRANT_ROLES.items()}
        notices, grants = [], []
        for index, (role, subject, targets) in enumerate(rows, start=1):
            binding, operation = "acb" + str(index) * 17, "iop" + str(index) * 17
            grants.append({"bindingId": binding, "operationId": operation, "projectId": self.project,
                           "roleId": roles[role], "subjectId": subject, "targets": targets})
            notices.extend((f"Submitting grant step {role}/{subject} for Project {self.project}\n",
                            f"Kaname project grant operation {operation}\n",
                            f"Check {role} with get grant/{binding} --project {self.project}\n"))
        return "".join(notices).encode() + self.frame({"grants": grants})

    def setup_journey(self, *, invite=None, viewer_apps=None, current_member=None, observer_env=None,
                      operator_history=None, operator_neighbor=None, neighbor_owner_history=None):
        created = {**self.shared, "accountName": ""}
        project_frame = (b"Iori project creation intent team-project.intent.json\n"
                         b"Check the accepted Kaname operation with iori project status --operation "
                         + self.operation.encode() + b"\n"
                         + self.receipt(created, accountId=self.account, projectId=self.project, name="shared"))
        setup = self.console(self.receipt({"accountId": self.account, "defaultProjectId": self.sibling}, name=self.name),
                             self.team, project_frame, self.shared,
                             {**self.shared, "projectId": self.sibling, "name": "default"}, b"",
                             invite if invite is not None else self.receipt(self.member, accountId=self.account),
                             self.member if current_member is None else current_member)
        baseline = self.console(self.team, self.hidden, self.hidden, {"projects": []})
        service_grants = self.project_grant_reply([
            ("iam.project.view", subject, [{"type": "iam.project", "id": self.project}])
            for subject in (acceptance.REGISTRATION_READER, acceptance.KIND_CONTROLLER)
        ])
        reservation = {"operation": {"id": self.reservation, "done": True, "response": {
            "application": self.app_scope, "initialEnvironment": self.env_scope}}}
        reservation = (b"Iori intent file /workspace/session/team-observer-app.intent.json\n"
                       + b"Iori reservation operation " + self.reservation.encode() + b"\n" + self.frame(reservation))
        app_grants = self.project_grant_reply([
            ("iori.operator", self.first.principal, self.targets),
            ("iori.controller", acceptance.KIND_CONTROLLER, self.targets[1:]),
            ("iori.image_user", self.first.principal, self.targets[:1]),
            ("iori.image_publisher", self.first.principal, self.targets[:1]),
        ])
        registration = {"operation": {"id": self.registration, "done": True, "principalType": "user",
                        "principalId": self.first.principal, "createdBy": self.first.principal, "response": {
                            "address": self.env_scope, "@type": "type.googleapis.com/kacho.cloud.iori.v1.RegistrationReceipt",
                            "result": "confirmed"}}}
        status = {"address": self.env_scope, "revision": "0", "desiredRevision": "0", "state": "spec_absent",
                  "result": "wait", "nextAction": "wait"}
        neighbor_reservation = {"operation": {"id": self.neighbor_reservation, "done": True, "principalType": "user",
                                "principalId": self.first.principal, "createdBy": self.first.principal, "response": {
                                    "environment": self.neighbor_scope}}}
        neighbor_reservation = (b"Iori intent file /workspace/session/second.intent.json\n"
                                + b"Iori reservation operation " + self.neighbor_reservation.encode() + b"\n"
                                + self.frame(neighbor_reservation))
        neighbor_grants = self.project_grant_reply([
            ("iori.operator", self.first.principal, [{"type": "iori.environment", "id": self.neighbor}]),
            ("iori.controller", acceptance.KIND_CONTROLLER, [{"type": "iori.environment", "id": self.neighbor}]),
        ])
        neighbor_registration = {"operation": {**registration["operation"], "id": self.neighbor_registration,
                                 "response": {**registration["operation"]["response"], "address": self.neighbor_scope}}}
        grant = self.console(service_grants, reservation, app_grants, registration, registration, self.application,
                             self.full_view, status, neighbor_reservation, neighbor_grants, neighbor_registration,
                             neighbor_registration, self.empty_history,
                             self.empty_history if neighbor_owner_history is None else neighbor_owner_history,
                             self.grant_reply(self.active))
        active = self.console(self.hidden, self.shared, self.hidden, {"projects": [self.shared]},
                              viewer_apps if viewer_apps is not None else {"applications": []}, *self.observer_denials, self.shared)
        give_observer = self.console(self.grant_reply(self.observer), acceptance.TEAM_GRANT_HIDDEN + b"\n",
                                     {**self.observer, "targets": self.targets[::-1]})
        use_observer = self.console(self.target_hidden, observer_env if observer_env is not None else self.restricted,
                                    *self.observer_replies[1:], *[self.target_hidden] * 5, {"applications": [self.application]})
        stop_observer = self.console(self.observer, self.grant_reply(self.observer_revoked), self.observer,
                                     self.observer_revoked)
        after_observer = self.console(self.restricted, *self.observer_denials, {"applications": []},
                                      self.target_hidden, self.shared, self.hidden, {"projects": [self.shared]})
        give_operator = self.console(self.grant_reply(self.operator, revoke_command=self.operator_revoke_command),
                                     acceptance.TEAM_GRANT_HIDDEN + b"\n", self.operator)
        use_operator = self.console(self.target_hidden, self.denied,
                                    self.empty_history if operator_history is None else operator_history,
                                    self.full_view, *[self.target_hidden] * 3,
                                    self.target_hidden if operator_neighbor is None else operator_neighbor, {"applications": []})
        stop_operator = self.console(self.operator, self.grant_reply(self.operator_revoked), self.operator,
                                     self.operator_revoked)
        after_operator = self.console(self.full_view, self.target_hidden, self.empty_history, self.denied,
                                      self.target_hidden, self.target_hidden, self.shared)
        revoke = self.console(self.active, self.grant_reply(self.revoked),
                              self.active, self.revoked)
        after = self.console(self.shared, self.hidden, self.hidden, {"projects": []}, self.team)
        self.observer_sessions = (give_observer, use_observer, stop_observer, after_observer)
        self.operator_sessions = (give_operator, use_operator, stop_operator, after_operator)
        # A failed recipient check still enters the grant owner's cleanup session.
        sessions = [setup, baseline, grant, active]
        if viewer_apps is None:
            sessions.extend((give_observer, use_observer, stop_observer))
            if observer_env is None:
                sessions.extend((after_observer, give_operator, use_operator, stop_operator))
                if operator_history is None and operator_neighbor is None:
                    sessions.append(after_operator)
        sessions.extend((revoke, after))
        self.runner.open_console = Mock(side_effect=[nullcontext(console) for console in sessions])
        return setup, baseline, grant, active, revoke, after

    def run_journey(self):
        with patch.object(acceptance.secrets, "token_hex", return_value="5" * 16), \
                patch.object(acceptance.time, "sleep"), patch.object(acceptance.time, "time", return_value=self.now), \
                redirect_stdout(io.StringIO()) as progress:
            self.runner.verify_team_access(self.attach, self.owner, self.recipient, self.first, self.second)
        self.assertNotIn(self.email, progress.getvalue())

    def test_exact_team_journey_and_private_address_input(self):
        setup, baseline, grant, active, revoke, after = self.setup_journey()
        self.run_journey()
        give, use, stop, observer_after = self.observer_sessions
        give_operator, use_operator, stop_operator, operator_after = self.operator_sessions
        self.assertEqual(self.runner.open_console.call_args_list, [
            call(self.attach, browser, **({"portals": acceptance.PORTALS[:2]} if index != 2 else {}))
            for index, browser in enumerate((self.owner, self.recipient) * 7)
        ])
        self.assertEqual(self.commands(setup), [
            ("account", "create", "--name", self.name, "--intent-file", "team-account.intent.json", "-o", "json"),
            ("get", "account", self.account, "-o", "json"),
            ("project", "create", "--account", self.account, "--name", "shared",
             "--intent-file", "team-project.intent.json", "-o", "json"),
            self.get_project, self.get_sibling, ("put", "team-invite-address"),
            ("member", "invite", "--account", self.account, "--email-file", "team-invite-address",
             "--intent-file", "team-invite.intent.json", "-o", "json"),
            ("get", "member/" + self.user, "--account", self.account, "-o", "json"),
        ])
        setup.send.assert_called_once_with(self.email + "\n.")
        self.assertNotIn(self.email, repr(setup.command.call_args_list))
        self.assertEqual(self.commands(baseline), [("get", "account", self.account, "-o", "json"),
                                                   self.get_project, self.get_sibling, self.get_catalog])
        project_grant = ("project", "grant", "--project", self.project, "--confirm", self.project)
        self.assertEqual(self.commands(grant), [
            project_grant, ("app", "create", "--project", self.project, "--name", "observer-smoke", "--env-name",
                            "staging", "--reserve-only", "--intent-file", "team-observer-app.intent.json"),
            (*project_grant, "--reservation", self.reservation),
            ("resume", "--intent-file", "team-observer-app.intent.json"),
            ("operation", "get", "--id", self.registration), self.observer_commands[2], self.observer_commands[0],
            ("status", "--env", self.env, "-o", "json"),
            ("env", "create", "--app", self.app, "--name", "neighbor", "--reserve-only", "--intent-file", "second.intent.json"),
            (*project_grant, "--reservation", self.neighbor_reservation, "--app", self.app),
            ("resume", "--intent-file", "second.intent.json"),
            ("operation", "get", "--id", self.neighbor_registration), self.history, self.neighbor_history, self.create_grant,
        ])
        self.assertEqual(self.commands(active), [self.get_project, self.get_project, self.get_sibling,
                                                self.get_catalog, self.get_apps, *self.observer_commands, self.get_project])
        self.assertEqual(self.commands(give), [self.create_observer, self.get_observer, self.get_observer])
        self.assertEqual(self.commands(use), [self.observer_commands[0], *self.observer_commands,
                                             ("put", "observer-probe.json"), ("spec", "history", "--env", self.env, "-o", "json"),
                                             ("get", "secrets", "--env", self.env, "-o", "json"),
                                             ("get", "configs", "--env", self.env, "-o", "json"),
                                             ("get", "env/" + self.first.address["environmentId"], "-o", "json"),
                                             ("spec", "validate", "--env", self.env, "--spec", "observer-probe.json", "-o", "json"), self.get_apps])
        self.assertEqual(self.commands(stop), [self.get_observer, self.revoke_observer, self.get_observer, self.get_observer])
        self.assertEqual(self.commands(observer_after), [self.observer_commands[0], *self.observer_commands, self.get_apps,
                                                        self.history, self.get_project, self.get_sibling, self.get_catalog])
        self.assertEqual(self.commands(give_operator), [self.create_operator, self.get_operator, self.get_operator])
        self.assertEqual(self.commands(use_operator), [self.history, self.history, self.history, self.observer_commands[0],
                                                       self.observer_commands[2], ("get", "envs", "--app", self.app, "-o", "json"),
                                                       ("get", "env/" + self.neighbor, "-o", "json"), self.neighbor_history,
                                                       self.get_apps])
        self.assertEqual(self.commands(stop_operator), [self.get_operator, self.revoke_operator, self.get_operator,
                                                        self.get_operator])
        self.assertEqual(self.commands(operator_after), [self.observer_commands[0], self.observer_commands[0], self.history,
                                                         self.history, self.history, self.neighbor_history, self.get_project])
        self.assertEqual(self.commands(revoke), [self.get_grant, self.revoke_grant, self.get_grant, self.get_grant])
        self.assertEqual(self.commands(after), [self.get_project, self.get_project, self.get_sibling,
                                               self.get_catalog, ("get", "account", self.account, "-o", "json")])

    def test_revoke_still_confirms_the_binding_when_grantee_has_extra_access(self):
        _, _, _, active, revoke, after = self.setup_journey(viewer_apps={"applications": [self.application]})
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "application catalog exposed"):
            self.run_journey()
        self.assertEqual(self.commands(active)[-1], self.get_apps)
        self.assertEqual(self.commands(revoke), [self.get_grant, self.revoke_grant, self.get_grant, self.get_grant])
        after.command.assert_not_called()
        self.assertEqual(self.runner.stage, "confirm the registered application is hidden from the project viewer")

    def test_observer_cannot_receive_a_spec_or_environment_write_precondition(self):
        for extra in ({"spec": {"private": True}}, {"writePrecondition": "private-token"},
                      {"environment": {**self.environment, "writePrecondition": "private-token"}},
                      {"specState": "absent"}):
            with self.subTest(extra=list(extra)):
                _, _, _, _, revoke, after = self.setup_journey(observer_env={**self.restricted, **extra})
                _, _, stop, observer_after = self.observer_sessions
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected state") as error:
                    self.run_journey()
                self.assertNotIn("private-token", str(error.exception))
                self.assertEqual(self.commands(stop), [self.get_observer, self.revoke_observer,
                                                      self.get_observer, self.get_observer])
                self.assertEqual(self.commands(revoke), [self.get_grant, self.revoke_grant, self.get_grant, self.get_grant])
                observer_after.command.assert_not_called()
                after.command.assert_not_called()
                self.assertEqual(self.runner.stage, "confirm observer access with get env/" + self.env)

    def test_observer_grant_waits_for_the_same_pending_binding_and_rejects_any_other_scope(self):
        pending = {**self.observer, "status": "PENDING"}
        target = (self.create_observer[1:-2], self.project, self.user)
        options = {"role": acceptance.TEAM_OBSERVER_ROLE, "targets": self.targets, "different_from": self.binding}
        console = self.console(self.grant_reply(pending), acceptance.TEAM_GRANT_HIDDEN + b"\n", pending, self.observer)
        with patch.object(acceptance.time, "sleep"):
            self.assertEqual(self.runner.team_grant_change(console, *target, **options), self.observer)
        self.assertEqual(self.commands(console), [self.create_observer, *[self.get_observer] * 3])
        for wrong in ({"bindingId": self.binding}, {"roleId": self.active["roleId"]},
                      {"subjectId": self.first.principal}, {"targets": self.targets[:1]},
                      {"targets": [self.targets[0], {**self.targets[1], "id": self.first.address["environmentId"]}]}):
            with self.subTest(wrong=list(wrong)):
                console = self.console(self.grant_reply({**pending, **wrong}))
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.team_grant_change(console, *target, **options)
                self.assertEqual(self.commands(console), [self.create_observer])

    def test_operator_history_dependency_failure_fails_and_revokes_the_exact_binding(self):
        for response in (b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)\n",
                         self.denied + b"private-test-token\n",
                         {"specRevisions": [], "nextPageToken": "private-test-token"}):
            with self.subTest(response=type(response).__name__):
                _, _, _, _, revoke, after = self.setup_journey(operator_history=response)
                _, use, stop, operator_after = self.operator_sessions
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    self.run_journey()
                self.assertNotIn("private-test-token", str(error.exception))
                self.assertEqual(self.commands(use), [self.history] * 3)
                self.assertEqual(self.commands(stop), [self.get_operator, self.revoke_operator, self.get_operator,
                                                        self.get_operator])
                self.assertEqual(self.commands(revoke), [self.get_grant, self.revoke_grant, self.get_grant, self.get_grant])
                operator_after.command.assert_not_called()
                after.command.assert_not_called()
                self.assertEqual(self.runner.stage, "confirm the operator can read declaration history directly by environment ID")

    def test_empty_neighbor_history_is_a_scope_failure(self):
        self.setup_journey(operator_neighbor=self.empty_history)
        _, use, stop, operator_after = self.operator_sessions
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "outside the exact environment"):
            self.run_journey()
        self.assertEqual(self.commands(use)[-1], self.neighbor_history)
        self.assertIn(self.revoke_operator, self.commands(stop))
        operator_after.command.assert_not_called()

    def test_owner_must_confirm_the_neighbor_history_endpoint_before_a_team_grant(self):
        _, _, grant, active, revoke, _ = self.setup_journey(
            neighbor_owner_history=b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)\n")
        with self.assertRaises(acceptance.AcceptanceFailure):
            self.run_journey()
        self.assertEqual(self.commands(grant)[-2:], [self.history, self.neighbor_history])
        active.command.assert_not_called()
        revoke.command.assert_not_called()

    def test_operator_receipt_must_target_only_the_environment_and_confirm_the_revoke_command(self):
        args = (self.create_operator[1:-2], self.project, self.user)
        options = {"role": acceptance.TEAM_OPERATOR_ROLE, "targets": self.targets[1:],
                   "different_from": self.binding, "operator_address": self.env_scope}
        for reply in (self.grant_reply(self.operator),
                      self.grant_reply(self.operator, revoke_command=self.operator_revoke_command.replace(self.env, self.neighbor)),
                      self.grant_reply({**self.operator, "targets": self.targets}, revoke_command=self.operator_revoke_command)):
            with self.subTest():
                console = self.console(reply)
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.team_grant_change(console, *args, **options)
                self.assertEqual(self.commands(console), [self.create_operator])

    def test_operator_history_convergence_obeys_the_shared_deadline(self):
        self.runner.team_read = Mock(return_value=acceptance.TEAM_ACTION_FORBIDDEN)
        console = self.console()
        with patch.object(acceptance.time, "monotonic", return_value=10):
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "visibility did not converge"):
                self.runner.wait_team_read(console, self.history[:-2], self.empty_history, None,
                                           acceptance.TARGET_NOT_FOUND, deadline=10, settling=acceptance.TEAM_ACTION_FORBIDDEN)
        self.runner.team_read.assert_called_once_with(console, self.history[:-2], missing=acceptance.TARGET_NOT_FOUND,
                                                       deadline=10, settling=acceptance.TEAM_ACTION_FORBIDDEN)

    def test_exact_environment_handoff_accepts_direct_reads_without_project_visibility(self):
        get_env = ("get", "env/" + self.env, "-o", "json")
        get_catalog = ("get", "apps", "--project", self.project, "-o", "json")
        describe_env = ("describe", "env/" + self.env, "-o", "json")
        status_env = ("status", "env/" + self.env, "-o", "json")
        give = self.console(self.grant_reply(self.operator, revoke_command=self.operator_revoke_command), self.operator)
        use = self.console(self.empty_history, self.full_view, *[self.target_hidden] * 5,
                           {"environment": self.description["environment"], "specState": "absent", "nextAction": "deploy"},
                           {"address": self.env_scope, "state": "spec_absent", "revision": "0"})
        revoke = self.console(self.operator, self.grant_reply(self.operator_revoked), self.operator_revoked)
        after = self.console(self.target_hidden, self.target_hidden, self.target_hidden, self.hidden, self.team)
        self.runner.open_console = Mock(side_effect=[nullcontext(c) for c in (give, use, revoke, after)])
        with redirect_stdout(io.StringIO()):
            self.runner.verify_team_operator(self.attach, self.owner, self.recipient, self.shared,
                                             self.user, self.environment, self.neighbor)
        self.assertEqual(self.commands(give), [self.create_operator, self.get_operator])
        self.assertEqual(self.commands(use), [self.history, get_env, ("get", "app/" + self.app, "-o", "json"),
                                             ("get", "envs", "--app", self.app, "-o", "json"),
                                             ("get", "env/" + self.neighbor, "-o", "json"), self.neighbor_history,
                                             get_catalog, describe_env, status_env])
        self.assertEqual(self.commands(revoke), [self.get_operator, self.revoke_operator, self.get_operator])
        self.assertEqual(self.commands(after), [get_env, self.history, self.neighbor_history, self.get_project,
                                               ("get", "account", self.account, "-o", "json")])

    def test_invitation_must_confirm_existing_active_user_before_any_grant(self):
        for result in ({**self.member, "state": "PENDING"}, {**self.member, "userId": "usr" + "9" * 17},
                       {**self.member, "email": self.email}):
            with self.subTest(result=set(result)):
                setup, _, grant, *_ = self.setup_journey(invite=self.receipt(result, accountId=self.account))
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "exact active membership") as error:
                    self.run_journey()
                grant.command.assert_not_called()
                self.assertNotIn(self.email, str(error.exception))
                self.assertEqual(self.runner.open_console.call_count, 1)
                self.assertEqual(self.commands(setup)[-1][:2], ("member", "invite"))

    def test_membership_must_still_be_active_and_belong_to_the_invited_user(self):
        for member in ({**self.member, "state": "PENDING"}, {**self.member, "userId": "usr" + "9" * 17},
                       {**self.member, "membershipId": "mbr-" + "9" * 17}, {**self.member, "email": self.email}):
            with self.subTest(fields=set(member)):
                setup, _, grant, *_ = self.setup_journey(current_member=member)
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected state") as error:
                    self.run_journey()
                self.assertNotIn(self.email, str(error.exception))
                grant.command.assert_not_called()
                self.assertEqual(self.commands(setup)[-1], ("get", "member/" + self.user, "--account", self.account, "-o", "json"))

    def test_pending_notice_and_success_must_identify_the_same_operation_and_binding(self):
        notice = (f"Check the original operation with iori member status --operation {self.operation}"
                  " --profile default\n").encode()
        reply = notice + self.receipt(self.member, accountId=self.account)
        self.setup_journey(invite=reply)
        self.run_journey()
        wrong = b"iop" + b"9" * 17
        self.setup_journey(invite=reply.replace(self.operation.encode(), wrong, 1))
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "announced operation"):
            self.run_journey()
        for original, replacement in ((self.operation.encode(), wrong), (self.binding.encode(), b"acb" + b"9" * 17)):
            console = self.console(self.grant_reply(self.active).replace(original, replacement, 1))
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "invalid team grant mutation receipt"):
                self.runner.team_grant_change(console, self.create_grant[1:-2], self.project, self.user)
            self.assertEqual(self.commands(console), [self.create_grant])

    def test_invite_timeout_recovers_only_by_its_original_operation(self):
        console = self.console(b"Check the original operation with iori member status --operation "
                               + self.operation.encode() + b" --profile default\ncontext deadline exceeded\n",
                               {"operationId": self.operation, "accountId": self.account, "status": "pending"},
                               self.receipt(self.member, accountId=self.account))
        args = ("invite", "--account", self.account, "--email-file", "team-invite-address")
        with patch.object(acceptance.time, "sleep"):
            result = self.runner.team_operation(console, "member", args, {"accountId": self.account})
        self.assertEqual(result, self.member)
        status = ("member", "status", "--operation", self.operation, "-o", "json")
        self.assertEqual(self.commands(console), [("member", *args, "-o", "json"), status, status])

    def test_ambiguous_or_foreign_operation_receipts_never_trigger_new_writes(self):
        notice = (b"Check the original operation with iori member status --operation "
                  + self.operation.encode() + b" --profile default\n")
        for body in (b"The outcome is unknown. This intent will not submit the request again.\n",
                     notice.replace(b"member status", b"account status") + b"context deadline exceeded\n",
                     notice + b"Kaname denied the request\n",
                     notice + b"context deadline exceeded\n" + self.email.encode() + b"\n"):
            with self.subTest():
                console = self.console(body)
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    self.runner.team_operation(console, "member", ("invite",), {"accountId": self.account})
                self.assertNotIn(self.email, str(error.exception))
                self.assertEqual(self.commands(console), [("member", "invite", "-o", "json")])

    def test_grant_and_revoke_recovery_only_read_the_exact_verified_binding(self):
        notice = (f"Kaname operation {self.operation}. Check iori get grant/{self.binding}"
                  f" --project {self.project} --profile default\n").encode()
        for command, initial, expected, binding in (
            (self.create_grant, acceptance.TEAM_GRANT_HIDDEN + b"\n", self.active, None),
            (self.revoke_grant, self.active, self.revoked, self.binding),
        ):
            with self.subTest(command=command[1]):
                console = self.console(notice + b"Iori request transport is unavailable\n", initial, expected)
                with patch.object(acceptance.time, "sleep"):
                    self.assertEqual(self.runner.team_grant_change(console, command[1:-2], self.project,
                                                                   self.user, binding=binding), expected)
                self.assertEqual(self.commands(console), [command, self.get_grant, self.get_grant])

    def test_wrong_grant_target_or_recovery_scope_does_not_identify_a_binding_to_revoke(self):
        foreign = "prj" + "9" * 17
        for response in (
            self.grant_reply({**self.active, "targets": [{"type": "iam.project", "id": foreign}]}),
            (f"Kaname operation {self.operation}. Check iori get grant/{self.binding} --project {foreign}"
             " --profile default\nIori request transport is unavailable\n").encode(),
        ):
            with self.subTest():
                console = self.console(response)
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.team_grant_change(console, self.create_grant[1:-2], self.project, self.user)
                self.assertEqual(self.commands(console), [self.create_grant])

    def test_recipient_access_requires_exact_empty_catalog_and_exact_project_scope(self):
        for reply in (self.target_hidden, self.denied, self.denied + b"unexpected\n",
                      b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)\n", {},
                      {"applications": [], "nextPageToken": "private-token"}, {"applications": [self.application]}):
            with self.subTest():
                console = self.console(reply)
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.verify_team_applications(console, self.project, [])
                self.assertEqual(self.commands(console), [self.get_apps])
        console = self.console(self.shared, {**self.shared, "projectId": self.sibling})
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(acceptance.AcceptanceFailure, "neighboring"):
            self.runner.verify_team_projects(console, self.account, self.shared, self.sibling,
                                             visible=True, converging=True)
        self.assertEqual(self.commands(console), [self.get_project, self.get_sibling])

    def test_recovery_is_bounded_and_rejects_unrelated_results(self):
        console = self.console(self.hidden, self.hidden)
        with patch.object(acceptance.time, "monotonic", side_effect=(0, 0, 0, 100)), \
                self.assertRaisesRegex(acceptance.AcceptanceFailure, "did not converge"):
            self.runner.wait_team_read(console, self.get_project[:-2], self.shared, None,
                                       acceptance.TEAM_PROJECT_HIDDEN)
        self.assertEqual(self.commands(console), [self.get_project])
        console = self.console({**self.shared, "accountId": "acc" + "9" * 17})
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "unexpected state"):
            self.runner.wait_team_read(console, self.get_project[:-2], self.shared, None,
                                       acceptance.TEAM_PROJECT_HIDDEN)
        self.assertEqual(self.commands(console), [self.get_project])


class DraftRecreationTest(unittest.TestCase):
    def setUp(self):
        self.runner, self.console = acceptance.Acceptance(), Mock()
        self.runner.ensure_sign_in = Mock()
        self.source = "ien-" + "0" * 17
        self.draft = dict(accountId="account", projectId="project", applicationId="app", environmentId="ien-" + "1" * 17)
        self.new = dict(self.draft, environmentId="ien-" + "2" * 17)
        def receipt(i, target, **details):
            return {"operation": {"id": "ior" + str(i) * 17, "done": True,
                                  "response": {"environment": target, **details}}}
        first, second = receipt(1, self.draft), receipt(3, self.new)
        deleted = receipt(2, self.draft, **{"@type": "type.googleapis.com/kacho.cloud.iori.v1.EnvironmentDeletionReceipt",
                                           "result": "discarded"})
        self.answers = deepcopy([first, first, deleted, second, second, deleted, deleted,
                                 {"applications": [{"registration": "confirmed", "id": "app"}]},
                                 {"environments": [{"registration": "confirmed", "id": key, "applicationId": "app"}
                                                   for key in (self.source, self.new["environmentId"])]}])
        self.runner.register_reservation = Mock()
        self.runner.assign_initial_environment = Mock()
        self.console.project_grant_reply.return_value = {"grants": [
            {"roleId": role, "bindingId": "binding", "projectId": "project",
             "targets": [{"type": "iori.environment", "id": self.new["environmentId"]}]}
            for role in ("role02c272c55c094e54", "rol862867c9af78ae1ff")
        ]}

    def recreate(self):
        self.console.reply.side_effect = self.answers
        with redirect_stdout(io.StringIO()):
            return self.runner.create_destination(self.console, "account", "project", "app", self.source)

    def test_reserves_same_name_with_a_new_intent_and_replays_only_the_old_id(self):
        self.assertEqual(self.recreate(), self.new["environmentId"])
        commands = [request.args for request in self.console.command.call_args_list]
        creates = [args for args in commands if args[:2] == ("env", "create")]
        self.assertEqual([args[-1] for args in creates], ["draft.intent.json", "second.intent.json"])
        self.assertEqual(creates[0][:-1], creates[1][:-1])
        resource = "env/" + self.draft["environmentId"]
        self.assertEqual([args for args in commands if args[0] == "delete"], [
            ("delete", resource, "--app", "app/app", "--if-revision", "0", "--confirm", resource)] * 2)
        self.runner.register_reservation.assert_called_once_with(self.console, self.new, "second.intent.json")
        self.runner.assign_initial_environment.assert_called_once()

    def test_wrong_deleted_target_never_leads_to_registration(self):
        self.answers[2]["operation"]["response"]["environment"] = self.new
        with self.assertRaises(acceptance.AcceptanceFailure):
            self.recreate()
        self.runner.register_reservation.assert_not_called()

    def test_cannot_reuse_discarded_id_or_change_receipt(self):
        self.answers[3:5] = self.answers[:2]
        with self.assertRaises(acceptance.AcceptanceFailure):
            self.recreate()
        self.console.project_grant_reply.assert_not_called()
        self.runner.register_reservation.assert_not_called()

    def test_delayed_retry_cannot_be_a_new_deletion(self):
        self.answers[5] = deepcopy(self.answers[5])
        self.answers[5]["operation"]["id"] = "ior" + "8" * 17
        with self.assertRaises(acceptance.AcceptanceFailure):
            self.recreate()
        self.runner.assign_initial_environment.assert_not_called()


class AssignmentTest(unittest.TestCase):
    address = {"accountId": "account", "projectId": "project", "applicationId": "app", "environmentId": "env"}

    def result(self, **fields):
        return {"operation": {"id": "ior00000000000000001", "done": True, "response": {
            "@type": "type.googleapis.com/kacho.cloud.iori.v1.AssignmentReceipt",
            "result": "requested", "generation": "1", "address": self.address, **fields,
        }}}

    def run_assignment(self, console):
        runner = acceptance.Acceptance()
        runner.ensure_sign_in = Mock()
        with redirect_stdout(io.StringIO()):
            runner.assign_initial_environment(console, *self.address.values())

    def test_resumes_only_the_original_assignment_once(self):
        console = Mock()
        console.reply.side_effect = [acceptance.AssignmentUnavailable("temporary outage"), self.result()]
        self.run_assignment(console)
        self.assertEqual([call.args for call in console.command.call_args_list], [
            ("env", "assign", "--env", "env", "--controller", acceptance.KIND_CONTROLLER,
             "--expected-generation", "0", "--intent-file", acceptance.ASSIGNMENT_INTENT),
            ("resume", "--intent-file", acceptance.ASSIGNMENT_INTENT),
        ])

    def test_destination_resume_uses_its_own_assignment_and_checks_receipt(self):
        runner = acceptance.Acceptance()
        runner.ensure_sign_in = Mock()
        console = Mock()
        console.reply.side_effect = [acceptance.AssignmentUnavailable("temporary outage"),
                                     self.result(address={**self.address, "environmentId": "source"})]
        intent = acceptance.SECOND_ASSIGNMENT_INTENT
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(acceptance.AcceptanceFailure, "changed scope"):
            runner.assign_initial_environment(console, *self.address.values(), intent=intent)
        self.assertEqual([call.args for call in console.command.call_args_list], [
            ("env", "assign", "--env", "env", "--controller", acceptance.KIND_CONTROLLER,
             "--expected-generation", "0", "--intent-file", intent),
            ("resume", "--intent-file", intent),
        ])
        self.assertEqual([call.kwargs["assignment_intent"] for call in console.reply.call_args_list], [intent, intent])
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "expected journal"):
            runner.assign_initial_environment(console, *self.address.values(), intent="another.intent.json")
        self.assertEqual(console.command.call_count, 2)

    def test_job_assignment_pins_the_saved_revision_and_resumes_the_same_intent(self):
        runner, console = acceptance.Acceptance(), Mock()
        runner.ensure_sign_in = Mock()
        console.reply.side_effect = [acceptance.AssignmentUnavailable("temporary outage"), self.result()]
        intent = acceptance.SECOND_ASSIGNMENT_INTENT
        with redirect_stdout(io.StringIO()):
            runner.assign_initial_environment(console, *self.address.values(), intent=intent, expected_revision="1")
        self.assertEqual([call.args for call in console.command.call_args_list], [
            ("env", "assign", "--env", "env", "--controller", acceptance.KIND_CONTROLLER,
             "--expected-generation", "0", "--expected-spec-revision", "1", "--intent-file", intent),
            ("resume", "--intent-file", intent),
        ])

    def test_repeat_failure_and_mismatched_receipt_stop_acceptance(self):
        transient = acceptance.AssignmentUnavailable("temporary outage")
        wrong_scope = self.result(address={**self.address, "projectId": "different"})
        cases = (
            ([transient, transient, self.result()], "temporary outage", 2),
            ([transient, self.result(generation="2")], "did not reach generation", 2),
            ([transient, wrong_scope], "changed scope", 2),
            ([acceptance.AcceptanceFailure("denied"), self.result()], "denied", 1),
        )
        for replies, message, calls in cases:
            with self.subTest(message=message):
                console = Mock()
                console.reply.side_effect = replies
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, message):
                    self.run_assignment(console)
                self.assertEqual(console.command.call_count, calls)


class WorkerLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.ensure_sign_in = Mock()
        self.console = Mock()
        self.address = {"accountId": "account", "applicationId": "application", "environmentId": "env"}
        self.worker = acceptance.ScaledWorker(self.address, "image", "1", "3", "original", ())
        self.runner.service_account_uid = Mock(return_value="original")
        self.original = acceptance.worker_spec("image", replicas=2, bindings=[
            {"kind": "secret", "ref": {"id": "s", "version": "1"}},
            {"kind": "config", "ref": {"id": "c", "version": "1"}},
        ])
        stopped = deepcopy(self.original)
        stopped["components"][0]["suspended"] = True
        self.snapshots = [{"revision": revision, "specDigest": "sha256:" + digest * 64, "spec": spec}
                          for revision, digest, spec in (("3", "a", self.original), ("4", "b", stopped),
                                                         ("5", "a", deepcopy(self.original)))]
        self.replies = [{"revision": revision, "operation": {"done": True, "id": "ior" + revision * 17,
                         "principalType": "user", "principalId": "owner", "createdBy": "owner",
                         "response": {"@type": acceptance.REPLACE_RECEIPT, "address": self.address,
                                      "revision": revision, "result": "saved", "committedAt": "at"}}}
                        for revision in ("4", "5")]
        self.runner.command = Mock(side_effect=[self.snapshots[0], deepcopy(self.replies[0]), self.snapshots[1],
                                                deepcopy(self.replies[1]), self.snapshots[2]])
        self.runner.write_revision = Mock(side_effect=self.replies)
        self.runner.observe = Mock(return_value={"address": self.address})
        self.runner.verify_delivery = Mock(side_effect=[{"pod1", "pod2"}, {"pod3", "pod4"}])
        self.console.reply_body.return_value = b"Iori workload revision changed (current revision is 4, expected 3)\n"
        self.objects = [self.deployment("3", 2), self.deployment("4", 0), {"items": []},
                        self.deployment("4", 0), {"items": []}, self.deployment("5", 2)]
        self.runner.read_kube = Mock(side_effect=self.objects)

    @staticmethod
    def deployment(revision, replicas):
        labels = {"iori.pro-robotech.io/environment-id": "env"}
        return {"metadata": {"name": "env", "uid": "same", "namespace": "account",
                             "generation": 3, "labels": labels},
                "spec": {"replicas": replicas, "template": {
                    "metadata": {"labels": labels, "annotations": {"iori.pro-robotech.io/spec-revision": revision,
                                                                   "iori.pro-robotech.io/assignment-generation": "1"}},
                    "spec": {"serviceAccountName": "application"}}},
                "status": {"observedGeneration": 3, "readyReplicas": replicas}}

    def cycle(self):
        with redirect_stdout(io.StringIO()):
            return self.runner.cycle_worker(self.console, self.worker)

    def test_stop_replay_stale_start_and_restore_two_fresh_pods(self):
        self.assertEqual(self.cycle(), acceptance.replace(self.worker, scaled="5"))
        self.assertEqual(self.runner.observe.call_args_list, [
            call(self.console, "env", "4", target="suspended"), call(self.console, "env", "5", target="ready")])
        self.assertEqual(self.runner.write_revision.call_args_list, [
            call(self.console, ANY, action, "env/env", "--revision", base, "--wait=false",
                 intent=action + ".intent.json", timeout=110) for action, base in (("stop", "3"), ("start", "4"))])
        self.assertEqual(self.runner.read_kube.call_args_list.count(
            call("-n", "account", "get", "pods", "-l", "iori.pro-robotech.io/environment-id=env")), 2)

    def test_reject_terminating_pod_even_when_status_says_zero(self):
        self.objects[2]["items"].append({"metadata": {"deletionTimestamp": "now"}})
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "Pod remains"):
            self.cycle()

    def test_stale_start_must_be_refused_before_the_next_write(self):
        self.console.reply_body.return_value = b"unexpected success\n"
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "stale restart"):
            self.cycle()
        self.assertEqual(self.runner.write_revision.call_count, 1)

    def test_restart_must_preserve_bindings(self):
        self.snapshots[2]["spec"]["components"][0]["bindings"][0]["ref"]["version"] = "2"
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "original declaration"):
            self.cycle()

    def test_reject_replaced_deployment(self):
        self.objects[-1]["metadata"]["uid"] = "new"
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "Deployment"):
            self.cycle()

    def test_reject_new_operation_on_replay(self):
        self.replies[0]["operation"]["id"] = "ior" + "6" * 17
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "replaying"):
            self.cycle()

    def test_reject_stale_generation(self):
        self.objects[1]["status"]["observedGeneration"] = 2
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "Deployment"):
            self.cycle()

    def test_reject_reused_pod(self):
        self.runner.verify_delivery.side_effect = [{"pod1", "pod2"}, {"pod1", "pod3"}]
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "replace both"):
            self.cycle()


class WorkerBindingTrialTest(unittest.TestCase):
    def test_verified_app_marker_must_arrive_through_the_user_log_api(self):
        now = 1800000000
        log = dict(stream="stdout", message="iori-bindings-ok", container="app", podName="bound",
                   timestamp=acceptance.datetime.fromtimestamp(now-60, acceptance.timezone.utc).isoformat().replace("+00:00", "Z"))
        page = dict(start=now-900, end=now, limit=20, events=[log])
        runner, console = acceptance.Acceptance(), Mock()
        runner.command = Mock(side_effect=[dict(page, events=[]), page])
        runner.read_kube = Mock(return_value={"items": [{"metadata": {"uid": "verified", "name": "bound"}},
                                                      {"metadata": {"uid": "other", "name": "sibling"}}]})
        with patch.object(acceptance.time, "time", return_value=now), patch.object(acceptance.time, "sleep"):
            runner.verify_live_worker_logs(console, {"accountId": "account", "environmentId": "env"}, {"verified"})
        self.assertEqual(runner.command.call_count, 2)
        self.assertEqual(runner.command.call_args.args[2:],
                         ("logs", "env/env", "--source", "app", "--since", "15m", "--limit", "20", "-o", "json"))
        for changed in ({"podName": "sibling"}, {"container": "init"}, {"message": "unexpected"},
                        {"timestamp": "2000-01-01T00:00:00Z"}, {"stream": "stderr"}, {"private": True}):
            with self.subTest(changed=tuple(changed)), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_worker_log_page(dict(page, events=[dict(log, **changed)]), {"bound"}, now)

    def test_both_exact_grant_reads_refuse_confirmation_before_unbound_rollback(self):
        runner = acceptance.Acceptance()
        console = Mock(spec=acceptance.AdminStream)
        console.reply.side_effect = lambda **options: acceptance.AdminStream.reply(console, **options)
        runner.ensure_sign_in = Mock()
        runner.validate_spec = Mock(return_value={"valid": True})
        runner.write_revision = Mock(side_effect=[{"revision": value} for value in ("2", "3", "4")])
        runner.observe = Mock()
        runner.verify_live_worker_logs = Mock()
        runner.verify_delivery = Mock(side_effect=[set(), {"bound-pod"}, {"scaled-1", "scaled-2"}, set()])
        runner.service_account_uid = Mock(return_value="initial-sa-uid")
        account, app, env, image = "account", "app", "environment", "image"
        items = []
        for kind, item_id, binding_id in (("secret", "ise-" + "1" * 17, "acb" + "1" * 17),
                                          ("config", "icf-" + "2" * 17, "acb" + "2" * 17)):
            binding = {"kind": kind, "envName": "SMOKE_" + kind.upper(), "key": "key",
                       "ref": {"id": item_id, "version": "1"}}
            target = ("--app-intent", "first.intent.json", "--env", env, "--" + kind, item_id)
            grant = {"bindingId": binding_id, "serviceAccountId": "sva" + "3" * 17,
                     "projectId": "prj" + "4" * 17, "environmentId": env,
                     "roleId": acceptance.WORKLOAD_USE_ROLE, "target": {"type": "iori." + kind, "id": item_id},
                     "status": "ACTIVE"}
            items.append((binding, target, grant, (None, None)))
        runner.item = Mock(side_effect=items)

        def receipt(grant):
            return json.dumps(grant).encode() + b"\n"

        console.reply_body.side_effect = [
            *(receipt(grant) for _, _, grant, _ in items),
            *(receipt(grant) for _, _, grant, _ in items),
            *(receipt({**grant, "status": "REVOKED"}) for _, _, grant, _ in items),
            *(f"Kaname workload binding {grant['bindingId']}\nKaname revoked the exact workload grant\n".encode()
              for _, _, grant, _ in items),
        ]
        events = Mock()
        events.attach_mock(console.command, "command")
        events.attach_mock(runner.write_revision, "write")
        with redirect_stdout(io.StringIO()):
            address = {"accountId": account, "applicationId": app, "environmentId": env}
            saved = runner.bindings_trial(console, address, image, "1")
            runner.verify_live_worker_logs.assert_called_once_with(console, address, {"bound-pod"})
            self.assertNotIn("first.intent.json", repr(saved))
            runner.recover_worker(console, saved)

        reads = [call.command("workload", "grant", *target, "--binding", grant["bindingId"])
                 for _, target, grant, _ in items]
        def recovered(action):
            return [call.command("workload", action, "--app", app, *target[2:], "--binding", grant["bindingId"])
                    for _, target, grant, _ in items]
        self.assertEqual(events.mock_calls, [
            call.write(console, ANY, "deploy", "--env", env, "--spec", "bindings.yaml",
                       intent="bound.intent.json", timeout=110),
            call.write(console, ANY, "apply", "env/" + env, "-f", "scaled.yaml", "--if-revision", "2",
                       intent="scaled.intent.json", timeout=110),
            *reads, *recovered("grant"), *recovered("revoke"), *recovered("grant"),
            call.write(console, ANY, "rollback", "--env", env, "--to", "1",
                       intent="revert.intent.json", timeout=105),
        ])
        self.assertEqual(runner.verify_delivery.call_args_list, [
            call(account, app, env, "1", image, bound=False),
            call(account, app, env, "2", image),
            call(account, app, env, "3", image, replicas=2),
            call(account, app, env, "4", image, bound=False),
        ])


class WorkloadRevocationAcceptanceTest(unittest.TestCase):
    ADDRESS = {"accountId": "acc0123456789abcdefg", "projectId": "prj0123456789abcdefg",
               "applicationId": "iap-0123456789abcdefg", "environmentId": "ien-123456789abcdefgh"}
    UID = "190208ba-3877-448b-a182-258cbe522262"
    IMAGE = "fixture-image"

    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.console = Mock(spec=acceptance.AdminStream)
        self.env = self.ADDRESS["environmentId"]
        self.address_fields = (self.ADDRESS["accountId"], self.ADDRESS["applicationId"], self.env)
        self.items = []
        for kind, prefix, digit, key in (("secret", "ise-", "1", "token"), ("config", "icf-", "2", "marker")):
            item_id = prefix + digit * 17
            target = ("--app-intent", "first.intent.json", "--env", self.env, "--" + kind, item_id)
            grant = {"bindingId": "acb" + digit * 17, "serviceAccountId": "sva" + "3" * 17,
                     "projectId": self.ADDRESS["projectId"], "environmentId": self.env,
                     "roleId": acceptance.WORKLOAD_USE_ROLE, "target": {"type": "iori." + kind, "id": item_id},
                     "status": "ACTIVE"}
            binding = {"kind": kind, "envName": "SMOKE_" + kind.upper(), "key": key,
                       "ref": {"id": item_id, "version": "1"}}
            self.items.append((binding, target, grant, (None, None)))

    def test_reference_matches_go_for_each_versioned_permission(self):
        # Independent constants from projection_workload_binding_test.go.
        fixtures = (("secret", "ise-0123456789abcdefg", "4",
                     "sha256:adb571d9d2108718d2a6d43b3e4cf53350f3c951b325ffdd526844070eff856b"),
                    ("config", "icf-0123456789abcdefg", "3",
                     "sha256:3ba7415034d2489157add53f9f8fd7d2bc844f55518d4af69ca08dd88ae9a6ff"))
        for kind, identifier, version, expected in fixtures:
            with self.subTest(kind=kind):
                args = (self.ADDRESS, "2", self.UID, "service_account:workload-a", kind,
                        {"id": identifier, "version": version})
                options = {"installation": "fixture", "cluster": "cluster-a", "component": "component-a", "assignment": "4"}
                self.assertEqual(acceptance.workload_use_denial_ref(*args, **options), expected)
                for index, different in ((1, "3"), (2, "other-uid"), (3, "service_account:other"),
                                         (5, {"id": identifier, "version": "1"})):
                    self.assertNotEqual(acceptance.workload_use_denial_ref(*args[:index], different, *args[index+1:],
                                                                         **options), expected)

    def test_only_an_exact_fresh_warning_matches_and_both_api_logs_are_bounded_and_private(self):
        started = acceptance.datetime.fromisoformat("2026-12-19T00:00:00.123456+00:00")
        ended = acceptance.datetime.fromisoformat("2026-12-19T00:01:00+00:00")
        marker = "sha256:" + "1" * 64
        body = b"2026/12/19 00:00:01 WARN Kaname denied workload use decision_ref=" + marker.encode()
        valid = b"2026-12-19T00:00:01.123400000Z " + body
        other = [b"2026-12-19T00:00:00.123455Z " + body, b"2026-12-19T00:01:01Z " + body,
                 valid + b" credential=private-test-body", valid.replace(b"WARN", b"INFO"),
                 valid.replace(b"decision_ref=", b"other_decision_ref="), valid[:-1] + b"2"]
        self.assertFalse(acceptance.workload_use_denial_logged(b"\n".join(other), marker, started, ended))
        self.assertTrue(acceptance.workload_use_denial_logged(valid + b"\n", marker, started, ended))

        self.runner.kubectl = ("kubectl", "--context", "kind-fixture")
        names = ("iori-api-abcd-ef000", "iori-api-abcd-ef001")
        self.runner.read_kube = Mock(return_value={"items": [
            {"metadata": {"namespace": "prt-iori", "name": name,
                          "labels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}},
             "spec": {"containers": [{"name": "iori-api"}]}} for name in reversed(names)]})
        stdout = io.StringIO()
        with (redirect_stdout(stdout), patch.object(acceptance, "output", side_effect=[valid, b"\n".join(other)]) as logs,
              patch.object(acceptance, "datetime", wraps=acceptance.datetime) as clock,
              patch.object(acceptance.time, "monotonic", return_value=1)):
            clock.now.return_value = ended
            self.assertTrue(self.runner.read_workload_use_denial(marker, started, 10, "deadline"))
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(logs.call_args_list, [
            call(*self.runner.kubectl, "logs", "-n", "prt-iori", name, "-c", "iori-api", "--timestamps=true",
                 "--since-time=2026-12-19T00:00:00.123456Z", "--limit-bytes=1048576", timeout=9) for name in names])
        self.runner.read_kube.return_value["items"].pop()
        with patch.object(acceptance, "output") as logs:
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "two iori-api Pods"):
                self.runner.read_workload_use_denial(marker, started, 10, "deadline")
        logs.assert_not_called()

    def test_pending_or_terminal_status_does_not_count_without_a_matching_decision(self):
        self.runner.ensure_sign_in = Mock()
        self.runner.revoked_candidate_pods = Mock(return_value=set())
        waited = {"address": self.ADDRESS, "revision": "3", "desiredRevision": "3",
                  "currentAssignmentGeneration": "1", "result": "wait", "state": "reconciling"}
        self.runner.read_workload_use_denial = Mock()
        started = acceptance.datetime.now(acceptance.timezone.utc)
        for status, diagnostic, logs_count in (
            (waited, "no exact Kaname workload use denial", 2),
            ({**waited, "result": "attempt_failed", "state": "needs_intervention"}, "no exact Kaname workload use denial", 2),
            (acceptance.StatusUnavailable("private dependency error"), "no exact Kaname workload use denial", 0),
            ({**waited, "revision": "4"}, "did not confirm the exact desired revision", 0),
            ({**waited, "result": "ready", "state": "ready"}, "became ready while its grant was revoked", 0),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.console.reply.side_effect = [status] * 2
                self.runner.read_workload_use_denial.reset_mock(return_value=True)
                self.runner.read_workload_use_denial.return_value = False
                elapsed = [0]
                with (redirect_stdout(io.StringIO()), patch.object(acceptance, "REVOCATION_OBSERVATION_SECONDS", 6),
                      patch.object(acceptance.time, "monotonic", side_effect=lambda: elapsed[0]),
                      patch.object(acceptance.time, "sleep", side_effect=lambda delay: elapsed.__setitem__(0, elapsed[0] + delay))):
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, diagnostic):
                        self.runner.observe_revoked_revision(self.console, self.ADDRESS, "3", set(), "fixture-ref", started)
                self.assertEqual(self.runner.read_workload_use_denial.call_count, logs_count)
        self.console.reply.side_effect = [acceptance.StatusUnavailable("temporary"), waited]
        self.runner.read_workload_use_denial.return_value = True
        with redirect_stdout(io.StringIO()), patch.object(acceptance.time, "sleep"):
            self.assertEqual(self.runner.observe_revoked_revision(self.console, self.ADDRESS, "3", set(), "fixture-ref", started), set())

    def test_candidate_cannot_complete_the_credential_launcher_or_start_the_application(self):
        self.runner.carrier = "fixture-carrier"
        digest = "sha256:" + "2" * 64
        account, app, _ = self.address_fields
        pod = {"metadata": {"namespace": account, "uid": "candidate", "labels": {acceptance.WORKLOAD_ENVIRONMENT_LABEL: self.env},
                            "annotations": {acceptance.WORKLOAD_REVISION_ANNOTATION: "3",
                                            "iori.pro-robotech.io/assignment-generation": "1",
                                            "iori.pro-robotech.io/vault-delivery": "kaname-jwt",
                                            "iori.pro-robotech.io/delivery-material-digest": digest}},
               "spec": {"serviceAccountName": app, "initContainers": [{"name": "iori-launch-init", "image": self.runner.carrier,
                         "command": ["/iori-launch"], "args": ["--install", "--prepare-values", "/run/iori/delivery/delivery.json", digest]}]}}
        self.runner.read_kube = Mock(return_value={"items": [pod]})
        for key in ("state", "lastState"):
            launcher_state = {"exitCode": 7}
            pod["status"] = {"initContainerStatuses": [{"name": "iori-launch-init", key: {"terminated": launcher_state}}]}
            self.assertEqual(self.runner.revoked_candidate_pods(self.ADDRESS, "3", {"previous"}), {"candidate Pod", "launcher failed"})
            launcher_state["exitCode"] = 0
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "launcher succeeded"):
                self.runner.revoked_candidate_pods(self.ADDRESS, "3", {"previous"})
        pod["status"] = {"containerStatuses": [{"lastState": {"terminated": {"exitCode": 1}}}]}
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "application container started"):
            self.runner.revoked_candidate_pods(self.ADDRESS, "3", {"previous"})

    def configure_trial(self, *, failure=None, bad_receipt=False, failed_restore=False):
        runner = self.runner
        runner.item = Mock(side_effect=self.items)
        runner.verify_delivery = Mock(side_effect=[set(), {"baseline"}, {"secret-1", "secret-2"}, {"config-1"}, set()])
        runner.service_account_uid = Mock(return_value=self.UID)
        runner.verify_replay_ready = Mock()
        runner.verify_replace_receipt = Mock()
        runner.write_revision = Mock(side_effect=[{"revision": value} for value in ("2", "3", "4", "5")])
        runner.read_revocation_spec = Mock(return_value="fixture-digest")
        runner.observe = Mock()
        runner.observe_revoked_revision = Mock(side_effect=[failure or set(), {"candidate Pod", "launcher failed"}])
        runner.revoked_candidate_pods = Mock(return_value=set())
        revoked = set()

        def verify_existing_grant(_console, _kind, _target, grant, **_kwargs):
            if grant["bindingId"] in revoked:
                raise acceptance.WorkloadGrantRevoked("the exact Kaname workload grant was revoked")

        runner.verify_existing_grant = Mock(side_effect=verify_existing_grant)
        runner.verify_revoked_grant = Mock()

        def grant_reply(_console, _phase, _workload, operation, *args):
            grant = next(grant for _, target, grant, _ in self.items if args[:len(target)] == target)
            if operation == "revoke":
                receipt = {**grant, "status": "REVOKED"}
                if bad_receipt and grant["bindingId"] not in revoked:
                    receipt["credential"] = "private-test-credential"
                revoked.add(grant["bindingId"])
                return receipt
            if failed_restore:
                raise acceptance.AcceptanceFailure("could not restore the exact grant")
            return {**grant, "bindingId": "acb" + ("4" if grant["bindingId"].endswith("1") else "5") * 17}

        runner.command = Mock(side_effect=grant_reply)
        events = Mock()
        for method in ("command", "verify_existing_grant", "verify_revoked_grant", "write_revision", "observe",
                       "observe_revoked_revision", "read_revocation_spec"):
            events.attach_mock(getattr(runner, method), method)
        return events

    def test_both_grants_are_revoked_independently_and_the_same_desired_revisions_recover(self):
        events = self.configure_trial()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.runner.revocation_trial(self.console, self.ADDRESS, self.IMAGE, "1")
        secret, config = self.items
        for (_, target, grant, _), other, revision in ((secret, config, "3"), (config, secret, "4")):
            calls = events.mock_calls
            revoke = calls.index(call.command(self.console, ANY, "workload", "revoke", *target, "--binding", grant["bindingId"]))
            restore = calls.index(call.command(self.console, ANY, "workload", "grant", *target))
            observe = calls.index(call.observe(self.console, self.env, revision))
            denied = next(i for i, event in enumerate(calls) if event[0] == "observe_revoked_revision" and event.args[2] == revision)
            self.assertLess(revoke, denied)
            self.assertLess(denied, restore)
            self.assertLess(restore, observe)
            control_checks = [event for event in calls[revoke:restore] if event[0] == "verify_existing_grant"]
            self.assertEqual(len(control_checks), 2)
            self.assertTrue(all(event.args[2] == other[1] and event.args[3]["status"] == "ACTIVE" for event in control_checks))
            self.assertFalse(any(event[0] == "write_revision" for event in calls[restore:observe]))
        self.assertEqual([c.args[2] for c in self.runner.write_revision.call_args_list], ["deploy", "deploy", "deploy", "rollback"])
        self.assertIn("OBSERVATION secret exact Kaname workload use denial. no candidate Pod observed", stdout.getvalue())
        self.assertIn("OBSERVATION config exact Kaname workload use denial. candidate launcher exited unsuccessfully", stdout.getvalue())
        self.assertIn("RECOVERY config same desired revision ready", stdout.getvalue())

    def test_failure_restores_grant_and_attempts_unbound_rollback_without_claiming_denial(self):
        for fail, bad_receipt, failed_restore, diagnostic in (
            (acceptance.AcceptanceFailure("no exact denial"), False, False, "no exact denial"),
            (None, True, False, "invalid catalog workload grant"),
            (None, False, True, "could not restore the exact grant"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.configure_trial(failure=fail, bad_receipt=bad_receipt, failed_restore=failed_restore)
                stdout = io.StringIO()
                with redirect_stdout(stdout), self.assertRaisesRegex(acceptance.AcceptanceFailure, diagnostic):
                    self.runner.revocation_trial(self.console, self.ADDRESS, self.IMAGE, "1")
                _, target, grant, _ = self.items[0]
                self.runner.command.assert_any_call(self.console, ANY, "workload", "revoke", *target, "--binding", grant["bindingId"])
                self.runner.command.assert_any_call(self.console, ANY, "workload", "grant", *target)
                self.assertEqual(self.runner.write_revision.call_args.args[2], "rollback")
                self.assertIn("RECOVERY unbound rollback ready", stdout.getvalue())
                self.assertNotIn("RECOVERY secret same desired revision ready", stdout.getvalue())
                self.assertNotIn("private-test-credential", stdout.getvalue())
                if fail or bad_receipt:
                    self.assertNotIn("OBSERVATION", stdout.getvalue())

    def test_lost_revocation_reply_only_repeats_the_exact_revoke_after_revoked_read_back(self):
        _, target, grant, _ = self.items[0]
        revoke = ("workload", "revoke", *target, "--binding", grant["bindingId"])
        restore = ("workload", "grant", *target)
        primary = acceptance.AcceptanceFailure("the original revoke response was lost")
        denied = acceptance.AcceptanceFailure("exact read failed")
        revoked = acceptance.WorkloadGrantRevoked("the exact Kaname workload grant was revoked")
        for state, probe, expected in (("active", None, [revoke]), ("unknown", denied, [revoke]),
                                       ("revoked", revoked, [revoke, revoke, restore])):
            with self.subTest(state=state):
                self.configure_trial()
                command = self.runner.command
                normal_reply = command.side_effect

                def reply(console, phase, *args):
                    self.runner.phase(phase)
                    if command.call_count == 1:
                        self.assertEqual(args, revoke)
                        raise primary
                    return normal_reply(console, phase, *args)

                command.side_effect = reply
                self.runner.verify_existing_grant.side_effect = [None, None, probe, None, None]
                log = io.StringIO()
                with (redirect_stdout(io.StringIO()), redirect_stderr(log),
                      self.assertRaises(acceptance.AcceptanceFailure) as error):
                    self.runner.revocation_trial(self.console, self.ADDRESS, self.IMAGE, "1")
                self.assertIs(error.exception, primary)
                self.assertEqual(self.runner.stage, "revoke only the secret grant")
                self.assertEqual([entry.args[2:] for entry in command.call_args_list], expected)
                self.runner.verify_existing_grant.assert_any_call(
                    self.console, "secret", target, grant, phase="read the exact secret grant after the unconfirmed revocation")
                self.assertEqual("exact read failed" in log.getvalue(), state == "unknown")
                self.assertEqual(self.runner.write_revision.call_args.args[2], "rollback")

    def test_already_current_is_only_accepted_during_cleanup_of_the_original_ready_revision(self):
        for wrong_address, not_ready in ((False, False), (True, False), (False, True)):
            with self.subTest(wrong_address=wrong_address, not_ready=not_ready):
                self.configure_trial()
                runner = self.runner
                primary = acceptance.AcceptanceFailure("the bound baseline was interrupted")
                address = dict(self.ADDRESS)
                if wrong_address:
                    address["projectId"] = "prj" + "2" * 17
                reply = {"revision": "1", "operation": {
                    "id": "ior" + "1" * 17, "done": True, "principalType": "user",
                    "principalId": "usr" + "1" * 17, "createdBy": "usr" + "1" * 17,
                    "response": {"@type": acceptance.REPLACE_RECEIPT, "address": address,
                                 "result": "already_current", "revision": "1", "committedAt": "2026-12-19T01:00:00Z"},
                }}

                def write(_console, phase, action, *_args, **_options):
                    runner.phase(phase)
                    if action == "deploy":
                        raise primary
                    return reply

                runner.write_revision.side_effect = write
                runner.verify_replace_receipt.side_effect = acceptance.Acceptance.verify_replace_receipt.__get__(runner)
                if not_ready:
                    runner.verify_replay_ready.side_effect = [None, acceptance.AcceptanceFailure("original revision not ready")]
                stdout, stderr = io.StringIO(), io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(acceptance.AcceptanceFailure) as error:
                    runner.revocation_trial(self.console, self.ADDRESS, self.IMAGE, "1")
                self.assertIs(error.exception, primary)
                self.assertEqual(runner.stage, "commit the worker declaration for revocation-baseline")
                self.assertEqual("RECOVERY FAILED" in stderr.getvalue(), wrong_address or not_ready)
                self.assertEqual("original unbound revision still ready" in stdout.getvalue(), not (wrong_address or not_ready))
                if not wrong_address:
                    runner.verify_replay_ready.assert_called_with(
                        self.console, self.ADDRESS, "1", "confirm the original unbound revision is still ready")
                runner.observe.assert_not_called()

    def test_success_still_requires_a_new_unbound_rollback_revision(self):
        self.configure_trial()
        self.runner.write_revision.side_effect = [{"revision": revision} for revision in ("2", "3", "4", "4")]
        with (redirect_stdout(io.StringIO()),
              self.assertRaisesRegex(acceptance.AcceptanceFailure, "the unbound rollback did not create a new revision")):
            self.runner.revocation_trial(self.console, self.ADDRESS, self.IMAGE, "1")


class VaultItemTest(unittest.TestCase):
    def test_only_create_and_update_use_the_recovery_deadline(self):
        for kind, prefix in (("secret", "ise-"), ("config", "icf-")):
            with self.subTest(kind=kind):
                runner = acceptance.Acceptance()
                console = Mock()
                env, key, item_id = "environment", "sample", prefix + "0" * 17
                item = {"id": item_id, "kind": kind, "version": "1", "keys": [key], "registration": "pending"}
                registration = {"itemId": item_id, "createOperationId": "operation", "kind": kind}
                grant = {"environmentId": env, "roleId": acceptance.WORKLOAD_USE_ROLE, "status": "ACTIVE",
                         "target": {"id": item_id}, "bindingId": "binding", "serviceAccountId": "service-account"}
                runner.command = Mock(side_effect=[
                    {"operation": {"id": "operation", "response": {"item": item}}},
                    {"operation": {"response": registration}},
                    grant,
                    grant,
                    {"operation": {"response": {"item": {**item, "version": "2", "registration": "registered"}}}},
                ])
                with redirect_stdout(io.StringIO()):
                    binding, _, _, _ = runner.item(console, env, kind, key, 4, 6)
                self.assertEqual(binding["ref"], {"id": item_id, "version": "1"})
                commands = runner.command.call_args_list
                recovery = {"timeout": 135, "notices": acceptance.VAULT_MUTATION_NOTICE}
                self.assertEqual([(command.args[2:4], command.kwargs) for command in commands], [
                    ((kind, "create"), recovery),
                    ((kind, "confirm-registration"), {}),
                    (("workload", "grant"), {}),
                    (("workload", "grant"), {}),
                    ((kind, "update"), recovery),
                ])


class VaultCatalogTest(unittest.TestCase):
    address = {"accountId": "acc" + "0" * 17, "projectId": "prj" + "1" * 17,
               "applicationId": "iap-" + "2" * 17, "environmentId": "ien-" + "3" * 17}

    def catalog_replies(self):
        replies, events = [], []
        for kind, key, prefix, offset in (("secret", "token", "ise-", 1), ("config", "marker", "icf-", 5)):
            item_id = prefix + "4" * 17
            operations = ["ior" + "0" * 16 + str(offset + index) for index in range(4)]
            base_item = {"kind": kind, "id": item_id, "address": self.address, "name": "smoke-" + kind, "keys": [key]}
            latest = {**base_item, "version": "2", "registration": "registered"}
            staged = {**base_item, "version": "1", "registration": "pending"}
            read = {**latest, "version": "1"} if kind == "secret" else latest
            grant = {"target": {"type": "iori." + kind, "id": item_id}, "projectId": self.address["projectId"],
                     "environmentId": self.address["environmentId"], "roleId": acceptance.WORKLOAD_USE_ROLE,
                     "status": "ACTIVE", "serviceAccountId": "sva" + "0" * 17, "bindingId": "acb" + str(offset) * 17}

            def operation(operation_id, name, **response):
                principal = "usr" + "0" * 17
                return {"operation": {"id": operation_id, "done": True, "principalType": "user",
                                      "principalId": principal, "createdBy": principal,
                                      "response": {"@type": "type.googleapis.com/kacho.cloud.iori.v1." + name,
                                                   **response}}}

            replies.extend([
                operation(operations[0], "VaultItemMutationReceipt", item=staged, result="created"),
                operation(operations[1], "VaultItemRegistrationReceipt", address=self.address, kind=kind,
                          itemId=item_id, createOperationId=operations[0]),
                grant,
                grant.copy(),
                operation(operations[2], "VaultItemMutationReceipt", item=latest.copy(), result="updated"),
                {kind + "s": [latest.copy()]},
                latest.copy() if kind == "secret" else {kind: latest.copy()},
                {kind: read.copy()},
                {**grant, "status": "REVOKED"},
                operation(operations[3], "VaultItemMutationReceipt", result="deleted",
                          item={**latest, "deletedAt": "2026-12-17T00:00:00Z"}),
                {kind + "s": []},
            ])
            value_read = "ReadSecretValue" if kind == "secret" else "ReadConfigValues"
            for action, outcome, op in (("Create" + kind.title(), "created", operations[0]),
                                        ("Update" + kind.title(), "updated", operations[2]),
                                        (value_read, "read", None),
                                        ("Delete" + kind.title(), "deleted", operations[3])):
                event = {"action": action, "outcome": outcome, "address": self.address, "eventId": str(len(events) + 1)}
                if op is not None:
                    event["operationId"] = op
                events.append(event)
        return replies + [{"auditEvents": events}]

    def run_catalog(self, replies):
        runner, console = acceptance.Acceptance(), Mock()
        runner.ensure_sign_in = Mock()
        console.reply.side_effect = replies
        runner.catalog_trial(console, self.address)
        return console

    def test_catalog_checks_both_kinds_and_uses_separate_session_files(self):
        with redirect_stdout(io.StringIO()) as stdout:
            console = self.run_catalog(self.catalog_replies())
        commands = [call.args for call in console.command.call_args_list]
        self.assertEqual([command[:2] for command in commands], [
            ("secret", "create"), ("secret", "confirm-registration"), ("workload", "grant"),
            ("workload", "grant"), ("secret", "update"), ("secret", "list"), ("secret", "get"),
            ("secret", "read"), ("workload", "revoke"), ("secret", "delete"), ("secret", "list"),
            ("config", "create"), ("config", "confirm-registration"), ("workload", "grant"),
            ("workload", "grant"), ("config", "update"), ("config", "list"), ("config", "get"),
            ("config", "get"), ("workload", "revoke"), ("config", "delete"), ("config", "list"), ("audit", "list"),
        ])
        selectors = [command[2:6] for command in commands if command[0] == "workload"]
        self.assertEqual(selectors, [("--app", self.address["applicationId"],
                                      "--env", self.address["environmentId"])] * 6)
        self.assertFalse(any("first.intent.json" in command for command in commands))
        self.assertEqual(commands[7][4:], ("--version", "1", "--out-file", "secret-private.json"))
        self.assertEqual(commands[18][4:], ("--include-values", "--out-file", "config-private.json"))
        for index in (5, 6, 10, 16, 17, 21):
            reply = console.reply.call_args_list[index].kwargs
            self.assertTrue(reply["catalog_retry"])
            self.assertIsNone(reply["notices"])
        for private in (*self.address.values(), "secret-private.json", "config-private.json"):
            self.assertNotIn(private, stdout.getvalue())

    def test_catalog_stops_at_config_list_when_cli_retries_are_exhausted(self):
        runner, console = acceptance.Acceptance(), Mock()
        runner.ensure_sign_in = Mock()
        replies = self.catalog_replies()
        replies[16] = acceptance.CatalogUnavailable()
        console.reply.side_effect = replies
        with (redirect_stdout(io.StringIO()), patch.object(acceptance.time, "sleep") as sleep,
              self.assertRaisesRegex(acceptance.AcceptanceFailure, r"HTTP 503, DEPENDENCY_UNAVAILABLE")):
            runner.catalog_trial(console, self.address)
        self.assertEqual(runner.stage, "list the registered config")
        self.assertEqual(console.command.call_count, 17)
        self.assertEqual(console.command.call_args, call("config", "list", "--env", self.address["environmentId"]))
        sleep.assert_not_called()

    def test_catalog_refuses_false_success_at_each_boundary(self):
        for step, corrupt in (
            (0, lambda reply: reply["operation"].update(done=False)),
            (0, lambda reply: reply["operation"].update(metadata={"values": "private-response"})),
            (1, lambda reply: reply["operation"]["response"].update(createOperationId="other")),
            (2, lambda reply: reply.update(status="PENDING")),
            (3, lambda reply: reply.update(serviceAccountId="sva" + "1" * 17)),
            (4, lambda reply: reply["operation"]["response"].update(result="deleted")),
            (5, lambda reply: reply.update(nextPageToken="private-response")),
            (6, lambda reply: reply.update(address={})),
            (7, lambda reply: reply.update(values={"token": "private-response"})),
            (8, lambda reply: reply.update(bindingId="acb" + "2" * 17)),
            (9, lambda reply: reply["operation"]["response"]["item"].pop("deletedAt")),
            (10, lambda reply: reply.update(secrets=[{}])),
            (18, lambda reply: reply["config"].update(version="1")),
            (22, lambda reply: reply["auditEvents"][0].update(operationId="ior" + "0" * 17)),
            (22, lambda reply: reply["auditEvents"].pop(2)),
            (22, lambda reply: reply["auditEvents"][0].update(values={"token": "private-response"})),
        ):
            with self.subTest(step=step):
                replies = deepcopy(self.catalog_replies())
                corrupt(replies[step])
                runner, console = acceptance.Acceptance(), Mock()
                runner.ensure_sign_in = Mock()
                console.reply.side_effect = replies
                with redirect_stdout(io.StringIO()), self.assertRaises(acceptance.AcceptanceFailure) as error:
                    runner.catalog_trial(console, self.address)
                self.assertEqual(console.command.call_count, step + 1)
                self.assertNotIn("private-response", str(error.exception))

    def test_catalog_read_retries_only_the_same_request_and_is_bounded(self):
        runner, console = acceptance.Acceptance(), Mock()
        runner.ensure_sign_in = Mock()
        request = ("secret", "read", "--secret", "ise-" + "0" * 17, "--version", "1",
                   "--out-file", "secret-private.json")
        console.reply.side_effect = [acceptance.CatalogUnavailable()] * 4
        with redirect_stdout(io.StringIO()), patch.object(acceptance.time, "sleep") as sleep, self.assertRaisesRegex(
            acceptance.AcceptanceFailure, "remained unavailable",
        ):
            runner.retry_catalog_command(console, "read test item", *request)
        self.assertEqual([call.args for call in console.command.call_args_list], [request] * 4)
        self.assertEqual([call.args for call in sleep.call_args_list], [(2,), (5,), (10,)])

    def test_catalog_delete_resumes_once_and_never_repeats_delete(self):
        path = "/workspace/session/secret-delete.intent.json"
        runner, console = acceptance.Acceptance(), Mock()
        runner.ensure_sign_in = Mock()
        console.reply.side_effect = [acceptance.CatalogUnavailable(path)] * 2
        with redirect_stdout(io.StringIO()), patch.object(acceptance.time, "sleep"), self.assertRaisesRegex(
            acceptance.AcceptanceFailure, "remained unavailable",
        ) as error:
            runner.retry_catalog_command(console, "delete test item", "secret", "delete",
                                         "--intent-file", "secret-delete.intent.json",
                                         delete_intent="secret-delete.intent.json")
        self.assertEqual([call.args for call in console.command.call_args_list], [
            ("secret", "delete", "--intent-file", "secret-delete.intent.json"), ("resume", "--intent-file", path),
        ])
        self.assertNotIn(path, str(error.exception))

    def test_catalog_runs_after_assignment_and_stops_before_first_publication(self):
        runner = acceptance.Acceptance()
        runner.scenario = "catalog"
        runner.register_reservation = Mock()
        runner.assign_initial_environment = Mock()
        runner.catalog_trial = Mock()
        flow = Mock()
        flow.attach_mock(runner.register_reservation, "register")
        flow.attach_mock(runner.assign_initial_environment, "assign")
        flow.attach_mock(runner.catalog_trial, "catalog")
        runner.command = Mock(side_effect=[
            {"grants": [{"projectId": self.address["projectId"], "bindingId": "fixture", "subjectId": subject}
                        for subject in (acceptance.REGISTRATION_READER, acceptance.KIND_CONTROLLER)]},
            {"operation": {"id": "fixture", "response": {"application": self.address,
                                                          "initialEnvironment": self.address}}},
            {"grants": [{"bindingId": "fixture", "roleId": role} for role in acceptance.APPLICATION_ROLES]},
        ])
        console = Mock()
        runner.deploy(console, self.address)
        self.assertEqual([call[0] for call in flow.mock_calls], ["register", "assign", "catalog"])
        runner.catalog_trial.assert_called_once_with(console, self.address)
        self.assertEqual(runner.command.call_count, 3)
        console.put.assert_not_called()


class WorkerExperienceTest(unittest.TestCase):
    account = "acc" + "1" * 17
    project_id = "prj" + "2" * 17
    operation = "iop" + "3" * 17
    app = "iap-" + "4" * 17
    env = "ien-" + "5" * 17
    revision = "1"
    expires = "2026-12-19T15:02:03Z"
    create = ("project", "create", "--account", account, "--name", "iori-worker-smoke",
              "--intent-file", "worker-project.intent.json", "-o", "json")

    def setUp(self):
        self.runner = acceptance.Acceptance()
        self.runner.ensure_sign_in = Mock()
        self.runner.register_user = Mock()
        self.console = object.__new__(acceptance.AdminStream)
        self.console.command = Mock()
        self.console.reply_body = Mock()
        self.runner.open_console = Mock(return_value=nullcontext(self.console))
        self.runner.deploy = Mock()
        self.runner.login_expiries = {name: acceptance.datetime.fromisoformat(self.expires[:-1] + "+00:00").timestamp()
                                      for name, _ in acceptance.PORTALS}
        self.default = {"accountId": self.account, "accountName": "personal", "projectId": "prj" + "1" * 17,
                        "name": "default"}
        project = {"accountId": self.account, "projectId": self.project_id, "name": "iori-worker-smoke"}
        self.ticket = {**project, "operationId": self.operation, "status": "succeeded",
                       "result": {**project, "accountName": ""}}
        self.project = {**project, "accountName": "personal"}

    @staticmethod
    def frame(body):
        return json.dumps(body, separators=(",", ":")).encode() + b"\n"

    def create_frame(self, ticket, *, intent=b"worker-project.intent.json", notice=None):
        operation = ticket["operationId"].encode() if notice is None else notice
        return (b"Iori project creation intent " + intent + b"\n"
                b"Check the accepted Kaname operation with iori project status --operation " + operation + b"\n"
                + self.frame(ticket))

    def project_frames(self):
        session = {"source": "browser", "state": "verified", "subjectId": "user:usr" + "1" * 17,
                   "expiresAt": self.expires, "acr": "2"}
        return [
            self.frame({"projects": [self.default]}),
            self.frame({"profile": "default", "verification": "local", "iori": session,
                        "registration": session, "vault": session}),
            self.frame({"accounts": [{"accountId": self.account, "name": "personal"}]}),
            self.frame({"projects": [self.default]}),
            self.create_frame(self.ticket),
            self.frame(self.ticket),
            self.create_frame(self.ticket),
            self.frame({"projects": [self.project, self.default]}),
        ]

    def test_worker_accepts_only_a_consistent_personal_account_in_verified_browser_sessions(self):
        for scenario in ("verified", "different-account", "missing", "all-foreign", "null", "unexpected-field"):
            with self.subTest(scenario=scenario):
                frames = self.project_frames()[1:]
                status = json.loads(frames[0])
                for name in ("iori", "registration", "vault"):
                    status[name]["accountId"] = "acc" + "2" * 17 if scenario == "all-foreign" else self.account
                if scenario == "different-account":
                    status["registration"]["accountId"] = "acc" + "2" * 17
                if scenario == "missing":
                    del status["vault"]["accountId"]
                if scenario == "null":
                    status["iori"]["accountId"] = None
                if scenario == "unexpected-field":
                    status["iori"]["extra"] = "untrusted"
                frames[0] = self.frame(status)
                self.console.reply_body.side_effect = frames
                with redirect_stdout(io.StringIO()):
                    if scenario == "verified":
                        self.assertEqual(self.runner.create_worker_project(self.console, self.default), self.project)
                    else:
                        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "auth status"):
                            self.runner.create_worker_project(self.console, self.default)

    def test_fresh_worker_deploys_in_the_project_returned_by_create_status_replay_and_catalog(self):
        self.console.reply_body.side_effect = self.project_frames()
        resumed = Mock(spec=acceptance.AdminStream)
        self.runner.open_console.side_effect = [nullcontext(self.console), nullcontext(resumed)]
        self.runner.recover_worker = Mock()
        self.runner.verify_audit = Mock()
        scaled = acceptance.ScaledWorker({"applicationId": self.app}, "image", "1", "3", "uid", ())
        self.runner.deploy.return_value = scaled
        restarted = acceptance.replace(scaled, scaled="5")
        self.runner.cycle_worker = Mock(return_value=restarted)
        with redirect_stdout(io.StringIO()) as log:
            self.runner.deploy_as_fresh_user("attach", "browser")
        self.runner.register_user.assert_called_once_with("attach", "browser")
        self.assertEqual(self.runner.open_console.call_args_list, [call("attach", "browser")] * 2)
        self.runner.cycle_worker.assert_called_once_with(resumed, scaled)
        self.runner.recover_worker.assert_called_once_with(resumed, restarted)
        self.runner.verify_audit.assert_called_once_with(resumed, scaled.address, scaled.first)
        self.runner.deploy.assert_called_once_with(self.console, self.project)
        list_projects = call("get", "projects", "--account", self.account, "-o", "json")
        self.assertEqual(self.console.command.call_args_list, [
            call("project", "list"), call("auth", "status", "-o", "json"), call("get", "accounts", "-o", "json"),
            list_projects, call(*self.create), call("project", "status", "--operation", self.operation, "-o", "json"),
            call(*self.create), list_projects,
        ])
        for identity in (self.account, self.project_id, self.operation, "user:usr"):
            self.assertNotIn(identity, log.getvalue())

    def test_catalog_reconnects_before_registration_with_only_the_reservation_receipt(self):
        self.runner.scenario = "catalog"
        other = Mock()
        self.runner.open_console.side_effect = [nullcontext(self.console), nullcontext(other)]
        self.console.reply_body.side_effect = self.project_frames()[:1]
        reservation = {"id": "ior" + "7" * 17}
        self.runner.reserve_application = Mock(return_value=(reservation, []))
        with redirect_stdout(io.StringIO()):
            self.runner.deploy_as_fresh_user("attach", "browser")
        self.assertEqual(self.runner.open_console.call_args_list, [call("attach", "browser")] * 2)
        self.runner.reserve_application.assert_called_once_with(self.console, self.default)
        self.runner.deploy.assert_called_once_with(other, self.default, reservation=reservation)

    def test_recovery_requires_original_reservation_caller_address_and_identical_receipts(self):
        identity = "user:usr" + "6" * 17
        address = {"accountId": self.account, "projectId": self.project_id, "applicationId": self.app,
                   "environmentId": self.env}
        reservation = {"id": "ior" + "7" * 17, "principalId": identity, "response": {"initialEnvironment": address}}
        confirmation = {"id": "ior" + "8" * 17, "done": True, "createdBy": identity,
                        "principalType": "user", "principalId": identity, "response": {
                            "@type": "type.googleapis.com/kacho.cloud.iori.v1.RegistrationReceipt",
                            "address": address, "result": "confirmed"}}
        replies = [{"operation": op} for op in (reservation, confirmation, confirmation, confirmation)]
        self.runner.command = Mock(side_effect=deepcopy(replies))
        self.assertEqual(self.runner.recover_reservation(self.console, reservation), replies[1])
        self.assertEqual([entry.args[2:] for entry in self.runner.command.call_args_list], [
            ("operation", "get", "--id", reservation["id"]), ("resume", "--operation", reservation["id"]),
            ("operation", "get", "--id", confirmation["id"]), ("resume", "--operation", reservation["id"]),
        ])
        for index in range(4):
            changed = [deepcopy(item) for item in replies]
            changed[index]["operation"]["id"] = "ior" + "9" * 17
            self.runner.command = Mock(side_effect=changed)
            with self.subTest(index=index), self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.recover_reservation(self.console, reservation)
        for change in ({"principalId": "another", "createdBy": "another"},
                       {"response": {**confirmation["response"], "address": {**address, "applicationId": "other"}}}):
            altered = {"operation": {**confirmation, **change}}
            self.runner.command = Mock(side_effect=[replies[0], altered, altered, altered])
            with self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.recover_reservation(self.console, reservation)

    def test_other_fresh_user_scenarios_use_the_original_default_project(self):
        for scenario in ("web", "promote", "web-update", "revocation", "database"):
            with self.subTest(scenario=scenario), redirect_stdout(io.StringIO()):
                self.runner.scenario = scenario
                self.runner.deploy.reset_mock()
                self.console.command.reset_mock()
                self.console.reply_body.side_effect = self.project_frames()[:1]
                self.runner.deploy_as_fresh_user("attach", "browser")
                self.console.command.assert_called_once_with("project", "list")
                self.runner.deploy.assert_called_once_with(self.console, self.default)

    def test_mismatched_sessions_intents_operations_and_projects_fail_before_deploy(self):
        forged_status = json.loads(self.project_frames()[1])
        forged_status["registration"]["subjectId"] = "user:usr" + "2" * 17
        credential_data = deepcopy(forged_status)
        credential_data["registration"]["subjectId"] = credential_data["iori"]["subjectId"]
        credential_data["registration"]["token"] = "private-response"
        other_operation = "iop" + "9" * 17
        wrong_result = {**self.ticket, "result": {**self.ticket["result"], "accountId": "acc" + "9" * 17}}
        wrong_status = {**self.ticket, "operationId": other_operation}
        wrong_replay = {**self.ticket, "projectId": self.default["projectId"]}
        for index, frame in (
            (1, self.frame(forged_status)), (1, self.frame(credential_data)),
            (2, self.frame({"accounts": [{"accountId": "acc" + "9" * 17, "name": "personal"}]})),
            (3, self.frame({"projects": [self.default, self.project]})),
            (4, self.create_frame(wrong_result)), (4, self.create_frame(self.ticket, intent=b"private-response")),
            (4, self.create_frame(self.ticket, notice=other_operation.encode())),
            (4, self.create_frame(self.ticket) + b"private-response\n"),
            (4, self.create_frame(self.ticket).replace(b'"status":"succeeded"',
                                                       b'"status":"pending","status":"succeeded"')),
            (5, self.frame(wrong_status)), (6, self.create_frame(wrong_replay)),
            (7, self.frame({"projects": [self.default, {**self.project, "accountId": "acc" + "9" * 17}]})),
            (7, self.frame({"projects": [self.default, self.project, self.project]})),
        ):
            with self.subTest(index=index):
                frames = self.project_frames()
                frames[index] = frame
                self.console.reply_body.reset_mock()
                self.console.reply_body.side_effect = frames
                with redirect_stdout(io.StringIO()) as log, self.assertRaises(acceptance.AcceptanceFailure) as caught:
                    self.runner.deploy_as_fresh_user("attach", "browser")
                self.assertEqual(self.console.reply_body.call_count, index + 1)
                self.runner.deploy.assert_not_called()
                self.assertNotIn("private-response", str(caught.exception) + log.getvalue())

    def worker_frames(self):
        scope = {"accountId": self.account, "projectId": self.project_id,
                 "registration": "confirmed", "createdAt": self.expires}
        app = {**scope, "id": self.app, "name": "alpine-smoke"}
        env = {**scope, "id": self.env, "applicationId": self.app, "name": "staging"}
        description = {"environment": env, "revision": self.revision, "desiredRevision": self.revision,
                       "specState": "present", "state": "ready", "result": "ready", "nextAction": "none",
                       "observedAt": self.expires, "components": [{"id": "app", "kind": "worker", "state": "ready"}]}
        entry = {"environmentId": self.env, "revision": self.revision, "createdAt": self.expires,
                 "specDigest": "sha256:" + "1" * 64}
        return [{"applications": [app]}, {"environments": [env]}, description, {"revisions": [dict(entry)]}, entry,
                {"application": dict(app), "environments": [dict(env)]}]

    def test_worker_assignment_reads_pin_the_address_generation_and_active_controller(self):
        address = {"accountId": self.account, "projectId": self.project_id, "applicationId": self.app,
                   "environmentId": self.env}
        empty = {"address": address, "state": "not_requested", "lastGeneration": "0"}
        controller = {"generation": "1", "controllerSubjectId": acceptance.KIND_CONTROLLER,
                      "requestedAt": self.expires, "activatedAt": self.expires}
        current = {"address": address, "state": "active", "lastGeneration": "1", "active": controller}

        def verify(reply, active):
            self.console.reply_body.side_effect = [self.frame(reply)]
            with redirect_stdout(io.StringIO()):
                self.runner.verify_worker_assignment(self.console, self.account, self.project_id, self.app, self.env,
                                                     active=active)

        verify(empty, False)
        verify(current, True)
        self.assertEqual(self.console.command.call_args_list,
                         [call("get", "assignment", "--env", self.env, "-o", "json")] * 2)
        for row, active in ((current, False), (empty, True), ({**current, "lastGeneration": "2"}, True),
                            ({**current, "address": {**address, "projectId": self.default["projectId"]}}, True),
                            ({**current, "active": {**controller, "controllerSubjectId": "other"}}, True),
                            ({**current, "pending": controller}, True), ({**current, "state": "pending_barrier"}, True)):
            with self.subTest(row=row, active=active), self.assertRaises(acceptance.AcceptanceFailure):
                verify(row, active)

    def test_worker_reads_the_exact_viewer_grants(self):
        grants = [{"projectId": self.project_id, "bindingId": "acb" + str(n) * 17,
                   "subjectId": subject, "roleId": "rol7ad445624b1d0e9a1",
                   "targets": [{"type": "iam.project", "id": self.project_id}]}
                  for n, subject in enumerate((acceptance.REGISTRATION_READER, acceptance.KIND_CONTROLLER), 1)]
        rows = [{**grant, "subjectType": "service_account", "targetType": "resources", "status": "ACTIVE"}
                for grant in grants]
        point_reads = [self.frame(row) for row in rows]
        plan = ("STEP  STATE  BINDING ID  ROLE ID  SUBJECT  TARGETS\n" + "".join(
            f"iam.project.view/{row['subjectId']} ACTIVE {row['bindingId']} {row['roleId']} "
            f"service_account/{row['subjectId']} iam.project/{self.project_id}\n" for row in rows)
            + f"Check visible bindings with get grants --project {self.project_id} -o wide.\n").encode()
        self.console.reply_body.side_effect = point_reads + [self.frame({"grants": rows[::-1]}), plan]
        with redirect_stdout(io.StringIO()):
            self.runner.verify_project_readers(self.console, self.project_id, grants)
        self.assertEqual(self.console.command.call_args_list,
                         [call("get", "grant", row["bindingId"], "--project", self.project_id, "-o", "json")
                          for row in rows] + [call("get", "grants", "--project", self.project_id, "-o", "json"),
                                              call("project", "grant", "--project", self.project_id, "--plan")])
        for wrong in (plan.replace(b"ACTIVE", b"PENDING", 1), plan.replace(rows[1]["bindingId"].encode(),
                                                                         rows[0]["bindingId"].encode()),
                      plan + b"unverified continuation\n"):
            self.console.reply_body.side_effect = point_reads + [self.frame({"grants": rows}), wrong]
            with redirect_stdout(io.StringIO()), self.assertRaises(acceptance.AcceptanceFailure):
                self.runner.verify_project_readers(self.console, self.project_id, grants)
        for listing in ({"grants": []}, {"grants": rows[:1]}, {"grants": rows + [rows[0]]},
                        {"grants": [rows[0], rows[0]]}, {"grants": rows, "nextPageToken": "private"},
                        {"grants": [{**rows[0], "projectId": self.default["projectId"]}, rows[1]]},
                        {"grants": [rows[0], {**rows[1], "labels": {"private": "hidden"}}]}):
            with self.subTest(listing=listing), redirect_stdout(io.StringIO()):
                self.console.reply_body.side_effect = point_reads + [self.frame(listing)]
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.verify_project_readers(self.console, self.project_id, grants)
        for key, other in (("projectId", self.default["projectId"]), ("roleId", "unrelated"),
                           ("status", "REVOKED"), ("subjectId", acceptance.KIND_CONTROLLER),
                           ("bindingId", grants[1]["bindingId"]), ("subjectType", "user"),
                           ("targets", []), ("debug", "unexpected")):
            with self.subTest(key=key), redirect_stdout(io.StringIO()):
                self.console.reply_body.side_effect = [self.frame({**rows[0], key: other})]
                with self.assertRaises(acceptance.AcceptanceFailure):
                    self.runner.verify_project_readers(self.console, self.project_id, grants)

    def worker_names(self):
        return [("account/" + self.account + "\n").encode(),
                ("project/" + self.project_id + "\nproject/" + self.default["projectId"] + "\n").encode(),
                ("app/" + self.app + "\n").encode(), ("env/" + self.env + "\n").encode()]

    def verify_worker_catalog(self, frames, names=None):
        self.console.reply_body.side_effect = (names or self.worker_names()) + [self.frame(row) for row in frames]
        with redirect_stdout(io.StringIO()):
            self.runner.verify_worker_catalog(self.console, self.account, self.project_id, self.app, self.env, self.revision)

    def test_worker_read_back_addresses_and_revision_match(self):
        self.verify_worker_catalog(self.worker_frames())
        self.assertEqual(self.console.command.call_args_list, [
            call("get", "accounts", "-o", "name"),
            call("get", "projects", "--account", "account/" + self.account, "-o", "name"),
            call("get", "apps", "--project", "project/" + self.project_id, "-o", "name"),
            call("get", "envs", "--app", "app/" + self.app, "-o", "name"),
            call("get", "apps", "--project", "project/" + self.project_id, "-o", "json"),
            call("get", "envs", "--app", "app/" + self.app, "-o", "json"),
            call("describe", "env/" + self.env, "-o", "json"),
            call("get", "revisions", "--env", "env/" + self.env, "-o", "json"),
            call("get", "revision/" + self.revision, "--env", "env/" + self.env, "-o", "json"),
            call("describe", "app/" + self.app, "-o", "json"),
        ])

    def test_worker_stops_before_reusing_a_malformed_or_unexpected_name(self):
        correct = self.worker_names()
        for index, value in (
            (0, correct[0].removesuffix(b"\n")), (0, correct[0] + b"extra\n"),
            (1, correct[1].splitlines(keepends=True)[0] * 2), (1, correct[1].replace(b"project/", b"app/")),
            (2, correct[2] + b"--private-input\n"), (2, correct[2].replace(b"app/", b"env/")),
            (3, b"env/ien-" + b"7" * 17 + b"\n"), (3, b"env/\xff\n"), (3, correct[3] + b"\n"),
        ):
            with self.subTest(index=index, value=value):
                names = correct.copy()
                names[index] = value
                self.console.command.reset_mock()
                with self.assertRaises(acceptance.AcceptanceFailure) as failure:
                    self.verify_worker_catalog(self.worker_frames(), names)
                self.assertEqual(self.console.command.call_count, index + 1)
                self.assertNotIn("private-input", str(failure.exception))

    def test_worker_read_back_rejects_substituted_parent_resource_registration_or_readiness(self):
        for index, path, value in (
            (0, ("applications", 0, "projectId"), self.default["projectId"]),
            (0, ("applications", 0, "registration"), "pending"),
            (0, ("nextPageToken",), "private-response"),
            (1, ("environments", 0, "applicationId"), "iap-" + "9" * 17),
            (2, ("environment", "id"), "ien-" + "9" * 17),
            (2, ("revision",), "2"), (2, ("desiredRevision",), "2"), (2, ("result",), "wait"),
            (2, ("components", 0, "state"), "pending"),
            (3, ("revisions",), []), (3, ("revisions", 0, "specDigest"), "sha256:" + "2" * 64),
            (3, ("nextPageToken",), "private-response"), (4, ("revision",), "2"),
            (4, ("environmentId",), "ien-" + "9" * 17), (4, ("spec",), "private-response"),
            (5, ("application", "projectId"), "other"), (5, ("environments",), []),
            (5, ("environments", 0, "applicationId"), "iap-" + "8" * 17),
        ):
            with self.subTest(path=path):
                frames = self.worker_frames()
                obj = frames[index]
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = value
                with self.assertRaises(acceptance.AcceptanceFailure) as caught:
                    self.verify_worker_catalog(frames)
                self.assertNotIn("private-response", str(caught.exception))


class ObserveTest(unittest.TestCase):
    env = "ien-00000000000000001"

    def observe(self, replies, *, expiry=1000, revision="1"):
        runner = acceptance.Acceptance()
        runner.login_expiries = {"primary": expiry, "registration": 0, "vault": 0}

        def renew(_console, name, _origin, *, deadline):
            runner.login_expiries[name] = 1000

        runner.sign_in = Mock(side_effect=renew)
        console = Mock()
        console.reply.side_effect = replies
        with (
            redirect_stdout(io.StringIO()),
            patch.object(acceptance.time, "time", return_value=100),
            patch.object(acceptance.time, "sleep"),
        ):
            runner.observe(console, self.env, revision)
        return runner, console

    def status(self, **fields):
        return {
            "address": {"environmentId": self.env}, "revision": "1", "desiredRevision": "1",
            "currentAssignmentGeneration": "1", "result": "ready", "state": "ready", **fields,
        }

    def test_observation_reauthenticates_and_retries_the_pinned_status(self):
        runner, console = self.observe([
            acceptance.StatusUnavailable("transient"),
            self.status(result="wait", state="reconciling"),
            self.status(),
        ], expiry=120)
        runner.sign_in.assert_called_once()
        self.assertEqual(runner.sign_in.call_args.args[1:], acceptance.PORTALS[0])
        self.assertEqual([call.args for call in console.command.call_args_list],
                         [("status", "--env", self.env, "--revision", "1")] * 3)

    def test_status_uses_revision_four_and_classifies_its_read(self):
        _, console = self.observe([self.status(revision="4", desiredRevision="4")], revision="4")
        console.command.assert_called_once_with("status", "--env", self.env, "--revision", "4", timeout=15)
        console.reply.assert_called_once_with(timeout=30, status_read=True)

    def test_status_rate_limit_stops_without_another_read(self):
        runner, console = acceptance.Acceptance(), Mock()
        runner.ensure_sign_in = Mock()
        console.reply.side_effect = [
            acceptance.StatusRateLimited("Iori status read rate limited (HTTP 429, RATE_LIMITED)"),
            self.status(revision="4", desiredRevision="4"),
        ]
        with (redirect_stdout(io.StringIO()), patch.object(acceptance.time, "sleep") as sleep,
              self.assertRaises(acceptance.StatusRateLimited)):
            runner.observe(console, self.env, "4")
        console.command.assert_called_once_with("status", "--env", self.env, "--revision", "4", timeout=15)
        console.reply.assert_called_once_with(timeout=30, status_read=True)
        sleep.assert_not_called()

    def test_timings_start_again_per_revision_and_only_report_known_states(self):
        runner, console, log = acceptance.Acceptance(), Mock(), io.StringIO()
        runner.ensure_sign_in = Mock()
        console.reply.side_effect = [self.status(result="wait", state="reconciling"), self.status(), self.status()]
        now = 100

        def sleep(seconds):
            nonlocal now
            now += seconds

        with redirect_stdout(log), patch.object(acceptance.time, "monotonic", side_effect=lambda: now), \
                patch.object(acceptance.time, "sleep", side_effect=sleep):
            runner.observe(console, self.env, "1")
            runner.observe(console, self.env, "1")
        self.assertEqual([line for line in log.getvalue().splitlines() if line.startswith("TIMING ")], [
            "TIMING revision_status reconciling elapsed_ms 0", "TIMING revision_status ready elapsed_ms 5000",
            "TIMING revision_status ready elapsed_ms 0",
        ])

    def test_terminal_or_mismatched_status_never_reaches_a_later_ready_reply(self):
        for status, reason in (
            (self.status(result="attempt_failed", state="needs_intervention"), "terminal failure"),
            (self.status(result="superseded", state="superseded"), "superseded"),
            (self.status(result="wait", state="unrecognized"), "unexpected worker revision status"),
            (self.status(revision="2"), "different revision"),
            (self.status(currentAssignmentGeneration="2"), "different revision or assignment"),
            (self.status(error={}), "invalid response shape"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, reason):
                    self.observe([status, self.status()])

    def test_unavailability_has_a_retry_limit(self):
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "after five retries"):
            self.observe([acceptance.StatusUnavailable("transient")] * 6 + [self.status()])


class SignInTest(unittest.TestCase):
    def test_saved_expiry_drives_renewal_without_echoing_receipt(self):
        runner = acceptance.Acceptance()
        runner.browser = Mock()
        console = Mock()
        console.expect.return_value = (b"Open https://iori.example.test/cli/v1/sessions/private\n"
                                       b"Confirm the browser sign-in with code private.\n")
        console.reply.side_effect = [
            {"profile": "default", "expiresAt": "2030-01-01T00:00:00Z"},
            {"profile": "default", "expiresAt": "private invalid expiry"},
        ]
        with patch.object(acceptance.time, "time", return_value=100):
            runner.sign_in(console, *acceptance.PORTALS[0])
            self.assertEqual(runner.login_expiries["primary"], 1893456000)
            runner.ensure_sign_in(console, acceptance.PORTALS[:1])
            self.assertEqual(console.reply.call_count, 1)
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "invalid console sign-in receipt") as error:
                runner.sign_in(console, *acceptance.PORTALS[0])
            self.assertNotIn("private", str(error.exception))

    def test_one_shot_authentication_rejects_extra_output_and_requires_exact_401(self):
        runner = acceptance.Acceptance()
        email = b"Kaname email address.\n"
        password = b"Kaname password.\n"
        refusal = (b"To continue verification for a registered address, run iori admin attach --port PORT auth verify-email. "
                   b"For a forgotten password, run iori admin attach --port PORT auth recover.\n"
                   b"Kaname sign-in failed: Kaname rejected the request (HTTP 401), check the supplied values.\n")
        for reply, extra, should_pass in ((refusal, b"", True), (refusal.replace(b"401", b"403"), b"", False),
                                           (refusal, b"private", False)):
            with self.subTest(should_pass=should_pass, status=b"401" in reply):
                process, stream = Mock(), Mock()
                process.wait.return_value = 10
                process.stdout.read.return_value = extra
                stream.buffer = bytearray()
                stream.expect.side_effect = [email, password, reply]
                with (patch.object(acceptance, "running", return_value=nullcontext(process)) as run,
                      patch.object(acceptance, "AdminStream", return_value=stream)):
                    args = (("client", "admin", "attach", "--port", "17240"), ("verify-email",),
                            ((email, "synthetic-address"), (password, "synthetic-password")))
                    if should_pass:
                        self.assertIsNone(runner.admin_auth_reply(*args, exit_code=10))
                        run.assert_called_once_with(("client", "admin", "attach", "--port", "17240", "auth",
                                                     "verify-email", "-o", "json"))
                        self.assertEqual(stream.send.call_args_list, [call("synthetic-address"), call("synthetic-password")])
                    else:
                        with self.assertRaises(acceptance.AcceptanceFailure) as error:
                            runner.admin_auth_reply(*args, exit_code=10)
                        self.assertNotIn("private", str(error.exception))

    def test_one_shot_authentication_reads_private_prompts_and_json_from_a_process(self):
        code = """
import json
import sys
for prompt in ("Kaname email address.", "Kaname password."):
    print(prompt, flush=True)
    if not sys.stdin.readline().strip():
        raise SystemExit(3)
print(json.dumps({"status": "verified", "next": "synthetic next command"}), flush=True)
"""
        result = acceptance.Acceptance().admin_auth_reply(
            (sys.executable, "-B", "-c", code), ("verify-email",),
            ((b"Kaname email address.\n", "synthetic-address"), (b"Kaname password.\n", "synthetic-password")))
        self.assertEqual(result, {"status": "verified", "next": "synthetic next command"})

    def test_fresh_console_fails_if_it_inherits_a_selection(self):
        runner, console = acceptance.Acceptance(), Mock()
        console.reply.return_value = {
            "profile": "default", "verification": "local",
            "iori": {"source": "browser", "state": "not-signed-in"},
        }
        console.reply_body.return_value = b'{"profile":"default","projectId":"private"}\n'
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(acceptance.AcceptanceFailure, "inherited a project selection"):
            runner.verify_fresh_admin_console(console)
        console.command.assert_has_calls([call("auth", "status", "-o", "json"), call("context", "current", "-o", "json")])


class AcceptanceInputTest(unittest.TestCase):
    @staticmethod
    def key_receipts():
        records = {}
        names = [(ns, "bao-agent-keys-state") for ns in ("prt-envoy", "prt-iori", "prt-kaname")]
        for ns, name in names + [("prt-iori", "iori-d5-lease-key")]:
            meta = {"namespace": ns, "name": name, "resourceVersion": "2", "uid": "a40616d3-3170-4d91-8dfa-72e928801606",
                    "annotations": {"meta.helm.sh/release-name": acceptance.RELEASES[ns][0],
                                    "meta.helm.sh/release-namespace": ns, "helm.sh/resource-policy": "keep"},
                    "labels": {"app.kubernetes.io/managed-by": "Helm"}}
            data = {"phase": "ready", "format": "1"}
            if name == "iori-d5-lease-key":
                meta["annotations"]["iori.pro-robotech.io/installation-id"] = "iori-mvp"
                data = {"phase": "ready", "ed25519": base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")}
            records[("-n", ns, "get", "configmap", name)] = {
                "kind": "ConfigMap", "apiVersion": "v1", "metadata": meta, "immutable": True, "data": data,
            }
        return records

    def test_platform_key_receipts_require_immutable_ready_state_and_exact_helm_owner(self):
        records = self.key_receipts()
        read = Mock(side_effect=lambda *args: records[args])
        acceptance.verify_platform_keys(read)
        self.assertCountEqual([call(*args) for args in records], read.call_args_list)
        for key in records:
            for fault in ("foreign", "pending", "mutable", "deleting", "binary", "extra", "no-keep", "missing-version"):
                with self.subTest(key=key, fault=fault):
                    records = self.key_receipts()
                    obj = records[key]
                    meta = obj["metadata"]
                    if fault == "foreign":
                        meta["annotations"]["meta.helm.sh/release-name"] = "other"
                    elif fault == "pending":
                        obj["data"]["phase"] = "pending"
                    elif fault == "mutable":
                        obj["immutable"] = False
                    elif fault == "deleting":
                        meta["deletionTimestamp"] = "2026-12-20T00:00:00Z"
                    elif fault == "binary":
                        obj["binaryData"] = {"opaque": "Yg=="}
                    elif fault == "extra":
                        obj["data"]["unexpected"] = "extra"
                    elif fault == "no-keep":
                        del meta["annotations"]["helm.sh/resource-policy"]
                    else:
                        del meta["resourceVersion"]
                    with self.assertRaises(acceptance.AcceptanceFailure):
                        acceptance.verify_platform_keys(read)
        for fault in ("installation", "pin", "noncanonical", "wrong-size"):
            with self.subTest(fault=fault):
                records = self.key_receipts()
                obj = records["-n", "prt-iori", "get", "configmap", "iori-d5-lease-key"]
                ann = obj["metadata"]["annotations"]
                if fault == "installation":
                    ann["iori.pro-robotech.io/installation-id"] = "other"
                elif fault == "pin":
                    ann["iori.pro-robotech.io/d5-public-key"] = "A" * 43
                else:
                    obj["data"]["ed25519"] = "B" * (43 if fault == "noncanonical" else 42)
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.verify_platform_keys(read)

    def test_kyverno_webhook_public_secrets_both_hold_only_the_system_root(self):
        root = trust.pem("root")
        names = ("iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca",
                 "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca")
        secrets = {name: {
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": True,
            "metadata": {"name": name, "namespace": "prt-kyverno", "resourceVersion": "1",
                         "uid": f"00000000-0000-4000-8000-{index:012d}",
                         "labels": {"app.kubernetes.io/managed-by": "openbao-platform-controller"}},
            "data": {"tls.crt": base64.b64encode(root.encode()).decode()},
        } for index, name in enumerate(names, 1)}
        read = Mock(side_effect=lambda kind, name, flag, ns: secrets[name])
        acceptance.verify_kyverno_webhook_ca_secrets(read, root)
        self.assertEqual(read.call_args_list, [call("secret", name, "-n", "prt-kyverno") for name in names])
        for name in names:
            secret = secrets[name]
            for obj, change in (
                (secret, {"immutable": False}),
                (secret, {"type": "kubernetes.io/tls"}),
                (secret, {"data": {"tls.crt": base64.b64encode(trust.pem("kyverno").encode()).decode()}}),
                (secret, {"data": {"tls.crt": base64.b64encode((root + "\n").encode()).decode()}}),
                (secret["data"], {"tls.key": "unexpected"}),
                (secret["metadata"], {"name": "other"}),
                (secret["metadata"], {"namespace": "other"}),
                (secret["metadata"], {"deletionTimestamp": "now"}),
                (secret["metadata"], {"labels": {"app.kubernetes.io/managed-by": "bao-kyverno-profile"}}),
            ):
                with self.subTest(name=name, change=change), patch.dict(obj, change), \
                        self.assertRaisesRegex(acceptance.AcceptanceFailure, "immutable public OpenBao root"):
                    acceptance.verify_kyverno_webhook_ca_secrets(read, root)

    def test_kyverno_signature_policy_and_live_registration_are_both_required(self):
        ca = trust.pem("root")
        conditions = [{"name": "iori-account-namespace",
                       "expression": "request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')"}]
        rules = [
            {"apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"], "operations": ["CREATE", "UPDATE"]},
            {"apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods/ephemeralcontainers"], "operations": ["UPDATE"]},
        ]
        policy = {
            "kind": "ImageValidatingPolicy", "metadata": {"name": "iori-base-signed-images", "generation": 3},
            "spec": {"failurePolicy": "Fail", "validationActions": ["Deny"],
                     "evaluation": {"admission": {"enabled": True}}, "matchConstraints": {"resourceRules": rules},
                     "matchConditions": conditions, "credentials": {"allowInsecureRegistry": False},
                     "validationConfigurations": {"mutateDigest": False, "verifyDigest": True, "required": True}},
            "status": {"conditionStatus": {"ready": True,
                       "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 3}]}},
        }
        client = {"service": {"namespace": "prt-kyverno", "name": "iori-kyverno-svc",
                              "path": "/ivpol/validate/iori-base-signed-images", "port": 443},
                  "caBundle": base64.b64encode(ca.encode()).decode()}
        hook = {"clientConfig": client, "failurePolicy": "Fail", "admissionReviewVersions": ["v1"],
                "rules": list(reversed(rules)), "matchConditions": conditions}
        config = {"webhooks": [{"name": "unrelated"}, hook]}
        acceptance.verify_kyverno_image_admission(policy, [config], ca)
        for target, replacement in [
                (policy["metadata"], {"deletionTimestamp": "now"}),
                (policy["status"]["conditionStatus"], {"ready": False}),
                (policy["status"]["conditionStatus"]["conditions"][0], {"observedGeneration": 2}),
                (policy["spec"], {"validationActions": ["Audit"]}),
                (policy["spec"]["evaluation"]["admission"], {"enabled": False}),
                (policy["spec"]["validationConfigurations"], {"verifyDigest": False}),
                (policy["spec"]["credentials"], {"allowInsecureRegistry": True}),
                (policy["spec"], {"matchConditions": []}),
                (policy["spec"]["matchConstraints"], {"resourceRules": rules[:1]}),
                (config, {"webhooks": []}), (config, {"webhooks": [hook, hook]}),
                (hook, {"failurePolicy": "Ignore"}), (hook, {"rules": rules[1:]}),
                (hook, {"matchConditions": [{"name": "iori-account-namespace", "expression": "false"}]}),
                (client, {"caBundle": "invalid!"}),
                (client, {"caBundle": base64.b64encode(trust.pem("kyverno").encode()).decode()}),
                (client["service"], {"namespace": "other"}), (client["service"], {"port": 8443}),
        ]:
            with self.subTest(change=replacement), patch.dict(target, replacement):
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.verify_kyverno_image_admission(policy, [config], ca)

    def test_kyverno_admission_accepts_only_local_init_without_legacy_cleanup(self):
        init = {"name": "install-iori-registry-helper", "command": ["/iori", "install-kyverno-registry-helper"],
                "volumeMounts": [{"name": "iori-registry-helper-no-api-token", "readOnly": True,
                                  "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"},
                                 {"name": "iori-zot-helper", "mountPath": "/run/iori/registry-helper"}]}
        pod = {"spec": {"serviceAccountName": "kyverno-admission-controller", "initContainers": [init],
                        "volumes": [{"name": m["name"], "emptyDir": {}} for m in init["volumeMounts"]]},
               "status": {"initContainerStatuses": [{"name": init["name"], "state": {"terminated": {"exitCode": 0}}}]}}
        def read(flag, ns, action, resource):
            self.assertEqual((flag, ns, action), ("-n", "prt-kyverno", "get"))
            return {"items": inventory[resource]}

        valid = {"pods": [pod], "leases.coordination.k8s.io": [{"metadata": {"name": "kyverno"}}]}
        inventory = deepcopy(valid)
        acceptance.verify_kyverno_startup(read)
        for fault, change in {
                "missing": lambda d: d["pods"].clear(),
                "cleanup": lambda d: d["pods"][0]["spec"]["initContainers"].append({"name": "kyverno-pre"}),
                "token": lambda d: d["pods"][0]["spec"]["volumes"][0].pop("emptyDir"),
                "writable": lambda d: d["pods"][0]["spec"]["initContainers"][0]["volumeMounts"][0].pop("readOnly"),
                "running": lambda d: d["pods"][0]["status"]["initContainerStatuses"][0]["state"].clear(),
                "legacy lease": lambda d: d["leases.coordination.k8s.io"].append({"metadata": {"name": "kyvernopre"}}),
                "legacy lock": lambda d: d["leases.coordination.k8s.io"].append({"metadata": {"name": "kyvernopre-lock"}}),
        }.items():
            with self.subTest(fault=fault):
                inventory = deepcopy(valid)
                change(inventory)
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.verify_kyverno_startup(read)

    def test_setup_jobs_rejected_without_rejecting_cnpg_or_workload_jobs(self):
        def read(flag, ns, action, resource):
            self.assertEqual((flag, action, resource), ("-n", "get", "jobs.batch"))
            return {"items": [{"metadata": {"name": name, "namespace": ns, "annotations": ann}}]}

        name, ann = "kaname-postgres-1-initdb", {}
        acceptance.verify_no_installation_jobs(read)
        name = "iori-workload-backup"
        acceptance.verify_no_installation_jobs(read)
        for prefix in acceptance.RETIRED_INSTALL_JOBS:
            name = prefix + "-abcde"
            with self.subTest(name=name), self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_no_installation_jobs(read)
        name, ann = "renamed-setup", {"meta.helm.sh/release-name": "iori"}
        with self.assertRaises(acceptance.AcceptanceFailure):
            acceptance.verify_no_installation_jobs(read)

    def test_federation_receipt_and_absence_of_obsolete_job(self):
        name, namespace = "iori-kind-identity", "prt-kaname"
        spki = b"fixture public signing key"
        intent = {"module": "iori-controller-installation", "accountId": "acc1a18042d81fb438d6",
                  "serviceAccountName": "kacho-iori-controller", "audience": "https://iori-api-private.prt-iori.svc.cluster.local:9443",
                  "issuer": "https://kubernetes.default.svc.cluster.local", "keyAlgorithm": "RS256",
                  "subject": "system:serviceaccount:prt-iori:iori-controller", "expiresAt": int(acceptance.time.time()) + 3600,
                  "clientId": "soc" + "a" * 17, "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n" +
                  base64.b64encode(spki).decode() + "\n-----END PUBLIC KEY-----\n"}
        for fault in (None, "job", "digest", "key", "subject", "expiry", "release", "unsealed",
                      "acl digest", "acl subject", "acl audience", "acl client"):
            with self.subTest(fault=fault):
                body = dict(intent)
                if fault == "subject":
                    body["subject"] = "system:serviceaccount:prt-iori:iori-api"
                if fault == "expiry":
                    body["expiresAt"] = 1
                raw = json.dumps(body)
                acl = {
                    **intent,
                    "module": "iori-acl-controller-installation",
                    "serviceAccountName": "kacho-iori-acl-controller",
                    "subject": "system:serviceaccount:prt-iori:iori-vault-projection-reconcile",
                    "audience": "https://iori-api-projection.prt-iori.svc.cluster.local:11444",
                    "clientId": "soc" + "b" * 17,
                }
                if fault in ("acl subject", "acl audience"):
                    field = fault.removeprefix("acl ")
                    acl[field] = intent[field]
                elif fault == "acl client":
                    acl["clientId"] = intent["clientId"]
                acl_raw = json.dumps(acl)
                data = {"initial-federation.json": raw, "initial-federation.sha256": hashlib.sha256(raw.encode()).hexdigest(),
                        "acl-initial-federation.json": acl_raw,
                        "acl-initial-federation.sha256": hashlib.sha256(acl_raw.encode()).hexdigest(),
                        "signer.kid": base64.urlsafe_b64encode(hashlib.sha256(spki).digest()).rstrip(b"=").decode()}
                if fault == "digest":
                    data["initial-federation.sha256"] = "0" * 64
                if fault == "acl digest":
                    data["acl-initial-federation.sha256"] = "0" * 64
                if fault == "key":
                    data["signer.kid"] = "foreign"
                record = {"kind": "ConfigMap", "metadata": {"name": name, "namespace": namespace, "uid": "uid",
                          "labels": {"app.kubernetes.io/managed-by": "Helm"}, "annotations": {
                              "meta.helm.sh/release-name": "other" if fault == "release" else "kaname",
                              "meta.helm.sh/release-namespace": namespace}}, "data": data, "immutable": fault != "unsealed"}
                read = Mock(side_effect=[{"items": [{"metadata": {"name": name}}] if fault == "job" else []}, record])
                if fault:
                    with self.assertRaises(acceptance.AcceptanceFailure):
                        acceptance.verify_kaname_federation(read)
                else:
                    acceptance.verify_kaname_federation(read)
                    self.assertEqual(read.call_args_list, [call("-n", namespace, "get", "jobs.batch"),
                                                          call("-n", namespace, "get", "configmap", name)])

    def test_context_mismatch_stops_before_helm_or_port_forward(self):
        with (
            patch.object(acceptance, "output", return_value=b"kind-another\n") as output,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "differs from kubectl current-context"):
                acceptance.Acceptance().run("kind-isolated", Path("/fixture/bin/iori"), "192.0.2.1:5050")
        output.assert_called_once_with("kubectl", "config", "current-context")

    def test_account_replay_is_optional_and_uses_the_same_preflight_and_forwards(self):
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050"]
        with patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True):
            with patch.object(sys, "argv", argv):
                self.assertEqual(acceptance.arguments()[3], "worker")
            with patch.object(sys, "argv", [*argv, "--scenario", "account-replay"]):
                args = acceptance.arguments()
        runner = acceptance.Acceptance()
        runner.account_replay = Mock()
        releases = [{"namespace": ns, "name": name, "status": "deployed", "revision": 1}
                    for ns, names in acceptance.RELEASES.items() for name in names]
        checks = Mock()
        checks.admin.return_value = ("a" * 40, "sha256:" + "b" * 64)
        checks.output.side_effect = [b"kind-isolated\n", json.dumps(releases).encode(),
                                     b'{"items":[]}', b"",
                                     *(json.dumps(bundle_documents()[k]).encode() for k in (TRUST_SOURCE_READ, TRUST_GATEWAY_READ))]
        checks.forward.side_effect = [nullcontext(port) for port in (1234, acceptance.CALLBACK_PORT, 443, 9096)]
        with (
            redirect_stdout(io.StringIO()),
            patch.object(acceptance, "output", checks.output),
            patch.object(runner, "verify_controller_state", checks.controller),
            patch.object(acceptance, "verify_kaname_federation", checks.federation),
            patch.object(acceptance, "verify_console_candidate", checks.admin),
            patch.object(acceptance, "verify_carrier_publication", checks.carrier),
            patch.object(acceptance, "verify_installed_certificates", checks.certificates),
            patch.object(acceptance, "verify_public_gateway", checks.public_gateway),
            patch.object(acceptance, "verify_admission_transport", checks.admission),
            patch.object(acceptance, "verify_managed_https_issuer_admission", checks.issuer_admission),
            patch.object(acceptance, "port_forward", checks.forward),
        ):
            runner.run(*args)
        kubectl = ("kubectl", "--context", "kind-isolated")
        callback = acceptance.CALLBACK_PORT
        self.assertEqual(checks.mock_calls, [
            call.output("kubectl", "config", "current-context"),
            call.output("helm", "--kube-context", "kind-isolated", "list", "-A", "-o", "json"),
            call.controller(),
            call.federation(runner.read_kube),
            call.admin(runner.read_kube, Path("/fixture/bin/iori"), args[2]),
            call.carrier(runner.read_kube, Path("/fixture")),
            call.output(*kubectl, "get", "certificates.cert-manager.io,issuers.cert-manager.io", "-A", "-o", "json"),
            call.certificates([], database=True),
            call.output(*kubectl, "get", "secret", "iori-kind-openbao-ca", "-n", "prt-openbao",
                        "--ignore-not-found", "-o", "name"),
            call.public_gateway(runner),
            call.admission(runner),
            call.issuer_admission(runner),
            call.forward(kubectl, "prt-iori", "pod/iori-admin-0", 17240),
            call.forward(kubectl, "prt-iori", "pod/iori-admin-0", callback, callback),
            call.forward(kubectl, "prt-envoy", "svc/public-gw-envoy", 443),
            call.forward(kubectl, "prt-envoy", "svc/public-gw-envoy", 9096),
            call.output(*kubectl, "get", *TRUST_SOURCE_READ, "-o", "json"),
            call.output(*kubectl, "get", *TRUST_GATEWAY_READ, "-o", "json"),
        ])
        runner.account_replay.assert_called_once_with(
            ("/fixture/bin/iori", "admin", "attach", "--port", "1234"), (BROWSER_CA, 443, 9096),
        )

    def test_admission_readiness_detects_recovery_between_checks_and_replacement(self):
        runner = Mock()
        pod = {"metadata": {"namespace": "prt-iori", "uid": "3a516b0c-4d19-4693-bff5-56445fa985c1"},
               "spec": {"serviceAccountName": "iori-controller"},
               "status": {"phase": "Running",
                          "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-18T12:00:01Z"}],
                          "containerStatuses": [{"name": "iori-controller", "ready": True, "restartCount": 0}]}}
        runner.read_kube.return_value = {"items": [pod]}
        baseline = acceptance.admission_readiness(runner)
        self.assertEqual(acceptance.admission_readiness(runner, baseline), baseline)
        for path, value in [
                (("metadata", "uid"), "3a516b0c-4d19-4693-bff5-56445fa985c2"),
                (("metadata", "deletionTimestamp"), "2026-12-18T12:02:11Z"),
                (("spec", "serviceAccountName"), "another-controller"),
                (("status", "conditions", 0, "status"), "False"),
                (("status", "conditions", 0, "lastTransitionTime"), "2026-12-18T12:02:12Z"),
                (("status", "conditions", 0, "lastTransitionTime"), None),
                (("status", "conditions", 0, "lastTransitionTime"), "2026-13-01T00:00:00Z"),
                (("status", "containerStatuses", 0, "ready"), False),
                (("status", "containerStatuses", 0, "restartCount"), 1),
                (("status", "containerStatuses", 0, "restartCount"), False)]:
            with self.subTest(path=path, value=value):
                altered = deepcopy(pod)
                target = altered
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                runner.read_kube.return_value = {"items": [altered]}
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.admission_readiness(runner, baseline)
        for pods in ([], [pod, pod]):
            runner.read_kube.return_value = {"items": pods}
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.admission_readiness(runner, baseline)

    def test_all_runs_ten_scenarios_and_rechecks_confirmed_routes_and_databases(self):
        self.check_all_trials(None)

    def test_all_keeps_the_packaged_trial_and_checks_a_separate_ci_image_and_database(self):
        self.check_all_trials("192.0.2.1:5050/iori/imports/notes-ci@sha256:" + "c" * 64)

    def check_all_trials(self, extra_source):
        def address(number):
            suffix = str(number) * 17
            return "/".join(prefix + suffix for prefix in ("acc", "prj", "iap-", "ien-"))

        prior, web, left, right, update, notes, notes_ci = (address(number) for number in range(1, 8))
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050", "--scenario", "all", "--managed-https-route", prior,
                "--managed-https-route", web]
        if extra_source:
            argv.extend(("--notes-source", extra_source))
        with (patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True),
              patch.object(sys, "argv", argv)):
            parsed = acceptance.arguments()
        self.assertEqual(parsed[3:], ("all", (prior, web), extra_source))
        runner = acceptance.Acceptance()
        runner.verify_controller_state = Mock()
        runner.read_kube = Mock(side_effect=lambda *args: bundle_documents()[args[1:]])
        events = []
        runner.verify_certificate_inventory = Mock(side_effect=lambda targets: events.append(
            ("inventory", targets, dict(runner.confirmed_databases))))

        def trial(*_):
            if runner.notes_source is not None:
                self.assertEqual((runner.scenario, runner.notes_source), ("notes", extra_source))
                events.append(("scenario", "notes-ci"))
                runner.confirmed_managed_https_routes[notes_ci] = "verified independent hostname"
                runner.confirmed_databases["ci-postgres"] = "ci-uid"
                return
            events.append(("scenario", runner.scenario))
            routes = {"web": (web,), "account-replay": (left, right), "web-update": (update,), "notes": (notes,)}
            for scope in routes.get(runner.scenario, ()):
                runner.confirmed_managed_https_routes[scope] = "verified hostname"
            if runner.scenario in ("database", "notes"):
                runner.confirmed_databases[runner.scenario + "-postgres"] = runner.scenario + "-uid"
        runner.deploy_as_fresh_user = Mock(side_effect=trial)
        runner.account_replay = Mock(side_effect=trial)
        runner.admin_auth_context = Mock()
        runner.env_grant = Mock()
        releases = [{"namespace": ns, "name": name, "status": "deployed", "revision": 1}
                    for ns, names in acceptance.RELEASES.items() for name in names]
        with (redirect_stdout(io.StringIO()),
              patch.object(acceptance, "output", side_effect=[b"kind-isolated\n", json.dumps(releases).encode()]),
              patch.object(acceptance, "verify_kaname_federation"),
              patch.object(acceptance, "verify_console_candidate", return_value=("a" * 40, "sha256:" + "b" * 64)),
              patch.object(acceptance, "verify_carrier_publication"),
              patch.object(acceptance, "verify_public_gateway"),
              patch.object(acceptance, "verify_admission_transport") as admission,
              patch.object(acceptance, "admission_readiness") as readiness,
              patch.object(acceptance, "verify_managed_https_issuer_admission"), patch.object(acceptance, "Browser"),
              patch.object(acceptance, "port_forward", side_effect=[nullcontext(port) for port in (1234, 48123, 443, 9096)])):
            runner.run(*parsed[:4], (prior,), parsed[5])
        self.assertEqual(admission.call_args_list, [call(runner), call(runner)])
        checks = 12 if extra_source else 11
        self.assertEqual(readiness.call_args_list, [call(runner)] + [call(runner, readiness.return_value)] * checks)
        existing_routes = (prior, web, left, right, update)
        first_database = {"database-postgres": "database-uid"}
        extra_events = [
            ("scenario", "notes-ci"),
            ("inventory", (*existing_routes, notes, notes_ci),
             {**first_database, "notes-postgres": "notes-uid", "ci-postgres": "ci-uid"}),
        ] if extra_source else []
        self.assertEqual(events, [
            ("inventory", (prior,), {}), ("scenario", "worker"), ("inventory", (prior,), {}),
            ("scenario", "web"), ("inventory", (prior, web), {}),
            ("scenario", "promote"), ("inventory", (prior, web), {}),
            ("scenario", "catalog"), ("inventory", (prior, web), {}),
            ("scenario", "account-replay"), ("inventory", (prior, web, left, right), {}),
            ("scenario", "web-update"), ("inventory", existing_routes, {}),
            ("scenario", "revocation"), ("inventory", existing_routes, {}),
            ("scenario", "database"), ("inventory", existing_routes, first_database),
            ("scenario", "job"), ("inventory", existing_routes, first_database),
            ("scenario", "notes"), ("inventory", (*existing_routes, notes), {**first_database, "notes-postgres": "notes-uid"}),
            *extra_events,
        ])
        runner.admin_auth_context.assert_not_called()
        runner.env_grant.assert_not_called()

    def test_custom_build_cannot_replace_the_packaged_notes_trial_in_all(self):
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050"]
        digest = "sha256:" + "b" * 64
        image = "192.0.2.1:5050/iori/imports/notes-ci@" + digest
        with patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True):
            with patch.object(sys, "argv", [*argv, "--scenario", "notes", "--notes-source", image]):
                self.assertEqual(acceptance.arguments()[3:], ("notes", (), image))
            for scenario, source in [
                ("all", image.replace("notes-ci", "notes")), ("all", image.replace("@" + digest, ":latest")),
                ("database", image), ("notes", image.replace("notes-ci", "notes")),
                ("notes", image.replace("192.0.2.1", "192.0.2.2")), ("notes", image + "?tag=1"),
                ("notes", image.replace("@" + digest, ":latest")), ("notes", ""),
            ]:
                with self.subTest(scenario=scenario, source=source), patch.object(
                        sys, "argv", [*argv, "--scenario", scenario, "--notes-source", source]):
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, "--notes-source"):
                        acceptance.arguments()

    def test_database_and_notes_each_run_one_fresh_user_and_recheck_pki(self):
        releases = [{"namespace": ns, "name": name, "status": "deployed", "revision": 1}
                    for ns, names in acceptance.RELEASES.items() for name in names]
        for scenario in ("database", "notes"):
            with self.subTest(scenario=scenario):
                argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                        "--registry", "192.0.2.1:5050", "--scenario", scenario]
                with (patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True),
                      patch.object(sys, "argv", argv)):
                    parsed = acceptance.arguments()
                self.assertEqual(parsed[3:], (scenario, (), None))
                runner = acceptance.Acceptance()
                runner.verify_controller_state = Mock()
                trial = Mock(side_effect=lambda *_: runner.confirmed_databases.update(postgres="verified-uid"))
                runner.deploy_as_fresh_user = trial
                runner.account_replay = Mock()
                seen = []
                runner.verify_certificate_inventory = Mock(side_effect=lambda routes: seen.append(
                    (routes, dict(runner.confirmed_databases))))
                with (redirect_stdout(io.StringIO()),
                      patch.object(acceptance, "output", side_effect=[b"kind-isolated\n", json.dumps(releases).encode()]),
                      patch.object(acceptance, "verify_kaname_federation"),
                      patch.object(acceptance, "verify_console_candidate", return_value=("a" * 40, "sha256:" + "b" * 64)),
                      patch.object(acceptance, "verify_carrier_publication"), patch.object(acceptance, "read_bundle_ca"),
                      patch.object(acceptance, "verify_public_gateway"), patch.object(acceptance, "verify_admission_transport"),
                      patch.object(acceptance, "verify_managed_https_issuer_admission"),
                      patch.object(acceptance, "admission_readiness") as readiness, patch.object(acceptance, "Browser") as browser,
                      patch.object(acceptance, "port_forward", side_effect=[nullcontext(port) for port in (1234, 48123, 443, 9096)])):
                    runner.run(*parsed)
                trial.assert_called_once_with(("/fixture/bin/iori", "admin", "attach", "--port", "1234"), browser.return_value)
                self.assertEqual(runner.scenario, scenario)
                self.assertEqual(seen, [((), {}), ((), {"postgres": "verified-uid"})])
                runner.account_replay.assert_not_called()
                readiness.assert_not_called()

    def test_environment_grant_scenario_is_opt_in(self):
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050", "--scenario", "env-grant"]
        with (patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True),
              patch.object(sys, "argv", argv)):
            parsed = acceptance.arguments()
        self.assertEqual(parsed[3:], ("env-grant", (), None))
        self.assertNotIn("env-grant", acceptance.ACCEPTANCE_SCENARIOS)

    def test_admin_auth_context_runs_only_its_explicit_scenario(self):
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050", "--scenario", "admin-auth-context"]
        with (patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True),
              patch.object(sys, "argv", argv)):
            parsed = acceptance.arguments()
        self.assertEqual(parsed[3:], ("admin-auth-context", (), None))
        runner = acceptance.Acceptance()
        runner.verify_controller_state = Mock()
        runner.verify_certificate_inventory = Mock()
        runner.admin_auth_context = Mock()
        runner.deploy_as_fresh_user = Mock()
        runner.account_replay = Mock()
        releases = [{"namespace": ns, "name": name, "status": "deployed", "revision": 1}
                    for ns, names in acceptance.RELEASES.items() for name in names]
        with (redirect_stdout(io.StringIO()),
              patch.object(acceptance, "output", side_effect=[b"kind-isolated\n", json.dumps(releases).encode()]),
              patch.object(acceptance, "verify_kaname_federation"),
              patch.object(acceptance, "verify_console_candidate", return_value=("a" * 40, "sha256:" + "b" * 64)),
              patch.object(acceptance, "verify_carrier_publication"),
              patch.object(acceptance, "read_bundle_ca", return_value=b"public-ca"),
              patch.object(acceptance, "verify_public_gateway"), patch.object(acceptance, "verify_admission_transport"),
              patch.object(acceptance, "verify_managed_https_issuer_admission"),
              patch.object(acceptance, "port_forward", side_effect=[nullcontext(port) for port in (1234, 48123, 9443, 9097)])):
            runner.run(*parsed)
        runner.admin_auth_context.assert_called_once_with(
            ("/fixture/bin/iori", "admin", "attach", "--port", "1234"), (b"public-ca", 9443, 9097))
        runner.deploy_as_fresh_user.assert_not_called()
        runner.account_replay.assert_not_called()

    def test_revocation_runs_one_fresh_user_and_rechecks_requested_route_inventory(self):
        routes = tuple("/".join(prefix + digit * 17 for prefix in ("acc", "prj", "iap-", "ien-")) for digit in ("1", "2"))
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050", "--scenario", "revocation",
                "--managed-https-route", routes[0], "--managed-https-route", routes[1]]
        with (patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True),
              patch.object(sys, "argv", argv)):
            parsed = acceptance.arguments()
        self.assertEqual(parsed[3:], ("revocation", routes, None))
        runner = acceptance.Acceptance()
        runner.verify_controller_state = Mock()
        runner.verify_certificate_inventory = Mock()
        runner.deploy_as_fresh_user = Mock()
        runner.account_replay = Mock()
        releases = [{"namespace": ns, "name": name, "status": "deployed", "revision": 1}
                    for ns, names in acceptance.RELEASES.items() for name in names]
        with (redirect_stdout(io.StringIO()),
              patch.object(acceptance, "output", side_effect=[b"kind-isolated\n", json.dumps(releases).encode()]),
              patch.object(acceptance, "verify_kaname_federation"),
              patch.object(acceptance, "verify_console_candidate", return_value=("a" * 40, "sha256:" + "b" * 64)),
              patch.object(acceptance, "verify_carrier_publication"), patch.object(acceptance, "read_bundle_ca"),
              patch.object(acceptance, "verify_public_gateway"), patch.object(acceptance, "verify_admission_transport"),
              patch.object(acceptance, "verify_managed_https_issuer_admission"), patch.object(acceptance, "Browser") as browser,
              patch.object(acceptance, "port_forward", side_effect=[nullcontext(port) for port in (1234, 48123, 443, 9096)])):
            runner.run(*parsed)
        runner.deploy_as_fresh_user.assert_called_once_with(("/fixture/bin/iori", "admin", "attach", "--port", "1234"),
                                                          browser.return_value)
        runner.account_replay.assert_not_called()
        self.assertEqual(runner.verify_certificate_inventory.call_args_list, [call(routes), call(routes)])

    def test_unexpected_argument_is_not_echoed(self):
        stderr = io.StringIO()
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050", "--unexpected", "private-input"]
        with patch.object(sys, "argv", argv), redirect_stderr(stderr):
            self.assertEqual(acceptance.main(), 1)
        self.assertIn("FAIL arguments", stderr.getvalue())
        self.assertNotIn("private-input", stderr.getvalue())


class PlatformImagesTest(unittest.TestCase):
    namespace = "prt-iori"
    tag = "registry.test:5050/iori/test:v2"
    digest = "sha256:" + "1" * 64
    image = tag + "@" + digest
    canonical = "registry.test:5050/iori/test@" + digest

    def setUp(self):
        self.pins = {"test": self.image}
        self.plan = {"owner": acceptance.InstalledWorkload(
            {"server": "test"}, {"migrate": "test", "agent": "test"}, sidecars=("agent",), replicas=2)}
        self.items = []

        def add(kind, name, parent=None):
            uid = "e2c2256a-883f-4046-a91f-%012d" % (len(self.items) + 1)
            meta = {"name": name, "namespace": self.namespace, "uid": uid, "generation": 1}
            if parent is not None:
                meta["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": parent["kind"], "controller": True,
                                            "name": parent["metadata"]["name"], "uid": parent["metadata"]["uid"]}]
            else:
                meta.update(labels={"app.kubernetes.io/managed-by": "Helm"},
                            annotations={"meta.helm.sh/release-namespace": self.namespace, "meta.helm.sh/release-name": "iori"})
            obj = {"apiVersion": "v1" if kind == "Pod" else "apps/v1", "kind": kind, "metadata": meta,
                   "spec": {"replicas": 2}, "status": {"readyReplicas": 2, "observedGeneration": 1}}
            self.items.append(obj)
            return obj

        self.deployment = add("Deployment", "owner")
        self.rs = add("ReplicaSet", "owner-current", self.deployment)
        for name in ("first", "last"):
            pod = add("Pod", name, self.rs)
            pod["spec"] = {"containers": [{"name": "server", "image": self.image}],
                           "initContainers": [{"name": "migrate", "image": self.image},
                                              {"name": "agent", "image": self.image, "restartPolicy": "Always"}]}
            pod["status"] = {
                "phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [{"name": "server", "imageID": "docker-pullable://" + self.canonical,
                                       "ready": True, "state": {"running": {}}}],
                "initContainerStatuses": [
                    {"name": "agent", "imageID": self.image, "ready": True, "state": {"running": {}}},
                    {"name": "migrate", "imageID": self.canonical, "ready": True, "state": {"terminated": {"exitCode": 0}}},
                ],
            }
        self.pod = self.items[-1]

    def check(self):
        return acceptance.check_image_namespace(self.namespace, self.items, self.plan, self.pins)

    def test_every_replica_reports_exact_runtime_images_by_name(self):
        rows = self.check()
        self.assertEqual([row["pod"] for row in rows], ["first", "last"])
        for row in rows:
            self.assertEqual(row["images"], {name: self.canonical for name in
                                              ("containers/server", "initContainers/agent", "initContainers/migrate")})

    def test_runtime_requires_the_repository_and_manifest_digest(self):
        for bad in (None, "", self.digest, "containerd://" + self.digest, self.canonical.replace("5050", "80"),
                    self.image.replace("/test:", "/other:"), self.canonical[:-1] + "2"):
            with self.subTest(bad=bad), self.assertRaises(acceptance.AcceptanceFailure):
                self.pod["status"]["initContainerStatuses"][1]["imageID"] = bad
                self.check()

    def test_no_partial_or_extra_inventory(self):
        for case in ("ephemeral", "container", "wrong tag", "duplicate", "old owner", "old replica set", "wrong release",
                     "fewer pods", "wrong count", "partial rollout", "generation", "terminating", "failed init",
                     "stopped sidecar", "unready"):
            with self.subTest(case=case), self.assertRaises(acceptance.AcceptanceFailure):
                self.setUp()
                spec, status = self.pod["spec"], self.pod["status"]
                if case == "ephemeral":
                    spec["ephemeralContainers"] = [{"name": "debug"}]
                elif case == "container":
                    spec["containers"].append({"name": "other", "image": self.image})
                elif case == "wrong tag":
                    spec["containers"][0]["image"] = self.canonical
                elif case == "duplicate":
                    status["initContainerStatuses"][1]["name"] = "agent"
                elif case == "old owner":
                    self.rs["metadata"]["ownerReferences"][0]["uid"] = self.pod["metadata"]["uid"]
                elif case == "old replica set":
                    self.pod["metadata"]["ownerReferences"][0]["uid"] = self.deployment["metadata"]["uid"]
                elif case == "wrong release":
                    self.deployment["metadata"]["annotations"]["meta.helm.sh/release-name"] = "other"
                elif case == "fewer pods":
                    self.items.pop()
                elif case == "wrong count":
                    self.deployment["spec"]["replicas"] = 1
                elif case == "partial rollout":
                    self.rs["status"]["readyReplicas"] = 1
                elif case == "generation":
                    self.deployment["metadata"]["generation"] += 1
                elif case == "terminating":
                    self.pod["metadata"]["deletionTimestamp"] = "2026-12-22T00:00:00Z"
                elif case == "failed init":
                    status["initContainerStatuses"][1]["state"]["terminated"]["exitCode"] = 1
                elif case == "stopped sidecar":
                    status["initContainerStatuses"][0]["state"] = {"terminated": {"exitCode": 0}}
                elif case == "unready":
                    status["conditions"][0]["status"] = "False"
                self.check()

    def test_profile_covers_every_release_and_effective_image_role(self):
        plan = acceptance.platform_image_plan()
        self.assertEqual(plan.keys(), acceptance.RELEASES.keys())
        owners = [workload for namespace in plan.values() for workload in namespace.values()]
        self.assertEqual(len(owners), 35)
        self.assertEqual(sum(w.replicas for w in owners), 38)
        self.assertEqual(sum((len(w.containers) + len(w.init or {})) * w.replicas for w in owners), 68)
        roles = {role for w in owners for role in (*w.containers.values(), *(w.init or {}).values())}
        providers = set(acceptance.KIND_PROVIDER_IMAGE_SOURCES) - {"kyverno-pre"}
        upstream = set(acceptance.KIND_UPSTREAM_IMAGE_SOURCES) - {
            "kube-apiserver", "kube-controller-manager", "kube-scheduler", "etcd", "kube-proxy", "coredns",
            "cert-manager-startupapicheck", "kyverno-tests",
        }
        packaged = set(acceptance.KIND_RELEASE_IMAGES.values()) - {"iori-wal-owner"}
        self.assertEqual(roles, providers | upstream | packaged | {"kaname", "iori-envoy-gateway", "vector"})

    def test_no_report_across_different_cluster_lifetimes(self):
        def cluster(suffix):
            return {"kind": "Namespace", "apiVersion": "v1",
                    "metadata": {"name": "kube-system", "uid": "e2c2256a-883f-4046-a91f-%012d" % suffix}}

        for changed in (True, False):
            read = Mock(side_effect=[cluster(1), {"items": self.items}, cluster(2 if changed else 1)])
            output = io.StringIO()
            with (self.subTest(changed=changed), patch.object(acceptance, "RELEASES", {self.namespace: ("iori",)}),
                  patch.object(acceptance, "platform_image_plan", return_value={self.namespace: self.plan}),
                  patch.object(acceptance, "installed_image_pins", return_value=self.pins), redirect_stdout(output)):
                if changed:
                    with self.assertRaisesRegex(acceptance.AcceptanceFailure, "cluster changed"):
                        acceptance.verify_platform_images(read, Path("/package"), "192.0.2.1:5050", "a" * 40)
                    self.assertEqual(output.getvalue(), "")
                else:
                    acceptance.verify_platform_images(read, Path("/package"), "192.0.2.1:5050", "a" * 40)
                    evidence = json.loads(output.getvalue().removeprefix("CHECK installed platform images "))
                    self.assertEqual(evidence["kubeSystemUID"], cluster(1)["metadata"]["uid"])
                    self.assertEqual(evidence["sourceRevision"], "a" * 40)
                    self.assertEqual(len(evidence["pods"]), 2)
                self.assertEqual(read.call_args_list, [
                    call("get", "namespace", "kube-system"),
                    call("-n", self.namespace, "get", "pods,replicasets.apps,deployments.apps,daemonsets.apps,statefulsets.apps"),
                    call("get", "namespace", "kube-system"),
                ])

    def test_platform_images_stops_before_registration_or_helm_tests(self):
        releases = [{"namespace": ns, "name": names[0], "status": "deployed", "revision": 1}
                    for ns, names in acceptance.RELEASES.items()]
        runner = acceptance.Acceptance()
        client = Path("/package/bin/iori")
        with (patch.object(acceptance, "output", side_effect=[b"kind-iori-rollout\n", json.dumps(releases)]) as output,
              patch.object(acceptance, "verify_console_candidate", return_value=("a" * 40, "sha256:" + "b" * 64)),
              patch.object(acceptance, "verify_platform_images") as inventory, redirect_stdout(io.StringIO())):
            runner.run("kind-iori-rollout", client, "192.0.2.1:5050", "platform-images")
        self.assertEqual(output.call_count, 2)
        inventory.assert_called_once_with(runner.read_kube, client.parent.parent, "192.0.2.1:5050", "a" * 40)


if __name__ == "__main__":
    unittest.main()
