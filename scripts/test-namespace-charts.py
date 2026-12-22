# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check the distributable archives against an isolated, read-only Helm discovery fixture."""

import base64
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from http.client import HTTPSConnection
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
import json
import os
import re
from pathlib import Path
from shlex import quote
from shutil import which
import socket
import ssl
import subprocess
import sys
import tomllib
import tarfile
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import yaml

import release_namespace_charts as charts
from test_namespace_postgres_tls import (
    assert_cnpg_replication_tls, assert_order_role_tls, install_d5_admission_guards, prepare_order_role_tls,
    write_order_role_tls_rules,
)

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "deploy/iori/tests"))
import proxy as fixture
import trust_manager_fixture as trust
import bao_install as applications
import accept_openbao_kind as acceptance
from cold_install_values import install_api_runtime_fixture, install_openbao_ca

kaname_spec = spec_from_file_location("kaname_release_fixture", SOURCE / "deploy/platform/kaname/tests/render.py")
kaname_fixture = module_from_spec(kaname_spec)
kaname_spec.loader.exec_module(kaname_fixture)
NATIVE_KANAME_IMAGE = "registry.kind/iori/kaname@" + (SOURCE / "deploy/kind-mvp/prerequisites/kaname-runtime/native-oci.digest").read_text().strip()

PLAN = {item.domain: item for item in charts.installations(SOURCE)}
VENDOR = SOURCE / charts.VENDOR
IMAGE = fixture.IMAGE
REGISTRY = "172.18.0.1:30555"
IMPORT_REGISTRY = "192.0.2.17:5443"
IMPORT_CONFIG = "/api/v1/namespaces/prt-oci-publish/configmaps/application-publisher-config"
CNPG_NAMESPACE_PATH = "/api/v1/namespaces/prt-cnpg"
CNPG_NAMESPACE_UID = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
TRUST_MANAGER_NAMESPACE = "prt-trust-manager"
TRUST_MANAGER_IMAGE = (f"{REGISTRY}/iori/upstream/quay.io/jetstack/trust-manager"
                       "@sha256:5540fc21fd49a048fae2eab303ee35425497f936838f7d9cd91cc01430c21a45")
TRUST_MANAGER_SUBJECT = {"kind": "ServiceAccount", "name": "trust-manager", "namespace": TRUST_MANAGER_NAMESPACE}
PUBLIC_CNPG_OWNERS = {"iori": "iori_migrate", "kaname": "kaname_migrator"}
CERTIFICATE_VERIFY_RELEASES = {"iori", "kaname", "oci-publish"}
KANAME_POSTGRES_CA = "kaname-postgres.ca.crt"
FIXED_SLOT_RBAC = "iori-fixed-slot-readback"
INACTIVE_CA_KEYS = {authority + ".ca.crt" for authority in (
    "d5-lease-client", "owner-control-client", "plan-owner-client",
)}
SYSTEM_WEBHOOK_ROLES = {"cnpg-webhook", "victoria-webhook", "kyverno-admission", "kyverno-cleanup"}
DATABASE_V2_PEER_NAMESPACES = {
    ("ConfigMap", "openbao-database-v2-runtime"): "prt-openbao",
    **{(kind, "iori-database-v2-enrollment-token"): "prt-openbao" for kind in ("Role", "RoleBinding")},
    **{(kind, "iori-database-v2-broker-auditor"): "prt-openbao" for kind in ("Role", "RoleBinding")},
    **{(kind, "iori-database-v2-platform-certificate-requester"): "prt-cert-manager" for kind in ("Role", "RoleBinding")},
}
UNUSED_TRUST_TARGETS = {
    "prt-cnpg": {"trust-openbao-root", "trust-openbao-server"},
    "prt-envoy": {"trust-envoy-control", "trust-openbao-root", "trust-public-gateway"},
    "prt-kaname": {"trust-kaname-postgres-anchor"},
    "prt-kyverno": {"trust-openbao-root", "trust-openbao-server"},
    "prt-observability": {"trust-openbao-root", "trust-openbao-server"},
    "prt-oci-publish": {"trust-openbao-server"},
    "prt-zot": {"trust-openbao-server"},
}


def pem(authority):
    data = base64.b64encode(authority.encode()).decode()
    return f"-----BEGIN CERTIFICATE-----\n{data}\n-----END CERTIFICATE-----\n"


def publication(namespace, release, name, data):
    return {
        "kind": "ConfigMap", "apiVersion": "v1", "immutable": True, "data": data,
        "metadata": {
            "name": name, "namespace": namespace, "uid": fixture.UID, "resourceVersion": "123",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace},
        },
    }


def fixed_slot_readback_entries(cluster="fixture-cluster"):
    entries = []
    for index in (1, 2):
        scope = {
            "accountId": f"acc0000000000000000{index}",
            "projectId": f"prj0000000000000000{index}",
            "applicationId": f"iap-0000000000000000{index}",
            "environmentId": f"ien-0000000000000000{index}",
            "clusterId": cluster, "componentId": "app", "deploymentName": f"deployment-{index}",
            "namespaceUid": f"13651b25-4f9a-4735-bfd2-c5bd0e12e56{index}",
            "serviceAccountUid": f"23651b25-4f9a-4735-bfd2-c5bd0e12e56{index}",
            "deploymentUid": f"33651b25-4f9a-4735-bfd2-c5bd0e12e56{index}",
            "selectorLabels": {"app.kubernetes.io/name": f"deployment-{index}"},
        }
        entries.append({"evidenceTargetId": "workload-evidence", "workloadTargetId": "workload",
                        "workloadOwnerId": "deployment-owner", "timeout": "2s", "slot": scope,
                        "workloadCommandOwner": {
                            "origin": "https://workload-owner.prt-iori.svc",
                            "peerUri": "spiffe://iori.test/owner/workloads",
                            "tls": {"caFile": "/var/run/iori/api/backend-servers-ca.crt",
                                    "certificateFile": "/var/run/iori/api/api-to-fence.crt",
                                    "keyFile": "/var/run/iori/api/api-to-fence.key"},
                        }})
    return entries


def install_fixed_slot_api_prerequisites(test):
    standalone = fixture.ProxyRenderTests()
    standalone.server = test.server
    standalone.work = test.work
    standalone.kubeconfig = test.kubeconfig
    values = install_api_runtime_fixture(standalone)
    install_openbao_ca(standalone)
    return values | {"kindApplication": {"enabled": False, "unifiedInstallation": False}}


def fixed_slot_api_inputs(values, evidence, *, runtime=None):
    config = {"version": 1, "installationId": "iori-mvp", "platform": {"evidence": evidence}}
    if runtime is not None:
        config["runtime"] = runtime
    return values | {"api": values["api"] | {"materialFiles": {"config.json": json.dumps(config)}}}


@contextmanager
def kind_fixed_slot_readback(entries):
    original = charts.members

    def with_readback(source, item, **options):
        members = original(source, item, **options)
        if item.domain == "iori":
            path = "files/kind/api.yaml"
            config = yaml.safe_load(members[path])
            config["platform"]["evidence"]["kubernetesReadback"] = entries
            members[path] = yaml.safe_dump(config).encode()
        return members

    with patch.object(charts, "members", side_effect=with_readback):
        yield


def service(namespace, name, vip, port, port_name, target):
    return {
        "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": namespace, "name": name},
        "spec": {"type": "ClusterIP", "clusterIP": vip,
                 "ports": [{"name": port_name, "protocol": "TCP", "port": port, "targetPort": target}]},
    }


def public_cnpg_owner(domain, namespace):
    username = PUBLIC_CNPG_OWNERS.get(domain)
    if username is None:
        return None
    return {
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {
            "name": f"{domain}-cnpg-owner", "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": domain, "meta.helm.sh/release-namespace": namespace,
                            "helm.sh/resource-policy": "keep", "cnpg.io/passwordPassthrough": "enabled"},
        },
        "type": "kubernetes.io/basic-auth", "immutable": True,
        "data": {"username": base64.b64encode(username.encode()).decode(), "password": ""},
    }


def trust_bundle_plan(inventory, *, cnpg_audit=False):
    anchors = {}
    for namespace, profile in inventory.items():
        issuers = {"openbao-server", *profile.get("peerTrust", ()),
                   *(certificate["authority"] for certificate in profile["certificates"].values())}
        if namespace == "prt-iori":
            issuers.add("operator-client")
        if namespace in ("prt-kyverno", "prt-iori"):
            issuers.add("zot-server")
        inputs = {"trust-openbao-root": "root.crt"}
        for issuer in issuers - {"root"}:
            name = "bao-certificates-trust" if issuer == "kaname-postgres" else "trust-" + issuer
            inputs[name] = issuer + ".ca.crt"
            if issuer.endswith("-postgres"):
                inputs["trust-" + issuer + "-anchor"] = issuer + ".anchor.crt"
        for name, key in inputs.items():
            source, consumers = anchors.setdefault(name, (key, set()))
            if source != key:
                raise AssertionError(f"multiple CA sources for {name}")
            consumers.update((namespace, "prt-openbao"))
    for name in ("trust-iori-postgres-anchor", "trust-kaname-postgres-anchor"):
        anchors[name][1].add("prt-observability")
    if cnpg_audit:
        for name in ("trust-backend-servers", "trust-proxy-client", "trust-iori-postgres-anchor", "trust-native-admission-server"):
            anchors[name][1].add("prt-cnpg")
    return {
        name: (key, sorted(namespace for namespace in consumers
                           if name not in UNUSED_TRUST_TARGETS.get(namespace, ())))
        for name, (key, consumers) in anchors.items()
    }


def configmap_references(value):
    if isinstance(value, dict):
        if value.get("kind") == "ConfigMap" and "name" in value:
            yield value
        for field, child in value.items():
            if field in {"configMap", "configMapRef", "configMapKeyRef"} and isinstance(child, dict):
                yield child
            yield from configmap_references(child)
    elif isinstance(value, list):
        for child in value:
            yield from configmap_references(child)


def kyverno_guards():
    return list(yaml.safe_load_all((SOURCE / charts.PLATFORM / "openbao/templates/kyverno-admission-pods.yaml").read_text()))


def install_kyverno_guards(documents):
    api = "/apis/admissionregistration.k8s.io/v1"
    resources = documents[api]["resources"]
    for doc in kyverno_guards():
        kind = doc["kind"]
        resource = kind.lower() + "s" if kind.endswith("Binding") else kind.lower()[:-1] + "ies"
        if not any(item["name"] == resource for item in resources):
            resources.append({"name": resource, "kind": kind, "namespaced": False, "verbs": ["get"]})
        meta, spec = doc["metadata"], doc["spec"]
        meta.update({"uid": fixture.UID, "resourceVersion": "1",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"},
                     "annotations": {"meta.helm.sh/release-name": "openbao",
                                     "meta.helm.sh/release-namespace": "prt-openbao"}})
        if kind.endswith("Binding"):
            spec["matchResources"].update({"matchPolicy": "Equivalent", "objectSelector": {}})
        else:
            spec["matchConstraints"].update({"namespaceSelector": {}, "objectSelector": {}})
        documents[f"{api}/{resource}/{meta['name']}"] = doc


def install_pki(documents, inventory):
    keys = {key for key, _ in trust_bundle_plan(inventory).values()}
    return trust.install(documents, fixture.UID, {key: trust.pem(key) for key in keys})


def check_named_ports(case, obj):
    # Helm rendering does not enforce the Kubernetes IANA service name
    # constraint for container ports and string port references.
    def check(port):
        if not isinstance(port, str):
            return
        resource = (obj["kind"], obj["metadata"]["name"], port)
        case.assertLessEqual(len(port), 15, resource)
        case.assertRegex(port, r"^[a-z0-9]+(?:-[a-z0-9]+)*$", resource)
        case.assertRegex(port, "[a-z]", resource)

    spec = obj.get("spec") or {}
    if obj["kind"] == "Service":
        for port in spec.get("ports", []):
            check(port.get("targetPort"))
    if obj["kind"] == "NetworkPolicy":
        for rule in (spec.get("ingress") or []) + (spec.get("egress") or []):
            for port in rule.get("ports") or []:
                check(port.get("port"))
    if obj["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    if obj["kind"] in ("Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "CronJob"):
        spec = spec["template"]["spec"]
    elif obj["kind"] != "Pod":
        return
    for container in (spec.get("initContainers") or []) + spec["containers"]:
        for port in container.get("ports", []):
            check(port.get("name"))
        for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
            for method in ("httpGet", "tcpSocket"):
                check((container.get(probe) or {}).get(method, {}).get("port"))


def archive_contents(data):
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
        return {entry.name: archive.extractfile(entry).read() for entry in archive}


class OpenBaoPackageTests(unittest.TestCase):
    def test_openbao_runtime_disables_core_dumps_before_server_start(self):
        prerequisites = SOURCE / "deploy/kind-mvp/prerequisites"
        config = yaml.safe_load((prerequisites / "kind-openbao.yaml").read_bytes())
        node, = config["nodes"]
        self.assertIn({"hostPath": "./node", "containerPath": "/etc/kubernetes/iori-registry",
                       "readOnly": True}, node["extraMounts"])
        plugins = tomllib.loads("\n".join(config["containerdConfigPatches"]))["plugins"]
        self.assertEqual(plugins["io.containerd.grpc.v1.cri"]["containerd"]["runtimes"], {
            "iori-openbao": {"runtime_type": "io.containerd.runc.v2",
                             "base_runtime_spec": "/etc/kubernetes/iori-registry/openbao-runtime.json",
                             "options": {"SystemdCgroup": True}},
        })
        runtime = json.loads((prerequisites / "node/openbao-runtime.json").read_bytes())
        self.assertNotIn("hooks", runtime)
        self.assertEqual(runtime["process"].pop("rlimits"), [{"type": "RLIMIT_CORE", "soft": 0, "hard": 0}])
        # Compare every other field to /etc/containerd/cri-base.json in the pinned Kind node.
        runtime["hooks"] = {"createContainer": [{"path": "/kind/bin/mount-product-files.sh"}]}
        self.assertEqual(sha256((json.dumps(runtime, indent=2) + "\n").encode()).hexdigest(),
                         "5d1898b2d65a2bb27ca989d9c59a32348b8f39f88bfbb7a65829f17757a98fe4")

    def test_only_v78_derives_the_openbao_subchart(self):
        item = PLAN["openbao"]
        name = "openbao-0.30.8.tgz"
        member = f"charts/{name}"
        upstream = (VENDOR / name).read_bytes()
        self.assertEqual(sha256(upstream).hexdigest(),
                         "a1a202d6300de36b3be9d924d52ba7dd24c6a1c7cd5b660b9bbda975f725f02b")
        self.assertEqual(item.dependencies, {name: sha256(upstream).hexdigest()})

        current = charts.members(SOURCE, item)
        patched = current[member]
        self.assertEqual(current, charts.members(SOURCE, item, release_version=78))
        self.assertEqual(patched, charts.openbao_v78_dependency(upstream))
        with tarfile.open(fileobj=BytesIO(charts.package(SOURCE, item)), mode="r:gz") as archive:
            self.assertEqual(archive.extractfile(f"{item.chart}/{member}").read(), patched)
        for version in (76, 77):
            with self.subTest(version=version):
                self.assertEqual(charts.members(SOURCE, item, release_version=version),
                                 {**current, member: upstream})
                archive_bytes = charts.package(SOURCE, item, release_version=version)
                with tarfile.open(fileobj=BytesIO(archive_bytes), mode="r:gz") as archive:
                    self.assertEqual(archive.extractfile(f"{item.chart}/{member}").read(), upstream)

        # The vendor test inherits server volumes. The guarded StatefulSet is the sole edited member.
        source = archive_contents(upstream)
        del source["openbao/templates/tests/server-test.yaml"]
        derived = archive_contents(patched)
        self.assertEqual(derived.keys(), source.keys())
        template = "openbao/templates/server-statefulset.yaml"
        self.assertEqual([name for name in source if source[name] != derived[name]], [template])
        self.assertNotIn(b"/bin/sh", derived[template].split(b"readinessProbe:")[0])
        self.assertIn(b'command: ["/usr/bin/bao"]', derived[template])
        self.assertIn(b"preStop:\n              sleep:", derived[template])
        self.assertNotIn(b"pidof bao", derived[template])
        with self.assertRaisesRegex(ValueError, "unexpected upstream OpenBao dependency digest"):
            charts.openbao_v78_dependency(upstream + b"\n")
        with self.assertRaisesRegex(ValueError, "requires the pinned openbao-0.30.8.tgz dependency"):
            charts.package(SOURCE, replace(item, dependencies={"openbao-0.30.9.tgz": "0" * 64}))


class ZotPackageTests(unittest.TestCase):
    def test_only_v78_omits_the_zot_catalog_tests(self):
        item = PLAN["zot"]
        name = "zot-0.1.124.tgz"
        member = f"{item.chart}/charts/{name}"
        upstream = (VENDOR / name).read_bytes()
        self.assertEqual(sha256(upstream).hexdigest(),
                         "5049ddf00e90c9288e810c4452ebcf7f5a96f6ddc253ab2e1202040567076965")
        self.assertEqual(item.dependencies, {name: sha256(upstream).hexdigest()})

        packaged = charts.package(SOURCE, item, release_version=78)
        self.assertEqual(packaged, charts.package(SOURCE, item))
        current = archive_contents(packaged)
        self.assertEqual(current[member], charts.zot_v78_dependency(upstream))
        pinned = archive_contents(upstream)
        for path in ("zot/templates/tests/test-connection.yaml", "zot/templates/tests/test-connection-fails.yaml"):
            del pinned[path]
        self.assertEqual(archive_contents(current[member]), pinned)
        for version in (76, 77):
            with self.subTest(version=version):
                self.assertEqual(archive_contents(charts.package(SOURCE, item, release_version=version)),
                                 {**current, member: upstream})

        with self.assertRaisesRegex(ValueError, "unexpected upstream Zot dependency digest"):
            charts.zot_v78_dependency(upstream + b"\n")
        with self.assertRaisesRegex(ValueError, "requires the pinned zot-0.1.124.tgz dependency"):
            charts.package(SOURCE, replace(item, dependencies={}))


class EnvoyPackageTests(unittest.TestCase):
    def test_only_v78_omits_the_envoy_certgen_templates(self):
        item = PLAN["envoy"]
        name = "gateway-helm-v1.10.1.tgz"
        member = f"{item.chart}/charts/{name}"
        upstream = (VENDOR / name).read_bytes()
        self.assertEqual(sha256(upstream).hexdigest(),
                         "dfbd40989c21e3a75434e45c5bbf0ecd4cdf5a05443861eaa4f1d80782cc3148")
        self.assertEqual(item.dependencies[name], sha256(upstream).hexdigest())

        packaged = charts.package(SOURCE, item, release_version=78)
        self.assertEqual(packaged, charts.package(SOURCE, item))
        current = archive_contents(packaged)
        pinned = archive_contents(upstream)
        for path in ("gateway-helm/templates/certgen.yaml", "gateway-helm/templates/certgen-rbac.yaml"):
            del pinned[path]
        self.assertEqual(archive_contents(current[member]), pinned)
        for version in (76, 77):
            with self.subTest(version=version):
                self.assertEqual(archive_contents(charts.package(SOURCE, item, release_version=version)),
                                 {**current, member: upstream})

        with self.assertRaisesRegex(ValueError, "unexpected upstream Envoy dependency digest"):
            charts.envoy_v78_dependency(upstream + b"\n")
        other_dependencies = {key: digest for key, digest in item.dependencies.items() if key != name}
        with self.assertRaisesRegex(ValueError, "requires the pinned gateway-helm-v1.10.1.tgz dependency"):
            charts.package(SOURCE, replace(item, dependencies=other_dependencies))

    def test_v78_rejects_unexpected_envoy_dependency_members(self):
        for path, kind, size in (
            ("other/Chart.yaml", tarfile.REGTYPE, 0),
            ("gateway-helm/../Chart.yaml", tarfile.REGTYPE, 0),
            ("gateway-helm/Chart.yaml", tarfile.REGTYPE, 0),
            ("gateway-helm/link", tarfile.SYMTYPE, 0),
            ("gateway-helm/oversize", tarfile.REGTYPE, 4 * 1024 * 1024 + 1),
        ):
            with self.subTest(path=path):
                buf = BytesIO()
                with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                    archive.addfile(tarfile.TarInfo("gateway-helm/Chart.yaml"))
                    entry = tarfile.TarInfo(path)
                    entry.type = kind
                    entry.size = size
                    archive.addfile(entry, BytesIO(b"\0" * size))
                data = buf.getvalue()
                with patch.object(charts, "ENVOY_ARCHIVE_SHA256", sha256(data).hexdigest()):
                    with self.assertRaisesRegex(ValueError, "unexpected Envoy dependency member"):
                        charts.envoy_v78_dependency(data)


class NamespaceChartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        platform = VENDOR / "bao-certificates/files"
        cls.full_inventory = yaml.safe_load((platform / "inventory.yaml").read_text())
        iori_roles = yaml.safe_load((platform / "iori-base.yaml").read_text())
        profile = cls.full_inventory["prt-iori"]
        operator_fence = "iori-cnpg-operator-fence-signing"
        operator_certificate = profile["certificates"].pop(operator_fence)
        # The historical vendor inventory lists both bootstrap clients under
        # Iori. The current release places their keys only on the platform controller.
        for role in ("iori-oauth-mint", "kaname-internal"):
            iori_roles.remove(role)
            cert = profile["certificates"].pop(role)
            cls.full_inventory["prt-openbao"]["certificates"][role] = dict(cert, secretName=cert["certificateName"])
        cls.inventory = {**cls.full_inventory, "prt-iori": {
            **profile, "certificates": {role: profile["certificates"][role] for role in iori_roles},
        }}
        database_roles = [*iori_roles, "d5-lease-server", "d5-reference-kaname", "d5-signer-wal",
                          "iori-controller-cnpg-audit-reader-client",
                          "iori-controller-database-provider-server", "iori-controller-openbao-audit-client", "iori-postgres-db-order-lease",
                          "iori-postgres-db-order-lease-manager", "iori-postgres-db-order-reader",
                          "iori-postgres-db-order-qualification", "iori-postgres-db-order-qualification-directory",
                          "iori-postgres-db-order-proxy-qualification",
                          "iori-proxy-to-database-binding-lease-client", "iori-proxy-to-database-data-lease-client",
                          "iori-proxy-to-database-metadata-client", "iori-proxy-to-database-target-client",
                          "iori-proxy-to-kaname-registration-client"]
        cls.database_inventory = {**cls.full_inventory, "prt-iori": {
            **profile, "certificates": {**{role: profile["certificates"][role] for role in database_roles},
                                       operator_fence: operator_certificate},
        }}

    def setUp(self):
        self.server.requests = []
        docs = self.server.documents = fixture.kube_documents()
        docs.pop(fixture.ZOT_CA_PATH)
        docs["/version"] = {"major": "1", "minor": "37", "gitVersion": "v1.37.0"}
        docs["/api/v1"]["resources"].extend(fixture.discovery("v1", [("namespaces", "Namespace", False)])["resources"])
        docs[CNPG_NAMESPACE_PATH] = {
            "apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": "prt-cnpg", "uid": CNPG_NAMESPACE_UID},
            "status": {"phase": "Active"},
        }
        for group, resources in {
            "apps/v1": [("daemonsets", "DaemonSet", True)],
            "admissionregistration.k8s.io/v1": [
                ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration", False),
                ("validatingwebhookconfigurations", "ValidatingWebhookConfiguration", False)],
            "gateway.networking.k8s.io/v1": [("gatewayclasses", "GatewayClass", False)],
            "postgresql.cnpg.io/v1": [("databases", "Database", True), ("databaseroles", "DatabaseRole", True)],
            "gateway.envoyproxy.io/v1alpha1": [
                ("backends", "Backend", True), ("backendtrafficpolicies", "BackendTrafficPolicy", True),
                ("httproutefilters", "HTTPRouteFilter", True)],
            "batch/v1": [("jobs", "Job", True)],
            "trust.cert-manager.io/v1alpha1": [("bundles", "Bundle", False)],
            "apiextensions.k8s.io/v1": [("customresourcedefinitions", "CustomResourceDefinition", False)],
            "operator.victoriametrics.com/v1": [("vlsingles", "VLSingle", True)],
            "operator.victoriametrics.com/v1beta1": [
                ("vmsingles", "VMSingle", True), ("vmagents", "VMAgent", True), ("vmpodscrapes", "VMPodScrape", True)],
        }.items():
            path = "/apis/" + group
            if path in docs:
                docs[path]["resources"].extend(fixture.discovery(group, resources)["resources"])
                continue
            name, version = group.split("/")
            api = {"groupVersion": group, "version": version}
            groups = docs["/apis"]["groups"]
            existing = next((g for g in groups if g["name"] == name), None)
            if existing is None:
                groups.append({"name": name, "versions": [api], "preferredVersion": api})
            else:
                existing["versions"].append(api)
            docs[path] = fixture.discovery(group, resources)
        self.pki = install_pki(docs, self.inventory)
        docs["/api/v1/namespaces/default/services/kubernetes"] = service(
            "default", "kubernetes", "10.96.0.1", 443, "https", 6443)
        group = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        docs["/apis"]["groups"].append({"name": "discovery.k8s.io", "versions": [group], "preferredVersion": group})
        docs["/apis/discovery.k8s.io/v1"] = fixture.discovery("discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)])
        slices = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"
        endpoint = docs[slices + "/kubernetes"] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": "kubernetes", "namespace": "default", "labels": {"kubernetes.io/service-name": "kubernetes"}},
            "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
            "endpoints": [{"addresses": ["172.19.0.2"], "conditions": {"ready": True}}],
        }
        docs[slices] = {"kind": "EndpointSliceList", "apiVersion": "discovery.k8s.io/v1", "items": [endpoint]}
        install_d5_admission_guards(docs)
        install_kyverno_guards(docs)

    def render(self, domain, *, error=None, values=None, release=None, flags=(),
               release_version=charts.CURRENT_RELEASE_VERSION):
        item = PLAN[domain]
        path = Path(self.work.name) / item.archive
        path.write_bytes(charts.package(SOURCE, item, release_version=release_version))
        args = ["helm", "template", release or item.release, str(path), "--namespace", item.namespace,
                "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
                "--kube-version", "1.37.0"]
        if domain == "envoy" and release_version < 78:
            args.append("--no-hooks")
        without_adapter = {"cert-manager", "openbao", "observability"}
        if release_version >= 78:
            without_adapter.add("trust-manager")
        if domain not in without_adapter and "adapterImage" not in (values or {}):
            args.extend(["--set-string", f"adapterImage={IMAGE}"])
        if values:
            inputs = Path(self.work.name) / "overrides.json"
            inputs.write_text(json.dumps(values))
            args.extend(["--values", str(inputs)])
        request_start = len(self.server.requests)
        result = subprocess.run([*args, *flags], text=True, capture_output=True, timeout=30)
        owner = public_cnpg_owner(domain, item.namespace)
        allowed = {f"/api/v1/namespaces/{item.namespace}/secrets/{owner['metadata']['name']}"} if owner else set()
        if domain == "iori" and (values or {}).get("databaseOrder", {}).get("nativeRuntime") is True:
            allowed.add("/api/v1/namespaces/prt-cnpg/secrets/iori-cnpg-server-ca")
        secret_requests = [p for p in self.server.requests[request_start:] if "secrets" in p.split("/")]
        # The fixture handles only GET. Helm may check ownership by the one public name.
        self.assertLessEqual(set(secret_requests), allowed)
        self.assertEqual(len(secret_requests), len(set(secret_requests)))
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse("%!" in result.stdout, f"Go template formatting error in {item.archive}")
        resources = {}
        managed = domain == "iori" and (values or {}).get("databaseOrder", {}).get("managedQualification") is True
        native = managed and values["databaseOrder"].get("nativeRuntime") is True
        for doc in yaml.load_all(result.stdout, Loader=yaml.CSafeLoader):
            if not doc:
                continue
            meta = doc["metadata"]
            key = doc["kind"], meta["name"]
            check_named_ports(self, doc)
            expected_namespace = DATABASE_V2_PEER_NAMESPACES.get(key, item.namespace) if domain == "iori" else item.namespace
            if domain == "openbao" and key in {
                ("Role", "openbao-certificate-publication-issuer-readback"),
                ("RoleBinding", "openbao-certificate-publication-issuer-readback"),
            }:
                expected_namespace = "prt-cert-manager"
            fence = managed and (values or {}).get("databaseOrder", {}).get("kindWriterFence") is True
            if domain == "iori" and key in {("Role", "iori-cnpg-writer-guard-public"),
                                              ("RoleBinding", "iori-cnpg-writer-guard-public")}:
                self.assertTrue((values or {}).get("certificateProfile") == "iori-database" or fence)
                self.assertEqual(meta.get("namespace"), "prt-cnpg")
                if key[0] == "Role":
                    self.assertEqual(doc["rules"], [{"apiGroups": [""], "resources": ["configmaps"],
                                                     "resourceNames": ["iori-cnpg-qualification-clients"], "verbs": ["get"]}])
                else:
                    self.assertEqual(doc["roleRef"], {"apiGroup": "rbac.authorization.k8s.io",
                                                     "kind": "Role", "name": key[1]})
                    actors = ["iori-controller"]
                    self.assertEqual(doc["subjects"], [{"kind": "ServiceAccount", "name": name, "namespace": "prt-iori"}
                                                       for name in actors])
            elif domain == "iori" and key[0] in {"Role", "RoleBinding"} and key[1].startswith(FIXED_SLOT_RBAC + "-"):
                self.assertEqual(meta.get("namespace"), key[1].removeprefix(FIXED_SLOT_RBAC + "-"))
            elif fence and meta.get("namespace") == "prt-cnpg" and key in {
                ("ConfigMap", "iori-cnpg-writer-fence-canary"), ("Role", "iori-cnpg-writer-fence"),
                ("RoleBinding", "iori-cnpg-writer-fence"),
            }:
                pass
            elif native and key in {
                ("ConfigMap", "iori-cnpg-qualification-runtime"),
                ("Role", "iori-cnpg-material-grants"), ("RoleBinding", "iori-cnpg-material-grants"),
                ("Role", "iori-cnpg-workload-ingress"), ("RoleBinding", "iori-cnpg-workload-ingress"),
            }:
                self.assertEqual(meta.get("namespace"), "prt-cnpg")
            elif managed and meta.get("namespace") == "prt-cnpg":
                self.assertIn(doc["kind"], {"Role", "RoleBinding"})
                self.assertRegex(meta["name"], r"^iori-(?:cnpg-qualify-[0-9a-f]{24}|managed-cnpg-qualification-(?:reader|reader-tls|activation)|cnpg-(?:native-writer|item-request))$")
            else:
                self.assertEqual(meta.get("namespace", item.namespace), expected_namespace, doc["kind"])
            if doc["kind"] == "Secret":
                self.assertTrue(doc == owner, f"{domain} rendered a Secret outside its exact public CNPG owner")
            annotations = meta.get("annotations") or {}
            self.assertEqual(annotations.get("meta.helm.sh/release-name", item.release), item.release)
            self.assertNotIn(key, resources)
            resources[key] = doc
        self.assertEqual({name for kind, name in resources if kind == "Secret"},
                         {owner["metadata"]["name"]} if owner else set())
        if domain in ("cnpg", "zot", "envoy", "observability", "kyverno", "oci-publish"):
            expected = self.inventory[item.namespace]["certificates"]
            native_audit = (values or {}).get("cnpgNativeAudit", {}).get("enabled")
            managed_actor = (values or {}).get("managedQualification", {}).get("enabled")
            if domain == "cnpg" and (native_audit or managed_actor):
                audit = yaml.safe_load((SOURCE / "deploy/platform/cnpg/files/audit-certificates.yaml").read_text())
                kind_audit = managed_actor and values["managedQualification"].get("kindAudit") is True
                if not kind_audit:
                    audit.pop("iori-cnpg-guard-lease-signing")
                if not native_audit:
                    extra = {"iori-cnpg-guard-lease-signing", "iori-cnpg-audit-reader-server", "iori-cnpg-audit-cut-signing"} if kind_audit else set()
                    audit = {role: cert for role, cert in audit.items() if role.startswith("iori-cnpg-qualification-") or role in extra}
                expected = expected | audit
            self.assertEqual({name for kind, name in resources if kind == "Certificate"},
                             {c["certificateName"] for c in expected.values()})
        for name in ("bao-certificates-verify", "iori-kind-key-projection"):
            for kind in ("Job", "ServiceAccount", "Role", "RoleBinding", "NetworkPolicy"):
                self.assertNotIn((kind, name), resources)
        removed = {"bao-cnpg-profile", "bao-kyverno-profile",
                   *(f"iori-api-oauth-{purpose}" for purpose in ("primary", "registration", "vault"))}
        self.assertFalse({name for kind, name in resources if kind == "Job"} & removed)
        if domain not in ("cert-manager", "trust-manager"):
            profile = (values or {}).get("certificateProfile") if domain in {"iori", "openbao"} else None
            if domain not in {"iori", "openbao"}:
                source = self.server.documents[trust.SOURCE]
                profile = source["metadata"]["annotations"].get("iori.pro-robotech.io/certificate-profile")
            inventory = {"full": self.full_inventory, "iori-database": self.database_inventory}.get(profile, self.inventory)
            self.assert_trust_target_writer(resources, item.namespace, inventory, cnpg_audit=profile == "iori-database")
            if domain in CERTIFICATE_VERIFY_RELEASES:
                # Only a managed native Job with an installed V3 bootstrap
                # and both issuers gets a dedicated migration approval signer.
                if (domain == "iori" and profile == "iori-database" and
                        (values or {}).get("nativeJobs", {}).get("enabled") and
                        all(path in self.server.documents for path in (
                            "/api/v1/namespaces/prt-cnpg/configmaps/iori-cnpg-migration-bootstrap-v1",
                            "/apis/cert-manager.io/v1/namespaces/prt-cnpg/issuers/bao-iori-cnpg-replication-client",
                            "/apis/cert-manager.io/v1/namespaces/prt-cnpg/issuers/bao-iori-cnpg-migration-broker-client"))):
                    inventory = deepcopy(inventory)
                    inventory[item.namespace]["certificates"]["iori-api-migration-approval"] = {
                        "certificateName": "tls-iori-api-migration-approval-signer",
                    }
                self.assert_certificate_publication(resources, item.namespace, inventory)
        jobs = {(name, doc["spec"].get("completions", 1)) for (kind, name), doc in resources.items()
                if kind == "Job" and "helm.sh/hook" not in doc["metadata"].get("annotations", {})}
        if domain in ("envoy", "iori", "kaname"):
            self.assertNotIn(("Job", "bao-agent-keys"), resources)
            self.assertNotIn(("ServiceAccount", "bao-agent-keys"), resources)
            owner = "openbao-platform-key-state"
            self.assertEqual(resources["RoleBinding", owner]["subjects"], [
                {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
            rules = resources["Role", owner]["rules"]
            self.assertEqual([rule for rule in rules if rule["verbs"] != ["get"]], [
                {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["bao-agent-keys-state"],
                 "verbs": ["get", "patch"]}])
            self.assertEqual(resources["ConfigMap", "bao-agent-keys-state"]["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
        if domain == "iori":
            self.assertFalse(any(n.startswith("iori-d5-lease-key-initializer-") for _, n in resources))
            if (values or {}).get("openBaoBindingLease", {}).get("enabled"):
                self.assertEqual(resources["RoleBinding", "openbao-platform-d5-lease-key"]["subjects"], [
                    {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
        self.assertEqual(jobs, set(), domain)
        return resources

    def assert_certificate_publication(self, resources, namespace, inventory):
        name = "bao-certificate-publication"
        source = resources["ConfigMap", name]
        self.assertIs(source["immutable"], True)
        spec = json.loads(source["data"]["certificates.json"])
        self.assertEqual(spec["version"], 1)
        actual = spec["certificates"]
        self.assertEqual(set(actual), set(inventory[namespace]["certificates"]))
        for role, entry in actual.items():
            cert = resources["Certificate", entry["name"]]["spec"]
            self.assertEqual(cert["issuerRef"]["name"], "bao-" + role)
            self.assertEqual(cert["secretName"], entry["secretName"])
            self.assertEqual(entry["name"], inventory[namespace]["certificates"][role]["certificateName"])
        rules = resources["Role", name]["rules"]
        writable = {
            "prt-kaname": {"bao-certificates-public", "kaname-server-public"},
            "prt-iori": {"iori-certificates-public"},
            "prt-oci-publish": {"application-publisher-public"},
        }[namespace]
        if namespace == "prt-iori" and spec["profile"] != "iori-base":
            writable.add("iori-d5-certificates-public")
        writes, = [rule for rule in rules if rule["verbs"] != ["get"]]
        self.assertEqual(writes["verbs"], ["get", "patch"])
        self.assertEqual(writes["resources"], ["configmaps"])
        self.assertEqual(writes["apiGroups"], [""])
        self.assertCountEqual(writes["resourceNames"], writable)
        self.assertTrue(all("secrets" not in rule["resources"] for rule in rules))
        certificates, = [rule for rule in rules if rule["resources"] == ["certificates"]]
        self.assertCountEqual(certificates["resourceNames"], [item["name"] for item in actual.values()])
        self.assertEqual(resources["RoleBinding", name]["subjects"], [
            {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])

    def assert_system_webhook_certificate(self, resources, namespace, role, name, secret, dns_names, *, algorithm="ECDSA"):
        identity = "bao-" + role
        account = resources["ServiceAccount", identity]
        self.assertEqual(account["metadata"]["namespace"], namespace)
        self.assertIs(account["automountServiceAccountToken"], False)
        issuer = resources["Issuer", identity]
        self.assertEqual(issuer["metadata"]["namespace"], namespace)
        self.assertEqual(issuer["spec"]["vault"], {
            "server": "https://openbao.prt-openbao.svc.cluster.local:8200",
            "path": f"pki-root/sign/{role}",
            "caBundle": base64.b64encode(self.pki["data"]["openbao-server.ca.crt"].encode()).decode(),
            "auth": {"kubernetes": {
                "mountPath": "/v1/auth/k8s-kind", "role": identity, "serviceAccountRef": {"name": identity},
            }},
        })
        certificate = resources["Certificate", name]
        self.assertEqual(certificate["metadata"]["namespace"], namespace)
        self.assertEqual(certificate["spec"], {
            "secretName": secret,
            "issuerRef": {"group": "cert-manager.io", "kind": "Issuer", "name": identity},
            "duration": "24h", "renewBefore": "8h",
            "privateKey": {"algorithm": algorithm, "size": 2048 if algorithm == "RSA" else 256,
                           "encoding": "PKCS8", "rotationPolicy": "Always"},
            "usages": ["digital signature", "server auth"], "dnsNames": dns_names,
        })
        rule, = resources["Role", "bao-certificates-tokenrequest"]["rules"]
        self.assertIn(identity, rule["resourceNames"])

    def assert_system_webhook_trust(self, docs, inventory, counts, *, cnpg_audit=False):
        plan = trust_bundle_plan(inventory, cnpg_audit=cnpg_audit)
        distribution = json.loads(docs["ConfigMap", "openbao-trust-plan"]["data"]["distribution.json"])
        self.assertEqual(distribution, {key: consumers for key, consumers in plan.values()})
        names = docs["ClusterRole", "openbao-trust-bundles"]["rules"][0]["resourceNames"]
        self.assertEqual(names, sorted(plan))
        self.assertEqual((len(names), sum(map(len, distribution.values()))), counts)
        self.assertEqual(distribution["root.crt"], ["prt-iori", "prt-kaname", "prt-oci-publish", "prt-openbao", "prt-zot"])
        self.assertNotIn("root.ca.crt", distribution)
        for role in SYSTEM_WEBHOOK_ROLES:
            self.assertNotIn(f"{role}.ca.crt", distribution)
            self.assertNotIn(f"trust-{role}", names)

    def assert_trust_target_writer(self, resources, namespace, inventory, *, cnpg_audit=False):
        plan = trust_bundle_plan(inventory, cnpg_audit=cnpg_audit)
        for (kind, name), doc in resources.items():
            for ref in configmap_references(doc):
                target = ref.get("name")
                if target in plan:
                    key, consumers = plan[target]
                    self.assertIn(ref.get("namespace", namespace), consumers, f"{kind}/{name} references {target}")
                    target_key = key if key == KANAME_POSTGRES_CA else "ca.crt"
                    for item in ref.get("items") or ():
                        self.assertEqual(item["key"], target_key, f"{kind}/{name} mounts {target}")
        writer = "trust-manager-targets"
        targets = sorted(bundle for bundle, (_, consumers) in plan.items() if namespace in consumers)
        if not targets:
            self.assertNotIn(("Role", writer), resources)
            self.assertNotIn(("RoleBinding", writer), resources)
            return
        self.assertEqual(resources["Role", writer]["rules"], [{
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": targets,
            "verbs": ["create", "patch", "delete"],
        }])
        self.assert_rbac_binding(resources, "RoleBinding", writer, "Role", TRUST_MANAGER_SUBJECT)

    def assert_rbac_binding(self, resources, kind, name, role_kind, subject):
        binding = resources[kind, name]
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": name})
        self.assertEqual(binding["subjects"], [subject])

    def assert_gateway_backends(self, docs, domain):
        names = ("kaname-auth-edge",) if domain == "kaname" else ("iori-api", "iori-registration-login", "iori-vault-login")
        self.assertEqual({name for kind, name in docs if kind == "HTTPRoute"}, set(names))
        self.assertFalse({name for kind, name in docs if kind == "Backend"})
        expected = {"group": "", "kind": "Service", "name": "iori-gateway", "port": 443}
        if domain == "kaname":
            expected["namespace"] = "prt-iori"
        for name in names:
            rules = docs["HTTPRoute", name]["spec"]["rules"]
            backends = [rule["backendRefs"] for rule in rules if "backendRefs" in rule]
            self.assertTrue(backends)
            self.assertEqual(backends, [[expected]] * len(backends))
            local = [rule for rule in rules if "backendRefs" not in rule]
            if domain == "kaname":
                self.assertEqual(len(local), 2)
                self.assertEqual([rule["filters"] for rule in local], [
                    [{"type": "ExtensionRef", "extensionRef": {
                        "group": "gateway.envoyproxy.io", "kind": "HTTPRouteFilter", "name": f"kaname-auth-edge-{asset}",
                    }}] for asset in ("form", "script")
                ])
            else:
                self.assertEqual(local, [])

    def test_eleven_releases_use_only_the_pinned_archives(self):
        self.assertEqual(len(PLAN), 11)
        self.assertEqual(tuple(PLAN)[:3], ("cert-manager", "trust-manager", "openbao"))
        index = (VENDOR.parent / "README.md").read_text(encoding="utf-8")
        table = index.split("| Релиз | Namespace | Родительский чарт |", 1)[1].split("\n\n", 1)[0]
        documented = [tuple(cell.strip(" `") for cell in row.split("|")[1:4])
                      for row in table.splitlines()[2:]]
        self.assertEqual(documented, [(item.release, item.namespace, item.chart) for item in PLAN.values()])
        self.assertEqual({item.namespace: (item.release,) for item in PLAN.values()}, acceptance.RELEASES)
        for domain, item in PLAN.items():
            with self.subTest(domain=domain):
                meta = yaml.safe_load((SOURCE / charts.PLATFORM / domain / "Chart.yaml").read_bytes())
                self.assertEqual(meta["name"], item.chart)
                self.assertEqual(meta["version"], charts.CHART_VERSION)
                self.assertEqual(meta.get("dependencies", []), [
                    {"name": "kaname", "version": "0.1.0", "repository": ""}
                ] if domain == "kaname" else [
                    {"name": archive.rsplit("-", 1)[0], "version": archive.rsplit("-", 1)[1][:-4], "repository": ""}
                    for archive in item.dependencies])
                for name, pin in item.dependencies.items():
                    self.assertEqual(sha256((VENDOR / name).read_bytes()).hexdigest(), pin)
        self.assertEqual({ns: len(profile["certificates"]) for ns, profile in self.inventory.items()}, {
            "prt-cnpg": 1, "prt-kyverno": 2, "prt-observability": 3, "prt-zot": 1,
            "prt-oci-publish": 3, "prt-envoy": 4, "prt-iori": 27, "prt-kaname": 10, "prt-openbao": 5,
        })
        # Publisher and managed HTTPS both pull from the same API.
        for namespace, role in (("prt-oci-publish", "application-publisher-client"),
                                ("prt-openbao", "managed-https-issuer-client")):
            cert = self.inventory[namespace]["certificates"][role]
            self.assertEqual(cert["usage"], "client auth")
            self.assertFalse(cert.get("dnsNames"))
            self.assertNotIn(role.removesuffix("-client") + "-server", self.inventory[namespace]["certificates"])

    def test_standalone_kaname_guide_matches_the_pinned_package(self):
        archive, = PLAN["kaname"].dependencies
        with tarfile.open(VENDOR / archive, "r:gz") as package:
            with package.extractfile("kaname-installation/README.md") as guide:
                self.assertEqual(guide.read(), (VENDOR.parent / "kaname/README.md.in").read_bytes())

    def test_reproducible_package_and_unmodified_vendor_bytes(self):
        first = {domain: charts.package(SOURCE, item) for domain, item in PLAN.items()}
        for domain in reversed(PLAN):
            with self.subTest(domain=domain):
                item = PLAN[domain]
                data = first[domain]
                self.assertEqual(data, charts.package(SOURCE, item))
                with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
                    for name in item.dependencies:
                        with self.assertRaisesRegex(ValueError, "digest mismatch"):
                            wrong = {**item.dependencies, name: "0" * 64}
                            charts.package(SOURCE, replace(item, dependencies=wrong))
                        # Extracted or transformed dependencies have separate content checks.
                        if domain == "kaname" or name in (charts.OPENBAO_ARCHIVE, charts.ZOT_ARCHIVE, charts.ENVOY_ARCHIVE):
                            continue
                        self.assertEqual(archive.extractfile(f"{item.chart}/charts/{name}").read(),
                                         (VENDOR / name).read_bytes())

    def test_openbao_receives_the_same_active_role_list_as_iori(self):
        key = "files/platform/iori-base.yaml"
        packaged = charts.members(SOURCE, PLAN["openbao"])[key]
        self.assertEqual(packaged, charts.members(SOURCE, PLAN["iori"])[key])
        self.assertEqual(packaged, (VENDOR / "bao-certificates/files/iori-base.yaml").read_bytes())

    def test_kaname_keeps_exact_patched_dependency_and_authority_manifests(self):
        item = PLAN["kaname"]
        name, = item.dependencies
        files = charts.members(SOURCE, item)
        prefix = "kaname-installation/"
        with tarfile.open(VENDOR / name, mode="r:gz") as archive:
            expected = {f.name.removeprefix(prefix): archive.extractfile(f).read()
                        for f in archive if f.name.startswith(prefix + "charts/kaname/")}
            self.assertEqual(files["files/kaname/PROVENANCE"], archive.extractfile(prefix + "PROVENANCE").read())
        self.assertEqual({k: v for k, v in files.items() if k.startswith("charts/")}, expected)
        self.assertEqual(yaml.safe_load(expected["charts/kaname/Chart.yaml"])["version"], "0.1.0")
        old = yaml.safe_load((VENDOR / "kind-identity/kaname-publication.yaml").read_bytes())
        self.assertEqual(files["files/authority/iori-controller.iam.yaml"],
                         old["publication"]["manifests"]["iori-controller.iam.yaml"].encode())
        for key in old["kaname"]["moduleManifests"]["configMaps"][0]["keys"]:
            self.assertEqual(files["files/authority/" + key], (SOURCE / "deploy/kaname" / key).read_bytes())
        acl = "files/authority/iori-acl-controller.iam.yaml"
        self.assertEqual(files[acl], (SOURCE / "deploy/platform/kaname" / acl).read_bytes())
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            charts.package(SOURCE, replace(item, dependencies={name: "0" * 64}))

    def test_kaname(self):
        docs = self.render("kaname", values={"kaname": {"image": IMAGE}})
        self.assertIn(("Deployment", "kaname"), docs)
        postgres = docs["Cluster", "kaname-postgres"]["spec"]["postgresql"]
        self.assertEqual([line for line in postgres["pg_ident"] if line.split()[0] == "cnpg_streaming_replica"],
                         ["cnpg_streaming_replica kaname-postgres-replication streaming_replica"])
        self.assertIn(("ConfigMap", "bao-agent-keys-state"), docs)
        self.assertIn(("ConfigMap", "kaname-authority-delivery"), docs)
        self.assert_gateway_backends(docs, "kaname")

    @unittest.skipUnless(os.environ.get("IORI_TEST_POSTGRES_BIN") and os.environ.get("IORI_TEST_KANAME_POSTGRES_BIN"),
                         "requires PostgreSQL server binaries for both Iori and Kaname")
    def test_cnpg_replica_identities_on_postgres(self):
        kaname = self.render("kaname", values={"kaname": {"image": IMAGE}})
        iori = self.render("iori", values=self.iori_inputs())
        clusters = {name: docs["Cluster", name]["spec"]
                    for name, docs in (("kaname-postgres", kaname), ("iori-postgres", iori))}
        binaries = Path(os.environ["IORI_TEST_POSTGRES_BIN"]).resolve(strict=True)
        clients = os.environ.get("PG_CLIENT_BINDIR")
        if not clients and not (binaries / "psql").is_file():
            psql = which("psql")
            self.assertIsNotNone(psql, "PostgreSQL 18 psql is required")
            clients = Path(psql).parent
        servers = {"iori-postgres": binaries,
                   "kaname-postgres": Path(os.environ["IORI_TEST_KANAME_POSTGRES_BIN"]).resolve(strict=True)}
        assert_cnpg_replication_tls(self, clusters, servers, Path(clients or binaries))

    def test_kaname_package_reconciles_the_publication_reader(self):
        docs = self.render("kaname", values={"kaname": {"image": IMAGE}})
        initdb = docs["Cluster", "kaname-postgres"]["spec"]["bootstrap"]["initdb"]
        self.assertEqual(set(initdb), {"database", "owner", "secret", "dataChecksums", "encoding",
                                      "localeCollate", "localeCType", "postInitApplicationSQL"})
        self.assertEqual(initdb["postInitApplicationSQL"], ["REVOKE CONNECT, TEMPORARY ON DATABASE kaname FROM PUBLIC"])
        self.assertNotIn(("ConfigMap", "kaname-publication-reader-bootstrap"), docs)
        reader = docs["DatabaseRole", "kaname-postgres-publication-reader"]["spec"]
        self.assertEqual(reader["name"], "kaname_publication_reader")
        self.assertEqual(reader["password"], {"mode": "setNull"})
        self.assertNotIn("inRoles", reader)
        permissions = docs["Database", "kaname-postgres-database"]["spec"]["permissions"]
        self.assertIn({"name": reader["name"], "type": "grant"}, permissions["connect"])
        self.assertIn({"name": "public", "type": "revoke"}, permissions["temporary"])
        self.assertFalse(any(entry["name"] == reader["name"] for entry in permissions["temporary"]))

    def test_acceptance_binds_the_native_kaname_receipt_to_the_live_helm_release(self):
        self.iori_inputs()
        docs = self.server.documents
        prefix = kaname_fixture.PUBLIC_PATH
        deployment, cluster = kaname_fixture.DEPLOYMENT_PATH, kaname_fixture.CLUSTER_PATH
        docs[cluster]["status"] = {"systemID": "1020304050607080", "currentPrimary": "kaname-postgres-1",
                                   "readyInstances": 1, "conditions": [{"type": "Ready", "status": "True"}]}
        originals = {key: value for key, value in docs.items() if key in (deployment, cluster) or key.startswith(prefix)}

        def read(flag, ns, action, resource, name):
            self.assertEqual((flag, ns, action), ("-n", "prt-kaname", "get"))
            key = {"deployment.apps": deployment, "clusters.postgresql.cnpg.io": cluster,
                   "configmap": prefix + name}[resource]
            self.assertEqual(name, cases[key]["metadata"]["name"])
            return cases[key]

        cases = originals
        acceptance.verify_kaname_publication(read, "registry.kind")
        for fault in ("uid", "system", "database-oid", "unsealed", "owner", "admin", "manifest", "digest",
                      "agent", "app", "extra-init", "stale", "active", "origin", "migration", "bootstrap",
                      "optional-receipt", "no-state", "optional-state", "blocked-start", "state-mount",
                      "early-receipt", "bulk-receipt"):
            with self.subTest(fault=fault):
                cases = deepcopy(originals)
                publish = cases[prefix + "kaname-publication-receipt"]
                receipt = json.loads(publish["data"]["receipt.json"])
                pod = cases[deployment]["spec"]["template"]["spec"]
                if fault == "uid":
                    cases[cluster]["metadata"]["uid"] = "df975ba6-742a-4474-bbf7-0f7b59f33e59"
                elif fault == "system":
                    cases[cluster]["status"]["systemID"] = "123456"
                elif fault == "database-oid":
                    receipt["database"]["databaseOID"] = "4"
                elif fault == "unsealed":
                    publish["immutable"] = False
                elif fault == "owner":
                    publish["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
                elif fault == "admin":
                    cases[cluster]["spec"]["enableSuperuserAccess"] = True
                elif fault == "manifest":
                    cases[prefix + "kaname-authority-delivery"]["data"]["iori.iam.yaml"] += "# changed"
                elif fault == "digest":
                    receipt["deliveryDigest"] = "sha256:" + "1" * 64
                elif fault == "agent":
                    pod["initContainers"][0]["image"] = IMAGE
                elif fault == "app":
                    pod["containers"][0]["image"] = IMAGE
                elif fault == "extra-init":
                    pod["initContainers"].append({"name": "postprocessing"})
                elif fault == "optional-receipt":
                    gate = next(v for v in pod["containers"][0]["env"] if v["name"] == "IORI_MODEL_PUBLICATION_RECEIPT")
                    gate["valueFrom"]["configMapKeyRef"]["optional"] = True
                elif fault in ("no-state", "optional-state", "blocked-start"):
                    sources = next(v["projected"]["sources"] for v in pod["volumes"] if v["name"] == "publication-state")
                    if fault == "no-state":
                        sources.pop(0)
                    elif fault == "optional-state":
                        sources[0]["configMap"]["optional"] = True
                    else:
                        sources[1]["configMap"]["optional"] = False
                elif fault == "state-mount":
                    mounts = pod["initContainers"][2]["volumeMounts"]
                    next(v for v in mounts if v["name"] == "publication-state")["subPath"] = "state.json"
                elif fault == "early-receipt":
                    gate = next(v for v in pod["containers"][0]["env"] if v["name"] == "IORI_MODEL_PUBLICATION_RECEIPT")
                    pod["initContainers"][1]["env"].append(deepcopy(gate))
                elif fault == "bulk-receipt":
                    pod["initContainers"][0]["envFrom"] = [{"configMapRef": {"name": "kaname-publication-receipt"}}]
                elif fault == "stale":
                    cases[deployment]["status"]["observedGeneration"] = 0
                elif fault == "active":
                    receipt["active"]["revision"] = 1
                elif fault == "origin":
                    receipt["origin"]["revision"] = 2
                elif fault == "migration":
                    receipt["migrationHead"] -= 1
                elif fault == "bootstrap":
                    cases[prefix + "bao-certificates-public"]["data"]["bootstrap-public.sha256"] = "5" * 64
                publish["data"]["receipt.json"] = json.dumps(receipt)
                with self.assertRaises(acceptance.AcceptanceFailure):
                    acceptance.verify_kaname_publication(read, "registry.kind")

    def test_project_grant_reads_are_exact_and_use_the_application_gateway(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                docs = self.render("kaname", values={"kaname": {"image": IMAGE},
                                                    "authEdge": {"projectGrants": {"enabled": enabled}}})
                self.assert_gateway_backends(docs, "kaname")
                rules = docs["HTTPRoute", "kaname-auth-edge"]["spec"]["rules"]
                reads = [(rule.get("name"), match) for rule in rules for match in rule["matches"]
                         if match["method"] == "GET" and any(value in match["path"]["value"]
                                                           for value in ("accessBindings", "ioriGrants"))]
                headers = [
                    {"type": "Exact", "name": "Origin", "value": "https://kaname.prt-kaname.svc.cluster.local:9096"},
                    {"type": "RegularExpression", "name": "Authorization", "value": "(?i)^bearer [A-Za-z0-9._~-]+$"},
                ]
                expected = [("project-grants", {"method": "GET", "path": {"type": "RegularExpression", "value": path},
                                                "headers": headers})
                            for path in ("^/iam/v1/accessBindings/acb[0-9a-hjkmnp-tv-z]{17}$",
                                         "^/iam/v1/projects/prj[0-9a-hjkmnp-tv-z]{17}/ioriGrants$")]
                self.assertCountEqual(reads, expected if enabled else [])
                self.assertFalse(any("ioriGrants" in match["path"]["value"] and match["method"] != "GET"
                                     for rule in rules for match in rule["matches"]))

    def test_database_registration_read_is_exact_and_uses_the_application_gateway(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                docs = self.render("kaname", values={"kaname": {"image": IMAGE},
                                                    "authEdge": {"childRegistrationEnabled": enabled}})
                self.assert_gateway_backends(docs, "kaname")
                rules = docs["HTTPRoute", "kaname-auth-edge"]["spec"]["rules"]
                matches = [(rule, match) for rule in rules for match in rule["matches"]
                           if "/iam/v1/childRegistrations/" in match["path"]["value"]]
                if not enabled:
                    self.assertEqual(matches, [])
                    continue
                (rule, match), = matches
                self.assertEqual(match, {
                    "method": "GET",
                    "path": {"type": "RegularExpression", "value": r"^/iam/v1/childRegistrations/iori/database/db-[0-9a-f]{64}$"},
                    "headers": [{"type": "RegularExpression", "name": "Authorization", "value": "(?i)^bearer [A-Za-z0-9._~-]+$"}],
                })
                self.assertIn({"type": "ResponseHeaderModifier",
                               "responseHeaderModifier": {"set": [{"name": "Cache-Control", "value": "no-store"}]}},
                              rule["filters"])

    def test_kaname_team_routes_follow_membership_and_catalog(self):
        for enabled in (False, True):
            docs = self.render("kaname", values={"kaname": {"image": IMAGE},
                                                "authEdge": {"membership": {"enabled": enabled}}})
            rules = docs["HTTPRoute", "kaname-auth-edge"]["spec"]["rules"]
            matches = [match for rule in rules for match in rule["matches"]]
            self.assertNotIn(("GET", "/iam/v1/me/memberships"),
                             [(match["method"], match["path"]["value"]) for match in matches])
            selected = [m for m in matches
                        if "/iam/v1/accounts" in m["path"]["value"] or m["path"]["value"] == "/iam/v1/memberships"]
            expected = [("POST", "/iam/v1/accounts"), ("POST", "/iam/v1/memberships"),
                        ("GET", "^/iam/v1/accounts/acc[0-9a-hjkmnp-tv-z]{17}/memberships$")]
            self.assertCountEqual([(m["method"], m["path"]["value"]) for m in selected], expected if enabled else [])
            for m in selected:
                self.assertIn("Authorization", [h["name"] for h in m["headers"]])
                if m["method"] == "POST":
                    self.assertIn({"type": "Exact", "name": "Content-Type", "value": "application/json"}, m["headers"])
            self.assert_gateway_backends(docs, "kaname")

    def test_kaname_project_creation_and_operation_routes_follow_the_profile(self):
        route = ("HTTPRoute", "kaname-auth-edge")
        projects = {"type": "Exact", "value": "/iam/v1/projects"}
        list_projects = {"method": "GET", "path": projects}
        create_project = {
            "method": "POST", "path": projects,
            "headers": [
                {"type": "Exact", "name": "Content-Type", "value": "application/json"},
                {"type": "RegularExpression", "name": "Authorization", "value": "(?i)^bearer [A-Za-z0-9._~-]+$"},
            ],
        }
        get_operation = {"method": "GET", "path": {
            "type": "RegularExpression", "value": "^/operations/iop[0-9a-hjkmnp-tv-z]{17}$",
        }}
        isolated = {
            "childRegistrationEnabled": False, "membership": {"enabled": False}, "projectGrants": {"enabled": False},
        }
        profiles = (
            ("project creation only", isolated, [list_projects, create_project, get_operation]),
            ("catalog reads only", {**isolated, "projectCreationEnabled": False}, [list_projects]),
            ("child registration", {**isolated, "projectCreationEnabled": False, "childRegistrationEnabled": True},
             [list_projects, get_operation]),
            ("all native routes disabled", {**isolated, "projectCreationEnabled": False, "catalogReadsEnabled": False}, []),
        )
        for name, edge, expected in profiles:
            with self.subTest(profile=name):
                docs = self.render("kaname", values={"kaname": {"image": IMAGE}, "authEdge": edge})
                self.assert_gateway_backends(docs, "kaname")
                matches = [match for rule in docs[route]["spec"]["rules"] for match in rule["matches"]
                           if any(path in match["path"]["value"] for path in ("/iam/v1/projects", "/operations"))]
                self.assertCountEqual(matches, expected)

        docs = self.render("kaname", values={"kaname": {"image": IMAGE}, "authEdge": {
            **isolated, "enabled": False, "catalogReadsEnabled": False, "projectCreationEnabled": False,
        }})
        self.assertNotIn(route, docs)
        self.assertFalse(any(kind == "HTTPRouteFilter" and name.startswith("kaname-auth-edge-") for kind, name in docs))

    def test_kaname_project_creation_requires_boolean_flag_and_enabled_catalog(self):
        requirements = "kaname-auth-edge.projectCreationEnabled requires the enabled Auth Edge and catalogReadsEnabled"
        for edge, error in (
            ({"projectCreationEnabled": "true"}, "kaname-auth-edge.projectCreationEnabled must be a boolean"),
            ({"enabled": False}, requirements),
            ({"catalogReadsEnabled": False}, requirements),
        ):
            with self.subTest(edge=edge):
                self.render("kaname", values={"kaname": {"image": IMAGE}, "authEdge": edge}, error=error)

    def iori_inputs(self):
        docs = self.server.documents
        installed = applications.BaoInstallTests()
        installed.server = self.server
        kaname = self.render("kaname", values={"kaname": {"image": NATIVE_KANAME_IMAGE},
                                               "adapterImage": applications.IMAGES["adapter"]})
        installed.kaname_deployment = kaname["Deployment", "kaname"]
        installed.install_public_identity()
        installed.install_kaname()
        kaname_prefix = "/api/v1/namespaces/prt-kaname/configmaps/"
        for name in ("iori-kind-identity", "iori-kind-identity-config", "kaname-server-public"):
            docs[kaname_prefix + name]["metadata"]["annotations"]["meta.helm.sh/release-name"] = "kaname"
        identity = docs[kaname_prefix + "iori-kind-identity"]["data"]
        identity["signer.kid"] = "b" * 43
        model, _, _ = kaname_fixture.native_publication_documents(kaname, identity, "3" * 64)
        docs.update(model)
        installed.public_map("prt-zot", "iori-launch-publisher", "zot", applications.carrier_record())
        installed.public_map("prt-zot", "iori-launch-publisher-config", "zot", {"carrier-digest": applications.CARRIER_DIGEST})
        installed.public_map("prt-oci-publish", "application-publisher-public", "application-publisher",
                             {"publisher-public.pem": applications.APPLICATION_SIGNER})
        docs["/api/v1/namespaces/prt-zot/services/zot"] = service("prt-zot", "zot", "10.96.0.50", 5000, "zot", "zot")
        publisher = self.render("oci-publish", values={
            "adapterImage": applications.IMAGES["adapter"],
            "source": {"registry": IMPORT_REGISTRY, "caPEM": pem("import-only CA")},
        })
        installed.public_map("prt-oci-publish", "application-publisher-config", "application-publisher",
                             publisher["ConfigMap", "application-publisher-config"]["data"])
        jwt, _ = fixture.projection_jwt_inputs(applications.INSTALLATION)
        jwt["openbao-pki.uid"] = self.pki["metadata"]["uid"]
        jwt["openbao-pki.sha256"] = self.pki["metadata"]["annotations"]["iori.pro-robotech.io/openbao-pki-sha256"]
        ca = self.pki["data"]["kaname-server.ca.crt"]
        jwt.pop("kaname-ca.crt")
        config_data = json.loads(jwt.pop("jwt-config.json"))
        config_data["jwks_ca_pem"] = ca
        config = json.dumps(config_data, sort_keys=True, separators=(",", ":"))
        jwt["kaname-ca.sha256"] = sha256(ca.encode()).hexdigest()
        jwt["jwt-config.sha256"] = sha256(config.encode()).hexdigest()
        annotations = {}
        for prefix, auth, role, policy in (
            ("", "iori-kind", jwt["jwt-role.json"], jwt["jwt-human-token-policies.json"]),
            ("workload-", "iori-workload", jwt["jwt-workload-role.json"], ""),
        ):
            revision = "sha256:" + sha256("\0".join((
                "iori-openbao-jwt-profile-input-v1", auth, config, role, policy,
            )).encode()).hexdigest()
            profile = "sha256:" + sha256("\0".join((
                "iori-openbao-profile-v1", fixture.OPENBAO, "", auth, "kaname", revision,
            )).encode()).hexdigest()
            annotations[f"iori.pro-robotech.io/{prefix}jwt-revision-digest"] = revision
            annotations[f"iori.pro-robotech.io/openbao-{prefix}profile-digest"] = profile
        installed.public_map("prt-openbao", "openbao-iori-jwt-bootstrap", "openbao", jwt, annotations)
        self.assertFalse([path for path in docs if "/namespaces/prt-iori/" in path])
        self.server.requests = []
        return {"adapterImage": applications.IMAGES["adapter"], "kindApplication": {
            "sourceRevision": fixture.REVISION,
            "images": {name: image for name, image in applications.IMAGES.items() if name != "carrier"},
            "carrierDigest": applications.CARRIER_DIGEST, "kanameImage": NATIVE_KANAME_IMAGE,
        }}

    def test_kind_control_plane_resolves_service_names_before_search_suffixes(self):
        docs = self.render("iori", values=self.iori_inputs())
        for name in ("iori-api", "iori-controller", "iori-acl-controller", "iori-proxy"):
            with self.subTest(deployment=name):
                pod = docs["Deployment", name]["spec"]["template"]["spec"]
                self.assertEqual(pod.get("dnsPolicy", "ClusterFirst"), "ClusterFirst")
                self.assertEqual(pod.get("dnsConfig"), {"options": [
                    {"name": "ndots", "value": "4"},
                    {"name": "timeout", "value": "1"},
                    {"name": "attempts", "value": "2"},
                    {"name": "use-vc"},
                ]})

    def test_iori_database_workload_is_opt_in_and_reuses_the_workload_service(self):
        values = self.iori_inputs()
        baseline = self.render("iori", values=values)
        mode = "openbao-database-workload"
        service_key = ("Service", "iori-vault-workload-route")
        guard_port = {"name": "https", "port": 443, "targetPort": "workload-guard", "protocol": "TCP"}
        self.assertEqual(baseline[service_key]["spec"]["ports"], [guard_port])
        proxy = ("Certificate", "tls-iori-proxy-server")
        api_server = ("Certificate", "tls-iori-api-server")
        # The installed WAL controller pins the proxy key even without D5.
        self.assertEqual(baseline[proxy]["spec"]["privateKey"]["rotationPolicy"], "Never")
        self.assertEqual(baseline[api_server]["spec"]["privateKey"]["rotationPolicy"], "Always")
        signer = "iori-openbao-binding-lease"
        self.assertNotIn(("Deployment", signer), baseline)
        self.assertFalse(any(role["name"] == "iori_db_order_lease"
                             for role in baseline["Cluster", "iori-postgres"]["spec"]["managed"]["roles"]))
        values["proxy"] = {"databaseWorkload": {"enabled": True, "componentId": "db-app"}}
        self.render("iori", values=values, error="requires openBaoBindingLease.enabled in the same Kind installation")
        values["openBaoBindingLease"] = {"enabled": True}
        self.render("iori", values=values, error="openBaoBindingLease requires certificateProfile=iori-database")
        values["certificateProfile"] = "iori-database"
        self.render("iori", values=values, error="unexpected public CA keys")
        public = install_pki(self.server.documents, self.database_inventory)
        self.assertEqual(set(public["data"]) - set(self.pki["data"]), {"d5-lease-client.ca.crt"})
        public["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        baseline = self.render("iori", values={key: value for key, value in values.items() if key != "proxy"})
        docs = self.render("iori", values=values)

        database_certificates = self.database_inventory["prt-iori"]["certificates"]
        self.assert_issued_certificates(docs, database_certificates)
        self.assertEqual(len(database_certificates), 45)
        fence_key = docs["Certificate", "tls-iori-cnpg-operator-fence-signer"]["spec"]["privateKey"]
        self.assertEqual(fence_key["algorithm"], "Ed25519")
        self.assertEqual(fence_key["rotationPolicy"], "Never")
        self.assertEqual(docs[proxy]["spec"]["privateKey"]["rotationPolicy"], "Never")
        self.assertEqual(docs[api_server]["spec"]["privateKey"]["rotationPolicy"], "Never")
        certificate_plan = json.loads(docs["ConfigMap", "bao-certificate-publication"]["data"]["certificates.json"])
        self.assertEqual(certificate_plan["profile"], "iori-database")
        self.assertEqual(certificate_plan["rolesSha256"], sha256("\n".join(sorted(database_certificates)).encode()).hexdigest())
        # The opt-in adds a port to the installed private Service and does
        # not introduce Kubernetes permissions or provision more workloads.
        stable_kinds = {"Service", "Deployment", "Job", "Secret", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}
        self.assertEqual({key for key in docs if key[0] in stable_kinds},
                         {key for key in baseline if key[0] in stable_kinds})
        for key in docs:
            if key[0] in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}:
                self.assertEqual(docs[key], baseline[key])
        self.assertEqual(docs[service_key]["spec"]["ports"], [guard_port, {
            "name": "db-metadata", "port": 19443, "targetPort": "db-metadata", "protocol": "TCP",
        }])
        spec = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        container, = spec["containers"]
        mounts = {mount["name"]: mount["mountPath"] for mount in container["volumeMounts"]}
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        self.assertEqual([entry for entry in container["env"] if entry["name"].startswith("IORI_PROXY_POD_")], [
            {"name": "IORI_PROXY_POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
            {"name": "IORI_PROXY_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}},
        ])
        listeners = json.loads(docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]["data"]["config.json"])["listeners"]
        self.assertNotIn("openbao-workload", {listener["mode"] for listener in listeners})
        profile, = [listener for listener in listeners if listener["mode"] == mode]
        self.assertEqual(profile["configFile"], f"{mounts[mode]}/config.json")

        def projected_config(name):
            sources = volumes[name]["projected"]["sources"]
            return json.loads(docs["ConfigMap", sources[0]["configMap"]["name"]]["data"]["config.json"])

        guard = projected_config("openbao-workload")
        config = projected_config(mode)
        self.assertEqual(config["guardConfigFile"], f'{mounts["openbao-workload"]}/config.json')
        self.assertEqual(guard["listen"]["address"], ":15443")
        self.assertEqual(config["metadataListen"]["address"], ":19443")
        mount = "iori-d5-kv"
        self.assertEqual(config["data"]["vaultPathPrefix"], mount + "/data/orders")
        def preparation(rendered):
            cfg, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in rendered.items()
                    if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
            return cfg["accountTemplate"]["owners"][0]["embeddedWorkload"]["localPlan"]["preparation"]

        self.assertNotIn("databaseBindingAuthority", preparation(baseline))
        self.assertNotIn("databaseKvMounts", preparation(baseline))
        installed = preparation(docs)
        self.assertEqual(installed["databaseKvMounts"], [mount])
        self.assertEqual(installed["databaseBindingAuthority"], installed["policyOwner"] | {
            "origin": "https://iori-vault-workload-route.prt-iori.svc.cluster.local:19443",
        })
        egress = docs["NetworkPolicy", "iori-controller"]["spec"]["egress"]
        meta, = [entry for entry in egress if entry["ports"] == [{"port": 19443, "protocol": "TCP"}]]
        to, = meta["to"]
        self.assertEqual(set(to), {"podSelector"})
        labels = to["podSelector"]["matchLabels"]
        self.assertEqual(labels["app.kubernetes.io/name"], "iori-proxy")
        self.assertEqual(labels["iori.pro-robotech.io/workload-guard"], "true")
        self.assertEqual(guard["nativeObservation"]["databaseMounts"], [mount])
        delivery = projected_config("workload-delivery")
        self.assertEqual(delivery["nativeObservation"]["databaseMounts"], [mount])
        api = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        baseline_api = json.loads(baseline["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(config["componentId"], "db-app")
        self.assertEqual(api["workloadObservations"], baseline_api["workloadObservations"] | {"databaseComponent": "db-app"})
        api_pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual(api_pod["serviceAccountName"], "iori-api")
        self.assertFalse(api_pod["automountServiceAccountToken"])
        app, infrastructure = api_pod["containers"]
        self.assertEqual(infrastructure["name"], "iori-infrastructure-controller")
        self.assertEqual(infrastructure["env"], [
            {"name": "IORI_CONTROLLER_POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
            {"name": "IORI_CONTROLLER_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}},
        ])
        self.assertIn({"name": "infrastructure-control-input", "mountPath": "/var/run/iori/control-input", "readOnly": True},
                      infrastructure["volumeMounts"])
        for container in [app, *api_pod["initContainers"]]:
            self.assertNotIn("infrastructure-control-input", {m["name"] for m in container["volumeMounts"]})
            self.assertFalse(any(env["name"].startswith("IORI_CONTROLLER_POD_") for env in container.get("env", [])))
        probes = [{"audience": f"iori://kind/iori-database-{purpose}-probe", "path": f"{purpose}-probe-token",
                   "expirationSeconds": 600} for purpose in ("data", "binding")]
        probe_audiences = {probe["audience"] for probe in probes}
        probe_paths = {probe["path"] for probe in probes}

        def probe_projections(pod):
            return [(volume["name"], token) for volume in pod["volumes"]
                    for source in volume.get("projected", {}).get("sources", [])
                    if (token := source.get("serviceAccountToken", {})).get("audience") in probe_audiences
                    or token.get("path") in probe_paths]

        self.assertEqual(probe_projections(api_pod), [("infrastructure-control-input", probe) for probe in probes])
        self.assertEqual(probe_projections(baseline["Deployment", "iori-api"]["spec"]["template"]["spec"]), [])
        self.assertEqual(probe_projections(spec), [])
        control_inputs, = [vol["projected"] for vol in api_pod["volumes"] if vol["name"] == "infrastructure-control-input"]
        self.assertEqual(control_inputs["defaultMode"], 0o440)
        for name, key, path in (("trust-openbao-root", "ca.crt", "openbao-root.crt"),
                                ("trust-openbao-server", "ca.crt", "openbao-serving-ca.crt"),
                                ("trust-d5-binding-client", "ca.crt", "openbao-data-client-ca.crt"),
                                ("iori-d5-lease-key", "ed25519", "lease-public.ed25519")):
            self.assertIn({"configMap": {"name": name, "items": [{"key": key, "path": path}]}}, control_inputs["sources"])
        self.assertNotIn("trust-d5-binding-client", json.dumps(spec["volumes"]))
        native = api["vaultProjectionAuthority"]["nativeWorkloads"]
        target_uri = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-target"
        self.assertEqual(native["runtimeCallerUri"], target_uri)
        self.assertNotIn(target_uri, (native["callerUri"], native["proofCallerUri"]))
        default_guard_secrets = applications.secret_sources(
            baseline["Deployment", "iori-proxy"]["spec"]["template"]["spec"], "openbao-workload")
        guard_secrets = applications.secret_sources(spec, "openbao-workload")
        target_secret = "tls-iori-proxy-to-database-target-client"
        self.assertNotIn(target_secret, default_guard_secrets)
        self.assertNotIn("tls-iori-proxy-to-api-client", guard_secrets)
        self.assertEqual(guard_secrets[target_secret], [
            {"key": "tls.crt", "path": "guard-to-target.crt"},
            {"key": "tls.key", "path": "guard-to-target.key"},
        ])
        self.assertEqual(api["platform"]["references"]["databases"], {"emptyCatalog": True})
        self.assertEqual({key: config[key] for key in ("modelRevision", "modelDigest")},
                         {key: api["runtime"]["registration"][key] for key in ("modelRevision", "modelDigest")})
        sources = volumes[mode]["projected"]["sources"]
        # The controller supplies the confirmed database binding. The only
        # Kubernetes API credential of the proxy belongs to TokenReview.
        for volume_name in (mode, "openbao-workload"):
            projected = volumes[volume_name]["projected"]["sources"]
            self.assertFalse(any("serviceAccountToken" in src and not src["serviceAccountToken"].get("audience")
                                 for src in projected))
            self.assertFalse(any(src.get("configMap", {}).get("name") == "kube-root-ca.crt" for src in projected))
        self.assertFalse(any("serviceAccountToken" in src for src in sources))
        self.assertTrue({"kubernetesCAFile", "kubernetesTokenFile", "bindingProbeTokenFile"}.isdisjoint(config))
        self.assertEqual([(name, s["serviceAccountToken"]) for name, volume in volumes.items()
                          for s in volume.get("projected", {}).get("sources", [])
                          if "serviceAccountToken" in s and not s["serviceAccountToken"].get("audience")],
                         [("workload-delivery", {"expirationSeconds": 600, "path": "kube-token"})])
        identities = applications.secret_sources(spec, mode)
        self.assertEqual(set(identities), {
            "tls-iori-proxy-server", "tls-iori-proxy-internal-client", "tls-iori-proxy-to-kaname-client",
            "tls-iori-proxy-to-kaname-registration-client", "tls-iori-proxy-to-database-metadata-client",
            "tls-iori-proxy-to-database-binding-lease-client", "tls-iori-proxy-to-database-data-lease-client",
        })
        self.assertEqual(set(identities) & set(default_guard_secrets), {
            "tls-iori-proxy-server", "tls-iori-proxy-internal-client", "tls-iori-proxy-to-kaname-client",
        })
        self.assertNotIn("tls-iori-database-lease-server", identities)
        self.assertNotIn("tls-iori-controller-database-provider-server", identities)
        self.assertNotIn("iori-database-workload-public", json.dumps(volumes[mode]))
        self.assertEqual(config["servingPinsDirectory"], mounts[mode])
        self.assertNotIn("providerCertificateFile", config)
        self.assertNotIn("servingCertificateFile", config["data"]["lease"])
        pin_maps = {"iori-certificates-public": ["iori-api-to-proxy-client", "iori-controller-to-proxy-client"],
                    "iori-d5-certificates-public": ["iori-proxy-to-database-metadata-client",
                                                    "iori-controller-database-provider-server", "d5-lease-server"]}
        for name, roles in pin_maps.items():
            self.assertIn(("ConfigMap", name), docs)
            projection, = [s["configMap"] for s in sources if s.get("configMap", {}).get("name") == name]
            self.assertEqual(projection["items"], [{"key": f"{role}.spki.sha256", "path": f"{role}.spki.sha256"}
                                                   for role in roles])
        callers = ["iori-api-to-proxy-client", "iori-controller-to-proxy-client", "iori-proxy-to-database-metadata-client"]
        self.assertEqual(config["metadataPeers"], [
            {"role": role, "uri": database_certificates[identity]["uris"][0],
             "spkiSha256File": f"{mounts[mode]}/{identity}.spki.sha256"}
            for role, identity in zip(("declaration", "workload-provisioner", "workload-verifier"), callers)
        ])
        for role in ("binding", "data"):
            certificate = f"tls-iori-proxy-to-database-{role}-lease-client"
            self.assertEqual(identities[certificate], [
                {"key": "tls.crt", "path": f"{role}.crt"},
                {"key": "tls.key", "path": f"{role}.key"},
            ])
        self.assertNotIn("bindingProbeTokenFile", config)
        self.assertEqual(config["data"]["servingCertificateSource"], "tls")
        self.assertNotIn("servingCertificateFile", config["data"])
        self.assertNotIn("openbao-server-chain.crt", json.dumps(volumes[mode]))
        self.assertNotIn("tls-openbao-server", json.dumps(volumes[mode]))
        self.assertTrue({"clientCAFile", "kubernetesCAFile", "kubernetesTokenFile", "probeTokenFile"}.isdisjoint(config["data"]))
        self.assertEqual(config["bindingClientCertificateFile"], f"{mounts[mode]}/binding.crt")
        self.assertEqual(config["data"]["lease"]["clientCertificateFile"], f"{mounts[mode]}/data.crt")

        def signer_material(resources):
            pod = resources["Deployment", signer]["spec"]["template"]["spec"]
            material, = [volume for volume in pod["volumes"] if volume["name"] == "material"]
            projected = material["projected"]["sources"]
            config = resources["ConfigMap", projected[0]["configMap"]["name"]]["data"]["config.json"]
            return pod, projected, json.loads(config)

        _, _, baseline_signer = signer_material(baseline)
        signer_pod, signer_sources, signer_config = signer_material(docs)
        self.assertNotIn("workloadBindingCaller", signer_config)
        self.assertEqual(signer_config, baseline_signer)
        self.assertEqual([container["name"] for container in signer_pod["initContainers"]], ["openbao-d5-key-agent"])
        self.assertFalse(signer_pod["automountServiceAccountToken"])
        signer_mount = "/var/run/iori/openbao-binding-lease"
        self.assertIn({"name": "material", "mountPath": signer_mount, "readOnly": True},
                      signer_pod["containers"][0]["volumeMounts"])
        projected_pins = []
        for role, field in (("binding", "caller"), ("data", "dataCaller")):
            client = f"iori-proxy-to-database-{role}-lease"
            pin = f"{client}-client.spki.sha256"
            projected_pins.append({"key": pin, "path": pin})
            self.assertEqual(signer_config[field], {
                "uri": f"spiffe://iori-kind.local/ns/prt-iori/sa/{client}",
                "spkiSha256File": f"{signer_mount}/{pin}",
            })
        pins, = [source["configMap"]["items"] for source in signer_sources
                 if source.get("configMap", {}).get("name") == "iori-d5-certificates-public"]
        self.assertCountEqual(pins, projected_pins)
        self.assertFalse({source["secret"]["name"] for source in signer_sources if "secret" in source}
                         & {"tls-iori-proxy-to-database-binding-lease-client", "tls-iori-proxy-to-database-data-lease-client"})
        signer_policy = docs["NetworkPolicy", signer]["spec"]
        self.assertEqual(signer_policy["egress"], baseline["NetworkPolicy", signer]["spec"]["egress"])
        guard_labels = docs[service_key]["spec"]["selector"]
        self.assertEqual(baseline["NetworkPolicy", signer]["spec"]["ingress"], [])
        self.assertEqual(signer_policy["ingress"], [{
            "from": [{"podSelector": {"matchLabels": guard_labels}}],
            "ports": [{"protocol": "TCP", "port": 8443}],
        }])
        self.assertIn({"to": [{"podSelector": docs["Deployment", signer]["spec"]["selector"]}],
                       "ports": [{"protocol": "TCP", "port": 8443}]},
                      docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"])
        wal = projected_config("postgres-wal")
        self.assertEqual(wal["allowedCallers"]["leaseSigner"], {
            "uri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-openbao-binding-lease",
            "spkiSha256File": "/var/run/iori/wal-owner/d5-signer-wal.spki.sha256",
        })
        cluster = docs["Cluster", "iori-postgres"]["spec"]
        role, = [role for role in cluster["managed"]["roles"] if role["name"] == "iori_db_order_lease"]
        self.assertEqual(role, {"name": "iori_db_order_lease", "login": True, "inherit": True, "disablePassword": True,
                                "inRoles": ["iori_openbao_lease_signer"],
                                **{key: False for key in ("superuser", "createdb", "createrole", "replication", "bypassrls")}})
        self.assertEqual([rule for rule in cluster["postgresql"]["pg_hba"] if "iori_db_order_lease" in rule],
                         [f"hostssl iori iori_db_order_lease ${{podselector:{signer}}} cert"])
        ingress = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        rule, = [rule for rule in ingress if rule["ports"] == [{"protocol": "TCP", "port": "db-metadata"}]]
        self.assertEqual({peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"] for peer in rule["from"]},
                         {"iori-api", "iori-controller", "iori-proxy"})

        original_members = charts.members
        for caller in ("callerUri", "proofCallerUri"):
            def members_with_collision(source, item, **options):
                members = original_members(source, item, **options)
                name = "files/kind/api.yaml"
                profile = yaml.safe_load(members[name])
                profile["vaultProjectionAuthority"]["nativeWorkloads"][caller] = target_uri
                members[name] = yaml.safe_dump(profile).encode()
                return members

            with self.subTest(caller=caller), patch.object(charts, "members", side_effect=members_with_collision):
                # ACL enrollment validates its exact caller before runtime reader separation.
                expected = ("Vault projection requires the enrolled ACL controller and its exact federated API audience"
                            if caller == "callerUri" else
                            "runtime readers require identities separate from existing API projection callers")
                self.render("iori", values=values, error=expected)

    def test_fixed_slot_readback_installs_only_scoped_kubernetes_access(self):
        entries = fixed_slot_readback_entries()
        base = install_fixed_slot_api_prerequisites(self)
        without_readback = self.render("iori", values=fixed_slot_api_inputs(base, {}))
        empty = self.render("iori", values=fixed_slot_api_inputs(base, {"kubernetesReadback": []}))
        self.assertEqual(empty.keys(), without_readback.keys())
        for label, docs in (("absent", without_readback), ("empty", empty)):
            with self.subTest(profile=label):
                pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
                self.assertEqual([c["name"] for c in pod["containers"]], ["iori-api"])
                self.assertNotIn("observations", {v["name"] for v in pod["volumes"]})
                self.assertFalse(any(name.startswith(FIXED_SLOT_RBAC) for _, name in docs))

        values = fixed_slot_api_inputs(base, {"kubernetesReadback": entries})
        docs = self.render("iori", values=values)
        config = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(config["platform"]["evidence"]["kubernetesReadback"], entries)
        self.assertEqual(set(docs) - {
            ("ClusterRole", FIXED_SLOT_RBAC), ("ClusterRoleBinding", FIXED_SLOT_RBAC),
            *((kind, f"{FIXED_SLOT_RBAC}-{entry['slot']['accountId']}")
              for kind in ("Role", "RoleBinding") for entry in entries),
        }, without_readback.keys())
        role = docs["ClusterRole", FIXED_SLOT_RBAC]
        self.assertEqual(role["rules"], [{
            "apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"],
            "resourceNames": [entry["slot"]["accountId"] for entry in entries],
        }])
        bindings = [("ClusterRoleBinding", FIXED_SLOT_RBAC, "ClusterRole")]
        for entry in entries:
            slot = entry["slot"]
            name = f"{FIXED_SLOT_RBAC}-{slot['accountId']}"
            bindings.append(("RoleBinding", name, "Role"))
            role = docs["Role", name]
            self.assertEqual(role["metadata"]["namespace"], slot["accountId"])
            self.assertEqual(role["rules"], [
                {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["get"],
                 "resourceNames": [slot["applicationId"]]},
                {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"],
                 "resourceNames": [slot["deploymentName"]]},
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]},
                {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["list"]},
            ])
        for kind, name, role_kind in bindings:
            binding = docs[kind, name]
            self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": name})
            self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "iori-api", "namespace": "prt-iori"}])
        duplicate = {"components": [docs["ClusterRole", FIXED_SLOT_RBAC]]}
        self.render("iori", values=values | duplicate, error="fixed-slot Kubernetes readback RBAC cannot also be configured through components")

    def test_fixed_slot_readback_requires_the_installed_cluster(self):
        entries = fixed_slot_readback_entries()
        mixed = [entries[0], fixed_slot_readback_entries("different-cluster")[1]]
        base = install_fixed_slot_api_prerequisites(self)
        self.render("iori", values=fixed_slot_api_inputs(base, {"kubernetesReadback": mixed}),
                    error="requires all slots to use a single installed Kubernetes clusterId")
        self.render("iori", values=fixed_slot_api_inputs(base, {"kubernetesReadback": entries},
                                                        runtime={"victoria": {"clusterId": "different-cluster"}}),
                    error="clusterId must match the installed cluster profiles")

    def test_fixed_slot_readback_reuses_current_kind_observation_permissions(self):
        values = self.iori_inputs()
        base = self.render("iori", values=values)
        full = fixed_slot_readback_entries("iori-kind")
        for entries in (full, full[:1]):
            with self.subTest(slots=len(entries)), kind_fixed_slot_readback(entries):
                docs = self.render("iori", values=values)
                self.assertEqual(docs.keys(), base.keys())
                self.assertEqual(docs["Deployment", "iori-api"], base["Deployment", "iori-api"])
                for kind in ("ClusterRole", "ClusterRoleBinding"):
                    key = kind, "iori-workload-fence-observations"
                    self.assertEqual(docs[key], base[key])
                config = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
                self.assertEqual(config["platform"]["evidence"]["kubernetesReadback"], entries)
        with kind_fixed_slot_readback(fixed_slot_readback_entries("different-cluster")):
            self.render("iori", values=values, error="requires clusterId iori-kind with workload observations")

    def test_iori(self):
        docs = self.render("iori", values=self.iori_inputs())
        self.assertIn(IMPORT_CONFIG, self.server.requests)
        api_config = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(api_config["runtime"]["imagePipeline"]["registry"], IMPORT_REGISTRY)
        runtime = api_config["runtime"]
        self.assertFalse({"applicationMetrics", "ingressLogs", "workloadLogs", "workloadUsage"} & set(runtime))
        self.assertNotIn("iori-observability-query", json.dumps(api_config))
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in docs.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        expected_uid = self.server.documents["/api/v1/namespaces/prt-observability/configmaps/iori-observation-registry"]["metadata"]["uid"]
        self.assertEqual(controller["accountTemplate"]["installationWorkload"]["nativeAdmission"]["managedHTTPS"]["observationRegistry"],
                         {"configMapUid": expected_uid, "releaseName": "iori"})
        projection = "iori-metrics-registry"
        store = docs["ConfigMap", projection]
        self.assertEqual(store["metadata"].get("annotations"), {"helm.sh/resource-policy": "keep"})
        self.assertEqual(set(store["data"]), {"registry.json"})
        self.assertEqual(json.loads(store["data"]["registry.json"]), {"version": 1, "tenants": {}, "routes": {}, "revoked": {}})
        self.assertNotIn("immutable", store)
        writer = projection + "-writer"
        self.assertEqual(docs["Role", writer]["rules"], [{
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": [projection], "verbs": ["get", "update"]}])
        self.assertEqual(docs["RoleBinding", writer]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"}])
        self.assertEqual(docs["RoleBinding", writer]["roleRef"], {
            "kind": "Role", "name": writer, "apiGroup": "rbac.authorization.k8s.io"})
        projection_path = "/etc/iori/observations"
        readers = []
        for (kind, name), resource in docs.items():
            if kind not in {"Deployment", "StatefulSet", "DaemonSet", "Job", "Pod"}:
                continue
            spec = resource["spec"] if kind == "Pod" else resource["spec"]["template"]["spec"]
            sources = {volume["name"]: volume.get("configMap", {}) for volume in spec.get("volumes", [])}
            for lane in ("containers", "initContainers", "ephemeralContainers"):
                for container in spec.get(lane, []):
                    for mount in container.get("volumeMounts", []):
                        source = sources.get(mount["name"], {})
                        if mount["mountPath"] != projection_path and source.get("name") != projection:
                            continue
                        readers.append((kind, name, lane, container["name"]))
                        self.assertEqual(mount, {"name": mount["name"], "mountPath": projection_path, "readOnly": True})
                        self.assertEqual(source["name"], projection)
                        self.assertEqual(source["items"], [{"key": "registry.json", "path": "registry.json"}])
                        self.assertFalse(source.get("optional", False))
                        self.assertFalse(source.get("defaultMode", 0o644) & 0o222)
        self.assertCountEqual(readers, [
            ("StatefulSet", "iori-gateway", "containers", "iori-gateway"),
            ("Deployment", "iori-proxy", "containers", "iori-proxy"),
        ])
        self.assertEqual(runtime["victoria"], {"clusterId": "iori-kind", "configMapUid": expected_uid,
                                               "caFile": "/var/run/iori/api/backend-servers-ca.crt"})
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-api")
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["securityContext"]["runAsUser"], 65532)
        api, control = pod["containers"]
        self.assertEqual(api["name"], "iori-api")
        self.assertEqual(control["name"], "iori-infrastructure-controller")
        self.assertEqual(control["image"], api["image"])
        self.assertEqual(control["args"], ["infrastructure-controller", "--config", "/var/run/iori/control-input/config.json"])
        self.assertEqual(control["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        self.assertEqual(control["volumeMounts"], [
            {"name": "infrastructure-control", "mountPath": "/run/iori/control", "readOnly": True},
            {"name": "infrastructure-control-input", "mountPath": "/var/run/iori/control-input", "readOnly": True},
            {"name": "vault-projection-proof", "mountPath": "/run/iori/vault-projection-proof", "readOnly": True},
            {"name": "openbao-readback", "mountPath": "/run/iori/openbao-readback", "readOnly": True},
            {"name": "observations", "mountPath": "/var/run/iori/observations", "readOnly": True},
        ])
        self.assertIn({"name": "infrastructure-control", "mountPath": "/run/iori/control"}, api["volumeMounts"])
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes["infrastructure-control"]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
        self.assertEqual(volumes["infrastructure-control-input"]["projected"], {
            "defaultMode": 0o440,
            "sources": [{"configMap": {"name": "iori-api-config", "items": [{"key": "config.json", "path": "config.json"}]}}],
        })
        self.assertEqual(volumes["observations"]["projected"]["sources"], [
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "kube-ca.crt"}]}},
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}}])
        self.assertEqual([c["name"] for c in [*pod["initContainers"], *pod["containers"]]
                          if any(m["name"] == "infrastructure-control" for m in c.get("volumeMounts", []))],
                         ["iori-api", "iori-infrastructure-controller"])
        for container in [*pod["initContainers"], *pod["containers"]]:
            with self.subTest(container=container["name"]):
                tokens = [source["serviceAccountToken"] for mount in container["volumeMounts"]
                          for source in volumes[mount["name"]].get("projected", {}).get("sources", [])
                          if "serviceAccountToken" in source]
                expected = {"openbao-agent": [{"audience": "iori://kind/iori-reader",
                                               "expirationSeconds": 600, "path": "token"}],
                            "iori-infrastructure-controller": [
                                *({"audience": f"vault://prt-iori/iori-projection-proof-{purpose}",
                                   "expirationSeconds": 600, "path": f"{purpose}.jwt"}
                                  for purpose in ("metadata", "profile")),
                                {"expirationSeconds": 600, "path": "token"},
                            ]}
                self.assertEqual(tokens, expected.get(container["name"], []))
        self.assertNotIn(base64.b64encode(b"import-only CA").decode(), json.dumps(list(docs.values())))
        image_policy = docs["ImageValidatingPolicy", "iori-base-signed-images"]["spec"]
        self.assertIn(applications.CARRIER, image_policy["validations"][-1]["expression"])
        profile = self.inventory["prt-iori"]["certificates"]
        self.assertEqual(len(profile), 27)
        database = self.database_inventory["prt-iori"]["certificates"]
        full = self.full_inventory["prt-iori"]["certificates"]
        self.assertLess(profile.keys(), database.keys())
        # The Kind writer fence belongs only to the managed database profile.
        self.assertEqual(database.keys() - full.keys(), {"iori-cnpg-operator-fence-signing"})
        self.assertEqual((database.keys() & full.keys()) - profile.keys(), {
            "d5-lease-server", "d5-reference-kaname", "d5-signer-wal", "iori-controller-cnpg-audit-reader-client",
            "iori-controller-database-provider-server", "iori-controller-openbao-audit-client",
            "iori-postgres-db-order-lease", "iori-postgres-db-order-qualification",
            "iori-postgres-db-order-lease-manager", "iori-postgres-db-order-reader",
            "iori-postgres-db-order-qualification-directory", "iori-postgres-db-order-proxy-qualification",
            "iori-proxy-to-database-binding-lease-client", "iori-proxy-to-database-data-lease-client",
            "iori-proxy-to-database-metadata-client", "iori-proxy-to-database-target-client",
            "iori-proxy-to-kaname-registration-client",
        })
        self.assertEqual(full.keys() - database.keys(), {
            "controller-owner-control", "controller-plan-owner",
            "iori-postgres-db-order-proxy-qualification-directory",
            "iori-postgres-vault-projection-proof",
        })
        self.assert_issued_certificates(docs, profile)
        self.assertIn(("StatefulSet", "iori-gateway"), docs)
        for name, prefix in (("iori-gateway", "IORI_GATEWAY_"), ("iori-admin", "IORI_ADMIN_")):
            pod = docs["StatefulSet", name]["spec"]["template"]["spec"]
            container = next(item for item in pod["containers"] if item["name"] == name)
            env = {item["name"]: item.get("value") for item in container["env"]}
            self.assertEqual(env[prefix + "READER_ID"], "svadb6b252c4ed0dc58f")
            self.assertEqual(env[prefix + "CONTROLLER_ID"],
                             api_config["platform"]["placement"]["initialWorkload"]["controllerId"])
            self.assertNotEqual(env[prefix + "READER_ID"], env[prefix + "CONTROLLER_ID"])
        self.assert_gateway_backends(docs, "iori")
        policy = docs["BackendTLSPolicy", "iori-gateway"]["spec"]
        self.assertEqual(policy["targetRefs"], [{"group": "", "kind": "Service", "name": "iori-gateway", "sectionName": "public"}])
        self.assertEqual(policy["validation"]["hostname"], "iori-gateway.prt-iori.svc.cluster.local")
        self.assertNotIn(("BackendTLSPolicy", "iori-api"), docs)
        self.assertEqual(docs["ReferenceGrant", "kaname-to-iori-gateway"]["spec"], {
            "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "prt-kaname"}],
            "to": [{"group": "", "kind": "Service", "name": "iori-gateway"}],
        })
        self.assertEqual([name for kind, name in docs if kind == "Cluster"], ["iori-postgres"])
        self.assertEqual([name for kind, name in docs if kind == "WALAdmission"], ["iori-mvp"])
        cluster = docs["Cluster", "iori-postgres"]["spec"]
        self.assertEqual(cluster["instances"], 2)
        expected_refs = [
            ("iori-db-order-bootstrap", "application.sql"),
            ("iori-wal-observation-sql", "observation.sql"),
            ("iori-wal-genesis-sql", "genesis.sql"),
            ("iori-vault-route-ledger-init", "attempts.sql"),
            ("iori-vault-projection-ledger-init", "journal.sql"),
            ("iori-workload-fence-init", "contract.sql"),
            ("iori-workload-plan-init", "contract.sql"),
            ("iori-workload-readback-init", "contract.sql"),
        ]
        self.assertEqual(cluster["bootstrap"]["initdb"]["postInitApplicationSQLRefs"], {
            "configMapRefs": [{"name": name, "key": key} for name, key in expected_refs],
        })
        for name, key in expected_refs:
            with self.subTest(bootstrap=name):
                cm = docs.get(("ConfigMap", name))
                self.assertIsNotNone(cm, f"CNPG bootstrap cannot mount {name}/{key}")
                self.assertIs(cm["immutable"], True)
                self.assertTrue(cm["data"][key].strip())
                self.assertNotIn("helm.sh/hook", cm["metadata"].get("annotations", {}))
        self.assertFalse(any(role["name"].startswith("iori_job_") for role in cluster["managed"]["roles"]))
        self.assert_database_order_genesis(docs)
        self.assertEqual(cluster["postgresql"]["synchronous"], {
            "method": "first", "number": 1, "dataDurability": "required", "maxStandbyNamesFromCluster": 1})
        self.assertEqual(docs["WALAdmission", "iori-mvp"]["spec"], {
            "version": 1, "installationId": "iori-mvp", "profile": "kind-single-node",
            "generation": "0", "active": False})
        self.assertEqual(docs["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"], [])
        api = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual([init["name"] for init in api["initContainers"]],
                         ["openbao-agent", "iori-migrate"])
        self.assertNotIn("restartPolicy", api["initContainers"][-1])
        self.assertEqual(api["initContainers"][-1]["args"], [
            "migrate", "--dsn-file", "/var/run/iori/migrate/dsn", "--ca-file", "/var/run/iori/migrate/ca.crt"])
        self.assertEqual(api["initContainers"][-1]["volumeMounts"], [
            {"name": "migration-material", "mountPath": "/var/run/iori/migrate", "readOnly": True}])
        self.assertNotIn("--authorize-clients", api["initContainers"][-1]["args"])
        controller = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        proxy = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(controller["containers"][0]["args"].count("--wal-controller"), 1)
        self.assertNotIn("--wal-controller", proxy["containers"][0]["args"])
        protected = {"genesis-material", "database-clients"}
        self.assertTrue(protected <= {m["name"] for m in controller["containers"][0]["volumeMounts"] if m.get("readOnly")})
        self.assertTrue(protected.isdisjoint({v["name"] for v in proxy["volumes"]}))
        self.assertTrue(protected.isdisjoint({v["name"] for v in api["volumes"]}))
        for spec in (api, controller, proxy):
            self.assertFalse(spec.get("automountServiceAccountToken", True))
            for init in spec.get("initContainers", []):
                self.assertFalse(set(init.get("args", [])) & {"genesis", "database-clients", "--wal-controller", "--wal-clients", "--open"})
                self.assertNotIn("genesis-material", {m["name"] for m in init.get("volumeMounts", [])})
        for binding in ("iori-postgres-clients-opener", "iori-wal-admission-publisher", "iori-wal-genesis-intake",
                        "iori-wal-owner"):
            self.assertEqual(docs["RoleBinding", binding]["subjects"],
                             [{"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"}])
        for guard in ("iori-kind-database-clients", "iori-kind-wal-genesis", "iori-kind-wal-genesis-intake"):
            matches = docs["ValidatingAdmissionPolicy", guard]["spec"]["matchConditions"]
            self.assertIn("request.userInfo.username == 'system:serviceaccount:prt-iori:iori-controller'",
                          [m["expression"] for m in matches])
        for kind in ("Role", "RoleBinding"):
            self.assertNotIn((kind, "iori-postgres-clients-reader"), docs)
        self.assertEqual(docs["ClusterRoleBinding", "iori-wal-owner"]["subjects"],
                         [{"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"}])
        for kind in ("Role", "RoleBinding"):
            self.assertNotIn((kind, "iori-wal-admission-reader"), docs)
        genesis, = [json.loads(cm["data"]["config.json"]) for (kind, name), cm in docs.items()
                    if kind == "ConfigMap" and name.startswith("iori-wal-genesis-config-")]
        managed_hook, = [hook for (kind, _), resource in docs.items() if kind == "ValidatingWebhookConfiguration"
                         for hook in resource["webhooks"] if hook["name"] == "managed-https-create.iori.pro-robotech.io"]
        acceptance.verify_managed_https_admission_route(managed_hook)
        transitions = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]["validations"]
        self.assertIn("!params.spec.active && params.metadata.generation == 3", transitions[0]["expression"])
        self.assertIn("!has(object.spec.ingress) || size(object.spec.ingress) == 0", transitions[1]["expression"])
        self.assertTrue(all(v["expression"].startswith("!params.spec.active ||") for v in transitions[2:]))
        self.assertTrue(genesis["assignmentController"])
        self.assertNotIn("waitForController", json.dumps([v.get("data", {}) for (k, _), v in docs.items() if k == "ConfigMap"]))
        self.assertEqual(genesis["ownerWorkload"], "iori-proxy")
        self.assertEqual(api["initContainers"][-1]["args"][0], "migrate")
        self.assertEqual(api["initContainers"][-1]["image"], api["containers"][0]["image"])
        self.assertFalse(any("migrat" in name for kind, name in docs if kind == "Job"))
        self.assertIn(("ConfigMap", "bao-agent-keys-state"), docs)
        for name in ("iori-api", "iori-controller", "iori-proxy"):
            pod = docs["Deployment", name]["spec"]["template"]["spec"]
            pins, = [v["configMap"] for v in pod["volumes"] if v["name"] == "iori-public-pins"]
            self.assertEqual(pins["name"], "iori-certificates-public")
            self.assertFalse(pins["optional"])
            keys = ("iori-api-to-proxy-client.spki.sha256", "iori-controller-to-proxy-client.spki.sha256",
                    "iori-proxy-internal-client.spki.sha256", "api-route-proof.ed25519",
                    "vault-projection-proof-signing.ed25519", "delivery-proof.ed25519", "workload-owner.ed25519")
            self.assertCountEqual(pins["items"], [{"key": key, "path": key} for key in keys])
            self.assertIn({"name": "iori-public-pins", "mountPath": "/var/run/iori/public-pins", "readOnly": True},
                          pod["containers"][0]["volumeMounts"])

        kaname_ca = self.pki["data"]["kaname-server.ca.crt"]
        for mode, deployment, volume_name, container in (
            ("proof", "iori-api", "vault-projection-proof", "iori-infrastructure-controller"),
            ("reconcile", "iori-acl-controller", "material", "iori-vault-projection-owner"),
        ):
            with self.subTest(projection=mode):
                pod = docs["Deployment", deployment]["spec"]["template"]["spec"]
                volume, = [volume for volume in pod["volumes"] if volume["name"] == volume_name]
                mount = f"/run/iori/vault-projection-{mode}"
                consumers = [c["name"] for c in [*pod["containers"], *pod.get("initContainers", [])]
                             if {"name": volume_name, "mountPath": mount, "readOnly": True} in c.get("volumeMounts", [])]
                self.assertEqual(consumers, [container])
                material, *sources = volume["projected"]["sources"]
                kaname_trust, = [source["configMap"] for source in sources
                                 if source.get("configMap", {}).get("name") == "trust-kaname-server"]
                paths = ["kaname-jwks-ca.crt"]
                if mode == "reconcile":
                    paths.append("kaname-ca.crt")
                self.assertCountEqual(kaname_trust["items"], [{"key": "ca.crt", "path": path} for path in paths])
                data = docs["ConfigMap", material["configMap"]["name"]]["data"]
                self.assertTrue(set(paths).isdisjoint(data))
                config = json.loads(data["config.json"])
                if mode == "reconcile":
                    federation = config["acl"]["federatedCredential"]
                    for field in ("issuance", "jwks"):
                        self.assertEqual(federation[field]["caFile"], f"{mount}/kaname-ca.crt")
                jwt = config["vault"]["openBao"]
                self.assertNotIn("jwksCaPem", jwt)
                self.assertEqual(jwt["jwksCaFile"], f"{mount}/kaname-jwks-ca.crt")
                self.assertEqual(jwt["jwksCaSha256"], sha256(kaname_ca.encode()).hexdigest())

    def test_iori_database_order_registry_uses_live_cnpg_namespace(self):
        values = self.iori_inputs()
        override = {"accountTemplate": {"installationWorkload": {"databaseOrderRegistry": {
            "infraNamespaceUid": "8b03c70c-2b04-4610-925a-5be3818e4cd6",
        }}}}
        values["assignmentController"] = {"materialFiles": {"config.json": json.dumps(override)}}
        self.assert_database_order_genesis(self.render("iori", values=values))
        self.assertIn(CNPG_NAMESPACE_PATH, self.server.requests)

        docs = self.server.documents
        namespace = docs.pop(CNPG_NAMESPACE_PATH)
        metadata = namespace["metadata"]
        self.render("iori", values=values, error="live Active Namespace prt-cnpg")
        for change in (
            {"kind": "ConfigMap"},
            {"apiVersion": "v2"},
            {"metadata": metadata | {"name": "another-namespace"}},
            {"metadata": metadata | {"uid": CNPG_NAMESPACE_UID.upper()}},
            {"metadata": metadata | {"uid": "invalid-uid"}},
            {"metadata": metadata | {"deletionTimestamp": "2026-12-19T01:00:00Z"}},
            {"status": {"phase": "Terminating"}},
        ):
            with self.subTest(change=change):
                docs[CNPG_NAMESPACE_PATH] = namespace | change
                self.render("iori", values=values, error="Namespace prt-cnpg")

    def render_database_qualification(self, values, *, error=None):
        public = install_pki(self.server.documents, self.database_inventory)
        public["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        return self.render("iori", error=error, values=values | {
            "certificateProfile": "iori-database", "openBaoBindingLease": {"enabled": True},
        })

    def test_cnpg_native_audit_pod_separates_event_receipt_and_capture(self):
        values = {"cnpgNativeAudit": {
            "enabled": True, "controlPlaneNode": "iori-control-plane", "apiserverCIDR": "172.18.0.2/32",
            "lifecycleCIDR": "172.18.0.1/32", "qualificationGuardName": "iori-cnpg-qualify-" + "a" * 24,
            "liveWebhookConfiguration": "iori-controller-native-create",
            "orderPlan": {
                "postgresImage": REGISTRY + "/postgresql:18.6-system-trixie@sha256:" + "e" * 64,
                "storageClass": "standard", "storageGiB": 1, "cpuRequestMilli": 50, "cpuLimitMilli": 300,
                "memoryRequestMiB": 64, "memoryLimitMiB": 256,
            },
        }}
        name = "iori-cnpg-qualification-capture"
        self.assertNotIn(("Deployment", name), self.render("cnpg"))
        self.render("cnpg", values=values, error="requires the installed iori-database OpenBao certificate profile")
        public = install_pki(self.server.documents, self.database_inventory)
        public["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        docs = self.render("cnpg", values=values)
        deployment = docs["Deployment", name]["spec"]
        self.assertEqual(deployment["strategy"], {"type": "Recreate"})
        self.assertEqual(deployment["replicas"], 1)
        pod = deployment["template"]["spec"]
        container, = pod["containers"]
        self.assertEqual(container["args"], ["cnpg-audit-cut", "--config", "/var/run/iori/cnpg-native-audit/config/authority.json"])
        self.assertEqual(container["readinessProbe"]["httpGet"], {"path": "/readyz", "port": "ops"})
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("hostNetwork", pod)
        self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                         "capabilities": {"drop": ["ALL"]}})
        mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
        self.assertTrue(all(mount["readOnly"] for mount in mounts.values()))
        self.assertEqual(mounts["audit-events"]["mountPath"], "/var/log/iori-cnpg-audit/private")
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["audit-events"]["hostPath"], {"path": mounts["audit-events"]["mountPath"], "type": "Directory"})
        secrets = {source["secret"]["name"] for source in volumes["tls"]["projected"]["sources"] if "secret" in source}
        self.assertNotIn("tls-iori-cnpg-audit-events-client", secrets)
        self.assertNotIn("tls-iori-cnpg-audit-lifecycle-client", secrets)
        for source in volumes["qualification"]["projected"]["sources"]:
            spec, = source.values()
            self.assertEqual(spec.get("optional", False), spec["name"] != "iori-cnpg-qualification-sql")
        service = docs["Service", name]["spec"]
        self.assertEqual(service["clusterIP"], "10.96.0.49")
        self.assertEqual({port["port"] for port in service["ports"]}, {18447, 18448, 18449})
        ingress = docs["NetworkPolicy", name]["spec"]["ingress"]
        self.assertEqual([rule["from"] for rule in ingress[1:]], [
            [{"ipBlock": {"cidr": values["cnpgNativeAudit"][lane]}}] for lane in ("lifecycleCIDR", "apiserverCIDR")
        ])
        for role in ("Role", "ClusterRole"):
            rules = docs[role, "iori-cnpg-qualification-profile-reader"]["rules"]
            self.assertTrue(all(rule.get("resourceNames") and rule["verbs"] == ["get"] for rule in rules))
        profile = docs["ConfigMap", "iori-cnpg-qualification-profile"]
        self.assertTrue(profile["immutable"])
        self.assertEqual(set(profile["data"]), {"installation-profile.json"})
        settings = json.loads(profile["data"]["installation-profile.json"])
        self.assertEqual(settings, {
            "OperatorImage": docs["Deployment", "cnpg"]["spec"]["template"]["spec"]["containers"][0]["image"],
            "PostgresImage": values["cnpgNativeAudit"]["orderPlan"]["postgresImage"], "StorageClass": "standard", "StorageGiB": 1,
            "CPURequestMilli": 50, "CPULimitMilli": 300, "MemoryRequestMiB": 64, "MemoryLimitMiB": 256,
        })
        self.assertFalse(any(kind == "Job" for kind, _ in docs))
        for cert in ("iori-cnpg-audit-events-client", "iori-cnpg-audit-lifecycle-client", "iori-cnpg-qualification-wal-client"):
            spec = docs["Certificate", "tls-" + cert]["spec"]
            self.assertEqual(spec["secretName"], "tls-" + cert)
            self.assertEqual(spec["privateKey"]["rotationPolicy"], "Never")

        fixture_dir = SOURCE / "deploy/database-qualification/kind-audit-webhook"
        patch = yaml.safe_load((fixture_dir / "apiserver.yaml").read_text())["apiServer"]
        flags = {item["name"]: item["value"] for item in patch["extraArgs"]}
        for backend in ("log", "webhook"):
            self.assertEqual(flags[f"audit-{backend}-mode"], "blocking-strict")
            self.assertEqual(flags[f"audit-{backend}-truncate-enabled"], "false")
        kubeconfig = yaml.safe_load((fixture_dir / "kubeconfig.yaml").read_text())
        cluster, = [data["cluster"] for data in kubeconfig["clusters"]]
        self.assertEqual(cluster["server"], "https://10.96.0.49:18449/internal/iori/v1/cnpg-native-audit-events")
        self.assertEqual(cluster["tls-server-name"], name + ".prt-cnpg.svc.cluster.local")
        self.assertNotIn("insecure-skip-tls-verify", cluster)

    def test_iori_cnpg_capture_joins_the_published_database_policy_and_wal(self):
        values = self.iori_inputs()
        baseline = self.render_database_qualification(values)
        pin = "7" * 64
        values.setdefault("databaseOrder", {})["qualificationCapture"] = {"walClientSpkiSha256": pin}
        docs = self.render_database_qualification(values)
        peer = {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-cnpg"}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-cnpg-qualification-capture",
                                            "app.kubernetes.io/instance": "cnpg"}},
        }
        sql_policy = "NetworkPolicy", "iori-postgres-clients"
        self.assertEqual(docs[sql_policy]["spec"], baseline[sql_policy]["spec"])
        self.assertEqual(docs[sql_policy]["spec"]["ingress"], [])
        cm = json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])
        self.assertTrue(cm["qualificationCapture"])
        self.assertNotIn("migrationIssuer", cm)
        admission = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]["validations"][-1]["expression"]
        for selector, setting in peer.items():
            self.assertIn(f"{selector}.matchLabels == {json.dumps(setting['matchLabels'], sort_keys=True, separators=(',', ':'))}", admission)
        policy = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        wal_port = next(rule for rule in policy if rule["ports"] == [{"protocol": "TCP", "port": "postgres-wal"}])
        self.assertIn(peer, wal_port["from"])
        wal, = [config for (kind, _), data in docs.items() if kind == "ConfigMap"
                for body in (data.get("data", {}).get("config.json", "{}"),)
                for config in (json.loads(body),) if config.get("allowedCallers", {}).get("qualificationCapture")]
        self.assertEqual(wal["allowedCallers"]["qualificationCapture"], {
            "uri": "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-wal", "spkiSha256": pin,
        })
        postgres = docs["Cluster", "iori-postgres"]["spec"]["postgresql"]
        self.assertIn("hostssl iori +iori_db_order_qualification 10.244.0.0/16 cert map=iori_q_capture", postgres["pg_hba"])
        self.assertIn("iori_q_capture_directory iori_database_qualification_capture_directory iori_db_order_scope_directory", postgres["pg_ident"])

    def render_managed_cnpg(self):
        public = install_pki(self.server.documents, self.database_inventory)
        public["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        return self.render("cnpg", values={"managedQualification": {"enabled": True, "orderPlan": {
            "postgresImage": REGISTRY + "/postgresql:18.6-system-trixie@sha256:" + "e" * 64,
            "storageClass": "standard", "storageGiB": 1, "cpuRequestMilli": 50, "cpuLimitMilli": 300,
            "memoryRequestMiB": 64, "memoryLimitMiB": 256,
        }}})

    def test_managed_cnpg_qualification_enrolls_live_uids_with_access_closed(self):
        values = self.iori_inputs()
        cnpg = self.render_managed_cnpg()
        actor_name = "iori-cnpg-qualification-capture"
        self.assertNotIn(("Deployment", actor_name), cnpg)
        clients = "iori-cnpg-qualification-clients"
        self.assertFalse(cnpg["ConfigMap", clients].get("data"))
        self.assertEqual(cnpg["Role", clients]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [clients], "verbs": ["get", "patch"]}])
        self.assertEqual(cnpg["RoleBinding", clients]["subjects"], [
            {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
        actor_uid = "13651b25-4f9a-4735-bfd2-c5bd0e12e561"
        profile_uid = "13651b25-4f9a-4735-bfd2-c5bd0e12e563"
        profile_name = "iori-cnpg-qualification-profile"
        base = "/api/v1/namespaces/prt-cnpg/"
        documents = self.server.documents
        documents[CNPG_NAMESPACE_PATH]["metadata"]["labels"] = {"kubernetes.io/metadata.name": "prt-cnpg"}
        for kind, resource, name, uid in (
            ("ServiceAccount", "serviceaccounts", actor_name, actor_uid),
            ("ConfigMap", "configmaps", profile_name, profile_uid),
        ):
            item = cnpg[kind, name]
            item["metadata"].update(uid=uid, resourceVersion="71")
            documents[base + resource + "/" + name] = item
        self.assertFalse(cnpg["ServiceAccount", actor_name]["automountServiceAccountToken"])
        self.assertTrue(cnpg["ConfigMap", profile_name]["immutable"])
        values.setdefault("databaseOrder", {})["managedQualification"] = True
        docs = self.render_database_qualification(values)
        guard = "iori-cnpg-qualify-" + sha256(f"{CNPG_NAMESPACE_UID}/{actor_uid}".encode()).hexdigest()[:24]
        policy = docs["ValidatingAdmissionPolicy", guard]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertEqual(policy["auditAnnotations"], [{"key": "dry-run-qualified-v1", "valueExpression": "request.userInfo.uid"}])
        self.assertIn("request.dryRun == true", policy["validations"][0]["expression"])
        self.assertIn("request.options.fieldManager", policy["validations"][0]["messageExpression"])
        self.assertIn(actor_uid, policy["validations"][1]["expression"])
        self.assertIn(CNPG_NAMESPACE_UID, policy["validations"][1]["expression"])
        self.assertIn("request.options.dryRun == ['All']", policy["validations"][1]["expression"])
        binding = docs["RoleBinding", guard]
        self.assertEqual(binding["subjects"], [])
        self.assertEqual(binding["roleRef"]["name"], guard)
        self.assertEqual(binding["metadata"]["annotations"]["iori.pro-robotech.io/qualification-activation"], "")
        self.assertEqual(docs["Role", "iori-managed-cnpg-qualification-activation"]["rules"], [{
            "apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "resourceNames": [guard], "verbs": ["patch"],
        }])
        webhook, = docs["ValidatingWebhookConfiguration", "iori-controller-cnpg-create"]["webhooks"]
        condition, = webhook["matchConditions"]
        self.assertEqual(condition["name"], guard.removeprefix("iori-cnpg-"))
        self.assertIn(actor_uid, condition["expression"])
        self.assertTrue(condition["expression"].startswith("!((request.operation") or condition["expression"].startswith("!(request.operation"))
        fence_name = "iori-cnpg-writer-fence"
        self.assertNotIn(("ValidatingAdmissionPolicy", fence_name), docs)
        values["databaseOrder"]["kindWriterFence"] = True
        self.render_database_qualification(values, error="requires the installed CNPG operator service account")
        operator = deepcopy(cnpg["ServiceAccount", "cnpg"])
        operator["metadata"].update(uid="d6350823-2e73-49cc-a82b-f2dc2bac5026", namespace="prt-cnpg", resourceVersion="72",
                                    annotations={"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"})
        documents[base + "serviceaccounts/cnpg"] = operator
        fenced = self.render_database_qualification(values)
        policy = fenced["ValidatingAdmissionPolicy", fence_name]["spec"]
        self.assertEqual(policy, json.loads((SOURCE / "deploy/iori/files/kind/cnpg-writer-fence-policy.json").read_text()))
        self.assertIn("system:serviceaccount:prt-cert-manager:cert-manager-cainjector", policy["validations"][1]["expression"])
        self.assertEqual(fenced["ValidatingAdmissionPolicyBinding", fence_name]["spec"],
                         {"policyName": fence_name, "validationActions": ["Audit", "Deny"]})
        self.assertTrue(fenced["ConfigMap", fence_name + "-canary"]["immutable"])
        self.assertEqual(fenced["Role", fence_name]["rules"][0], {
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": [fence_name + "-canary"], "verbs": ["get", "patch"],
        })
        self.assertTrue(all(rule["verbs"] == ["get"] and ("resourceNames" in rule or rule.get("nonResourceURLs") == ["/metrics"])
                            for rule in fenced["ClusterRole", fence_name]["rules"]))
        self.assertEqual(fenced["ClusterRoleBinding", fence_name]["subjects"],
                         [{"kind": "ServiceAccount", "name": "iori-api", "namespace": "prt-iori"}])
        documents[base + "configmaps/" + profile_name]["immutable"] = False
        self.render_database_qualification(values, error="requires short-lived actor credentials and the distinct immutable installation profile")

    def test_iori_database_qualification_mounts_separate_postgres_clients(self):
        values = self.iori_inputs()
        base = self.render("iori", values=values)
        docs = self.render_database_qualification(values)
        material = ("ConfigMap", "iori-controller-qualification-postgres")
        self.assertNotIn(material, base)
        self.assertTrue(docs[material]["immutable"])
        mount = "/var/run/iori/database-qualification"
        host = "iori-postgres-rw.prt-iori.svc:5432/iori?sslmode=verify-full"
        self.assertEqual(docs[material]["data"], {
            source: f"postgresql://{role}@{host}&sslcert={mount}/{identity}.crt&sslkey={mount}/{identity}.key"
            for source, role, identity in (
                ("qualification.dsn", "iori_db_order_qualification", "qualification"),
                ("qualification-directory.dsn", "iori_db_order_scope_directory", "directory"),
            )
        })
        q_roles = {
            "iori-postgres-db-order-qualification": ("tls-iori-qualification-to-postgres-client",
                                                     "iori_database_qualification", "qualification"),
            "iori-postgres-db-order-qualification-directory": ("tls-iori-qualification-directory-to-postgres-client",
                                                               "iori_database_qualification_directory", "directory"),
        }
        postgres = docs["Cluster", "iori-postgres"]["spec"]["postgresql"]
        base_postgres = base["Cluster", "iori-postgres"]["spec"]["postgresql"]
        self.assertFalse(any("qualification" in line for line in base_postgres["pg_hba"]))
        self.assertEqual([line for line in postgres["pg_hba"] if "qualification" in line], [
            "hostssl iori +iori_db_order_qualification ${podselector:iori-controller} cert map=iori_database_qualification",
            "hostssl iori iori_db_order_scope_directory ${podselector:iori-controller} cert map=iori_database_qualification_directory",
        ])
        self.assertEqual([line for line in postgres["pg_ident"] if "qualification" in line], [
            "iori_database_qualification iori_database_qualification /^iori_dbo_q_[0-9a-f]{48}$",
            "iori_database_qualification_directory iori_database_qualification_directory iori_db_order_scope_directory",
        ])
        self.assertEqual(docs["NetworkPolicy", "iori-controller"], base["NetworkPolicy", "iori-controller"])
        for key, document in base.items():
            if key[0] in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} and key[1].startswith("iori-controller"):
                self.assertEqual(docs[key], document)

        controller = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        container, = controller["containers"]
        self.assertIn({"name": "database-qualification", "mountPath": mount, "readOnly": True}, container["volumeMounts"])
        volume, = [entry["projected"] for entry in controller["volumes"] if entry["name"] == "database-qualification"]
        self.assertEqual(volume["defaultMode"], 0o440)
        self.assertEqual([source["configMap"] for source in volume["sources"] if "configMap" in source], [
            {"name": material[1], "items": [{"key": key, "path": key} for key in docs[material]["data"]]},
            {"name": "trust-iori-postgres-anchor", "items": [{"key": "ca.crt", "path": "ca.crt"}]},
        ])
        secrets = applications.secret_sources(controller, "database-qualification")
        self.assertEqual(secrets, {
            secret: [{"key": "tls.crt", "path": f"{identity}.crt"}, {"key": "tls.key", "path": f"{identity}.key"}]
            for secret, _, identity in q_roles.values()
        })
        verified = json.loads(docs["ConfigMap", "bao-certificate-publication"]["data"]["certificates.json"])["certificates"]
        for role, (secret, common_name, _) in q_roles.items():
            issuer = "bao-" + role
            self.assertNotIn(("Certificate", secret), base)
            cert = docs["Certificate", secret]["spec"]
            self.assertEqual((cert["secretName"], cert["commonName"], cert["usages"]),
                             (secret, common_name, ["digital signature", "client auth"]))
            self.assertEqual(cert["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": issuer})
            request = docs["Issuer", issuer]["spec"]["vault"]
            self.assertEqual(request["path"], "pki-iori-postgres/sign/" + role)
            self.assertEqual(request["auth"]["kubernetes"]["serviceAccountRef"]["name"], issuer)
            self.assertEqual(verified[role], {"name": secret, "secretName": secret})

    def publish_database_endpoints(self):
        pins = {name + ".spki.sha256": sha256(name.encode()).hexdigest() for name in (
            "openbao-server", "openbao-platform-database-client", "openbao-platform-database-server", "openbao-native-audit-server",
        )}
        path = "/api/v1/namespaces/prt-openbao/configmaps/openbao-database-v2-endpoints"
        self.server.documents[path] = publication("prt-openbao", "openbao", "openbao-database-v2-endpoints", pins)
        return pins

    def test_iori_native_openbao_connects_only_the_three_installed_authorities(self):
        values = self.iori_inputs() | {"proxy": {"databaseWorkload": {"enabled": True, "componentId": "app"}}}
        calls = self.server.documents
        prefix = "/api/v1/namespaces/prt-openbao/configmaps/"
        pins = self.publish_database_endpoints()
        key_names = ("issuance", "grant", "enrollment-lease", "permit", "outcome", "resources", "publication", "admission", "approval", "close")
        public = {name + ".ed25519": base64.urlsafe_b64encode(sha256(name.encode()).digest()).decode().rstrip("=") for name in key_names}
        public |= {"auditEpoch": "2b304cd8-53f6-46c2-97c5-d03e711151b7", "auditEpochHmac": "hmac-sha256:" + sha256(b"epoch").hexdigest()}
        calls[prefix + "openbao-database-v2-public"] = publication("prt-openbao", "openbao", "openbao-database-v2-public", public)
        original = charts.members
        metadata = {"timeout": "2s", "owner": {
            "origin": "https://iori-vault-workload-route.prt-iori.svc.cluster.local:19443",
            "peerUri": "spiffe://iori-kind.local/owners/iori-proxy",
            "tls": {"caFile": "/var/run/iori/api/backend-servers-ca.crt", "certificateFile": "/var/run/iori/api/api-to-fence.crt",
                    "keyFile": "/var/run/iori/api/api-to-fence.key"},
        }}

        def with_runtime(source, item, **options):
            members = original(source, item, **options)
            if item.domain != "iori":
                return members
            api = "files/kind/api.yaml"
            cfg = yaml.safe_load(members[api])
            cfg["platform"]["references"]["databases"] = metadata
            members[api] = yaml.safe_dump(cfg).encode()
            controller = "files/kind/assignment-controller.yaml"
            cfg = yaml.safe_load(members[controller])
            cfg["databaseOrderDirectory"] = {"listen": {"address": ":20443"}, "publicationPeer": {"useActiveAssignment": True},
                "enrollmentReport": {"enrollmentVersion": 2, "openBaoProfileFile": "/var/run/iori/kubernetes/openbao-profile.json"}}
            cfg["databaseOrderRuntime"] = {"openBao": {"tokenTTL": "10s", "auditClockUncertainty": "1s"}}
            members[controller] = yaml.safe_dump(cfg).encode()
            return members

        def service_account_reads(start):
            actors = ("iori-proxy", "iori-openbao-binding-lease", "openbao-platform-controller")
            return sorted(path for path in self.server.requests[start:] if path.endswith(tuple(f"/serviceaccounts/{a}" for a in actors)))

        start = len(self.server.requests)
        inactive = self.render_database_qualification(values)
        baseline_reads = service_account_reads(start)
        reservation = self.render_managed_cnpg()["ConfigMap", "iori-cnpg-qualification-clients"]
        uid = "13651b25-4f9a-4735-bfd2-c5bd0e12e569"
        path = "/api/v1/namespaces/prt-cnpg/configmaps/iori-cnpg-qualification-clients"
        with patch.object(charts, "members", side_effect=with_runtime):
            missing = "requires the existing Helm reservation of qualification client pins"
            self.render_database_qualification(values, error=missing)
            calls[path] = deepcopy(reservation)
            calls[path]["metadata"].update(uid=uid, resourceVersion="71", deletionTimestamp="2026-12-20T12:00:00Z")
            self.render_database_qualification(values, error=missing)
            reservation["metadata"].update(uid=uid, resourceVersion="73")
            calls[path] = reservation
            start = len(self.server.requests)
            active = self.render_database_qualification(values)
            self.assertEqual(service_account_reads(start), baseline_reads)
            calls[prefix + "openbao-database-v2-public"]["immutable"] = False
            self.render_database_qualification(values, error="requires the sealed OpenBao ConfigMap")
        self.assertEqual({key for key in active if key[0] in ("Deployment", "Job", "Pod")},
                         {key for key in inactive if key[0] in ("Deployment", "Job", "Pod")})
        for service, port_name in (("iori-vault-workload-route", "db-v2-values"), ("iori-openbao-binding-lease", "db-v2-metadata")):
            self.assertIn({"name": port_name, "port": 21443, "targetPort": port_name, "protocol": "TCP"},
                          active["Service", service]["spec"]["ports"])
        platform = active["ConfigMap", "openbao-database-v2-runtime"]["data"]
        runtime = json.loads(platform["controller.json"])
        self.assertEqual(runtime["enrollmentVersion"], 2)
        self.assertNotIn("scopes", runtime)
        self.assertEqual(runtime["kubernetes"]["tokenFile"], "/var/run/iori/kind-identity/kubernetes/token")
        authority = json.loads(platform["authority.json"])
        self.assertEqual(authority["auditDeviceEpoch"], public["auditEpoch"])
        self.assertEqual(authority["directory"]["origin"], "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
        self.assertFalse({"listen", "platform"} & authority.keys())
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in active.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        self.assertEqual(controller["databaseOrderDirectory"]["enrollmentReport"]["publicPinRecordUid"], uid)
        bao = controller["databaseOrderRuntime"]["openBao"]
        self.assertEqual(bao["auditEpochHmac"], public["auditEpochHmac"])
        self.assertEqual(bao["ports"]["values"]["peerSpkiSha256File"], "/var/run/iori/database-v2/iori-proxy-server.spki.sha256")
        self.assertEqual(controller["databaseOrderDirectory"]["publicationPeer"]["peerSpkiSha256"], pins["openbao-platform-database-client.spki.sha256"])
        audit_profile = json.loads(platform["audit.json"])
        self.assertEqual(audit_profile["deviceEpoch"], public["auditEpoch"])
        self.assertEqual(audit_profile["grantPublicKeyFile"], "/var/run/iori/openbao-native-audit/grant.ed25519")
        self.assertEqual(audit_profile["clockUncertainty"], "1s")
        self.assertEqual(audit_profile["peerSpkiSha256File"], "/var/run/iori/openbao-native-audit/client.spki.sha256")
        audit = controller["databaseOpenBaoAudit"]
        self.assertEqual(audit["owner"]["origin"], "https://openbao-native-audit.prt-openbao.svc.cluster.local:22443")
        self.assertEqual(audit["peerSpkiSha256"], pins["openbao-native-audit-server.spki.sha256"])
        closed = "database-v2/close-seed/v1"
        self.assertFalse(any(closed in json.dumps(doc) for doc in active.values()))

    def test_iori_database_order_status_uses_the_installed_directory(self):
        values = self.iori_inputs() | {"proxy": {"databaseWorkload": {"enabled": True, "componentId": "app"}}}
        metadata = {
            "timeout": "2s",
            "owner": {
                "origin": "https://iori-vault-workload-route.prt-iori.svc.cluster.local:19443",
                "peerUri": "spiffe://iori-kind.local/owners/iori-proxy",
                "tls": {"caFile": "/var/run/iori/api/backend-servers-ca.crt",
                        "certificateFile": "/var/run/iori/api/api-to-fence.crt", "keyFile": "/var/run/iori/api/api-to-fence.key"},
            },
        }
        directory = {
            "listen": {"address": ":20443"},
            "peerUri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal",
            "peerSpkiSha256": "@iori-public:iori-proxy-internal-client.spki.sha256",
            "guardConfigFile": "/var/run/iori/controller/cnpg-guard.json",
            "cnpgWebhookName": "cnpg-create.iori.pro-robotech.io",
            "kubernetesSpkiSha256": sha256(b"database directory fixture Kubernetes pin").hexdigest(),
            "publicationPeer": {
                "peerUri": "spiffe://iori-kind.local/owners/database-publication",
                "peerSpkiSha256": sha256(b"database directory fixture publication peer").hexdigest(),
                "useActiveAssignment": True,
            },
        }
        original = charts.members
        key = "iori-controller-database-provider-server.spki.sha256"

        def render(catalog, backend, error=None):
            def with_directory(source, item, **options):
                members = original(source, item, **options)
                if item.domain == "iori":
                    if catalog:
                        path = "files/kind/api.yaml"
                        cfg = yaml.safe_load(members[path])
                        cfg["platform"]["references"]["databases"] = catalog
                        members[path] = yaml.safe_dump(cfg).encode()
                    if backend:
                        path = "files/kind/assignment-controller.yaml"
                        cfg = yaml.safe_load(members[path])
                        cfg["databaseOrderDirectory"] = backend
                        members[path] = yaml.safe_dump(cfg).encode()
                return members

            with patch.object(charts, "members", side_effect=with_directory):
                return self.render_database_qualification(values, error=error)

        def api_config(rendered):
            return json.loads(rendered["ConfigMap", "iori-api-config"]["data"]["config.json"])

        def pin_reads(start):
            return {name: sum(path.endswith("/" + name) for path in self.server.requests[start:])
                    for name in ("iori-certificates-public", "iori-d5-certificates-public")}

        service = "Service", "iori-controller-native-create"
        network = "NetworkPolicy", "iori-controller"
        for catalog, backend in ((metadata, None), (None, directory)):
            first_request = len(self.server.requests)
            inactive = render(catalog, backend)
            self.assertNotIn("databaseOrderStatus", api_config(inactive)["runtime"])
            self.assertNotIn(20443, {port["port"] for port in inactive[service]["spec"]["ports"]})
            self.assertNotIn(20443, {port["port"] for rule in inactive[network]["spec"]["ingress"] for port in rule["ports"]})
            inactive_reads = pin_reads(first_request)

        first_request = len(self.server.requests)
        active = render(metadata, directory)
        # Helm checks ownership of both ConfigMaps after rendering the templates.
        self.assertEqual(pin_reads(first_request), inactive_reads)
        api = api_config(active)
        self.assertEqual(api["platform"]["references"]["databases"], metadata)
        self.assertEqual(api["runtime"]["databaseOrderStatus"], {
            "origin": "https://iori-controller-native-create.prt-iori.svc.cluster.local:20443",
            "peerUri": "spiffe://iori-kind.local/owners/iori-database-provider",
            "peerSpkiSha256": "@iori-public:" + key, "timeout": "2s", "caFile": "/var/run/iori/api/backend-servers-ca.crt",
        })
        pod = active["Deployment", "iori-api"]["spec"]["template"]["spec"]
        pins, = [volume["projected"]["sources"] for volume in pod["volumes"] if volume["name"] == "iori-public-pins"]
        self.assertEqual(len(pins), 2)
        self.assertEqual(pins[0]["configMap"]["name"], "iori-certificates-public")
        self.assertEqual(pins[1], {"configMap": {"name": "iori-d5-certificates-public", "items": [{"key": key, "path": key}]}})

        installed, = [json.loads(doc["data"]["config.json"])["databaseOrderDirectory"] for (kind, name), doc in active.items()
                      if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        self.assertEqual(installed["publicationPeer"], directory["publicationPeer"])
        for name in ("peerUri", "peerSpkiSha256"):
            self.assertEqual(installed[name], directory[name])
            render(metadata, {**directory, name: "foreign"}, error="requires the installed proxy metadata reader")
        self.assertEqual(installed["statusPeer"], {
            "peerUri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy",
            "peerSpkiSha256": "@iori-public:iori-api-to-proxy-client.spki.sha256",
        })
        self.assertEqual(installed["listen"], {
            "address": ":20443", "clientCAFile": "/var/run/iori/controller/database-provider-client-ca.crt",
            "certificateFile": "/var/run/iori/controller/database-provider.crt", "keyFile": "/var/run/iori/controller/database-provider.key",
        })
        controller = active["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        leaf = "tls-iori-controller-database-provider-server"
        self.assertEqual(applications.secret_sources(controller, "material")[leaf], [
            {"key": "tls.crt", "path": "database-provider.crt"}, {"key": "tls.key", "path": "database-provider.key"},
        ])
        sources, = [volume["projected"]["sources"] for volume in controller["volumes"] if volume["name"] == "material"]
        self.assertIn({"configMap": {"name": "trust-proxy-client", "items": [
            {"key": "ca.crt", "path": "database-provider-client-ca.crt"},
        ]}}, sources)
        self.assertEqual(active[service]["spec"]["ports"], [*inactive[service]["spec"]["ports"], {
            "name": "database-order", "protocol": "TCP", "port": 20443, "targetPort": "database-order",
        }])
        self.assertEqual(active[network]["spec"]["ingress"], [*inactive[network]["spec"]["ingress"], {
            "from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": name, "app.kubernetes.io/instance": name}}}
                     for name in ("iori-api", "iori-proxy")],
            "ports": [{"protocol": "TCP", "port": 20443}],
        }])
        wrong = {**metadata, "owner": {**metadata["owner"], "tls": metadata["owner"]["tls"] | {"keyFile": "/tmp/foreign.key"}}}
        render(wrong, directory, error="requires the installed API database metadata owner's TLS pair")

    def test_iori_job_sql_package_contains_only_ordered_contracts(self):
        item = PLAN["iori"]
        prefix = f"{item.chart}/files/kind/sql/job-"
        root = SOURCE / "deploy/postgresql"
        stores = {
            "ledger": ["20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql",
                       "20261213020000_job_fence_dispatch.sql", "20261213030000_job_pod_attempts.sql",
                       "20261220060000_kind_job_activation.sql", "20261220100000_kind_job_outcome_readback.sql",
                       "20261220190000_kind_job_activation_expiry.sql"],
            "plan": ["20261207020000_job_plans.sql", "20261220180000_job_migration_approvals.sql"],
            "issuance": ["20261213010000_job_issuance.sql", "20261220080000_kind_job_native_issuance.sql",
                         "20261220090000_kind_job_native_issuance_readback.sql"],
            "migration": ["20261220070000_job_migration_leases.sql", "20261220191000_job_migration_network.sql",
                          "20261220234000_job_migration_api_readback.sql",
                          "20261220234100_job_migration_job_observations.sql",
                          "20261220234200_job_migration_broker_work.sql"],
            "pod-reader": ["20261220120000_kind_job_admitted_pod_readback.sql"],
        }
        with tarfile.open(fileobj=BytesIO(charts.package(SOURCE, item)), mode="r:gz") as archive:
            members = [m for m in archive.getmembers() if m.name.startswith(prefix)]
            self.assertCountEqual([m.name for m in members], [prefix + name + ".sql" for name in stores])
            for store, parts in stores.items():
                with archive.extractfile(prefix + store + ".sql") as content:
                    self.assertEqual(content.read(), b"\n".join((root / name).read_bytes() for name in parts))

    def install_job_controller(self):
        self.server.documents["/api/v1/namespaces/kube-system/serviceaccounts/job-controller"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"namespace": "kube-system", "name": "job-controller",
                         "uid": "5109bf52-d02b-4af5-be60-bf6cefe901b5"},
        }

    def publish_native_job_key(self):
        # Mirror the immutable public record established by OpenBao. Keep the
        # default fixture empty so enabling Jobs without a key still fails.
        self.install_job_controller()
        name = "openbao-native-job-public"
        public = base64.urlsafe_b64encode(sha256(b"native-job-owner").digest()).decode().rstrip("=")
        self.server.documents["/api/v1/namespaces/prt-openbao/configmaps/" + name] = publication(
            "prt-openbao", "openbao", name, {"job-owner.ed25519": public})

    def test_iori_job_storage(self):
        values = self.iori_inputs()
        values["nativeJobs"] = {"enabled": True}
        self.publish_native_job_key()
        docs = self.render("iori", values=values)
        self.assert_job_storage(docs)
        self.assertEqual(docs["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"], [])
        cm = json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])
        self.assertIs(cm["migrationIssuer"], True)
        rule = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]["validations"][-1]["expression"]
        index = len(cm["clients"]) + int(cm.get("qualificationCapture", False))
        self.assertIn(f"from[{index}].namespaceSelector.matchLabels == " + '{"kubernetes.io/metadata.name":"prt-openbao"}', rule)
        self.assertIn(f"from[{index}].podSelector.matchLabels == " +
                      '{"app.kubernetes.io/instance":"openbao-platform-controller","app.kubernetes.io/name":"openbao-platform-controller"}', rule)
        values["nativeJobs"]["enabled"] = "true"
        self.render("iori", values=values, error="nativeJobs.enabled must be a boolean")

    def assert_job_storage(self, docs, query=None):
        cluster = docs["Cluster", "iori-postgres"]["spec"]
        postgres = cluster["postgresql"]
        refs = cluster["bootstrap"]["initdb"]["postInitApplicationSQLRefs"]["configMapRefs"]
        managed = {role["name"]: role for role in cluster["managed"]["roles"] if role["name"].startswith("iori_job_")}
        self.assertEqual(set(managed), {"iori_job_ledger", "iori_job_plan", "iori_job_issuance", "iori_job_activation",
                                        "iori_job_migration", "iori_job_migration_reader", "iori_job_issuance_reader",
                                        "iori_job_outcome_reader", "iori_job_pod_reader"})
        api_roles = [statement for statement in cluster["bootstrap"]["initdb"]["postInitApplicationSQL"]
                     if statement.startswith("CREATE ROLE iori_api ")]
        self.assertEqual(api_roles, ["CREATE ROLE iori_api LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE "
                                     "NOREPLICATION NOBYPASSRLS PASSWORD NULL IN ROLE iori_runtime"])
        ordered = [ref["name"] for ref in refs]
        for required in ("iori-job-ledger-init", "iori-job-plan-init"):
            self.assertLess(ordered.index(required), ordered.index("iori-job-issuance-init"))
            self.assertLess(ordered.index(required), ordered.index("iori-job-pod-reader-init"))
        self.assertEqual(managed["iori_job_migration_reader"], {
            "name": "iori_job_migration_reader", "login": True, "inherit": True, "disablePassword": True,
            "inRoles": ["iori_job_migration_read"],
            **{field: False for field in ("superuser", "createdb", "createrole", "replication", "bypassrls")},
        })
        self.assertEqual([r for r in postgres["pg_hba"] if "iori_job_migration_reader" in r], [
            "hostssl iori iori_job_migration_reader 10.244.0.0/16 cert map=iori_migration_issuer"])
        self.assertEqual([r for r in postgres["pg_ident"] if "iori_job_migration_reader" in r], [
            "iori_migration_issuer openbao_platform_controller iori_job_migration_reader"])
        self.assertEqual(managed["iori_job_outcome_reader"], {
            "name": "iori_job_outcome_reader", "login": True, "inherit": True, "disablePassword": True,
            "inRoles": ["iori_job_outcome_read_runtime"],
            **{field: False for field in ("superuser", "createdb", "createrole", "replication", "bypassrls")},
        })
        self.assertEqual([r for r in postgres["pg_hba"] if "iori_job_outcome_reader" in r], [
            "hostssl iori iori_job_outcome_reader ${podselector:iori-api} cert map=iori_api"])
        self.assertEqual([r for r in postgres["pg_ident"] if "iori_job_outcome_reader" in r], [
            "iori_api iori_api iori_job_outcome_reader"])
        connections = docs["ConfigMap", "iori-api-postgres-connections"]["data"]
        self.assertIn("postgresql://iori_api@", connections["runtime.dsn"])
        self.assertEqual(connections["job-outcome.dsn"], connections["runtime.dsn"].replace(
            "postgresql://iori_api@", "postgresql://iori_job_outcome_reader@"))
        config = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(config["platform"]["evidence"]["nativeJobOutcome"], {
            "dsnFile": "/var/run/iori/api/job-outcome.dsn", "caFile": "/var/run/iori/api/pg-ca.crt",
        })
        volumes = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]["volumes"]
        self.assertEqual([(v["name"], item["path"]) for v in volumes
                          for src in v.get("projected", {}).get("sources", [])
                          for item in src.get("configMap", {}).get("items", []) if item["key"] == "job-outcome.dsn"],
                         [("material", "job-outcome.dsn")])
        for store, component in (("ledger", "iori-controller"), ("plan", "iori-proxy"),
                                 ("issuance", "iori-proxy"), ("issuance-reader", "iori-proxy"),
                                 ("activation", "iori-proxy"), ("migration", "iori-proxy"), ("pod-reader", "iori-proxy")):
            with self.subTest(job_store=store):
                login = "iori_job_" + store.replace("-", "_")
                group = {"issuance": "iori_job_issuance_native_runtime",
                         "issuance-reader": "iori_job_issuance_native_reader"}.get(store, login + "_runtime")
                cn = component.replace("-", "_")
                self.assertEqual(managed[login], {
                    "name": login, "login": True, "inherit": True, "disablePassword": True, "inRoles": [group],
                    **{field: False for field in ("superuser", "createdb", "createrole", "replication", "bypassrls")},
                })
                self.assertEqual([line for line in postgres["pg_ident"] if line.split()[-1] == login], [f"{cn} {cn} {login}"])
                rule, = [line for line in postgres["pg_hba"] if login in line.split()[2].split(",")]
                self.assertIn(login, rule.split()[2].split(","))
                self.assertEqual(rule.split()[3:], ["${podselector:" + component + "}", "cert", "map=" + cn])
                name = f"iori-job-{store}-init"
                pod = docs["Deployment", component]["spec"]["template"]["spec"]
                volume, = [v for v in pod["volumes"] if v["name"] == "job-" + store]
                mount, = [m for c in pod["containers"] for m in c["volumeMounts"] if m["name"] == "job-" + store]
                self.assertTrue(mount["readOnly"])
                self.assertEqual(mount["mountPath"], f"/var/run/iori/job-{store}")
                projected = volume["projected"]
                self.assertEqual(projected["defaultMode"], 0o440)
                sources = projected["sources"]
                certificate, = [s["secret"]["name"] for s in sources if "secret" in s]
                self.assertEqual(certificate, f"tls-{component}-to-postgres-client")
                material = "iori-controller-postgres-connections" if store == "ledger" else "iori-postgres-adapter-connections"
                path = f"{store}.dsn"
                key = path if store == "ledger" else "job-" + path
                self.assertIn({"configMap": {"name": material, "items": [{"key": key, "path": path}]}}, sources)
                dsn = docs["ConfigMap", material]["data"][key]
                self.assertIn(f"postgresql://{login}@iori-postgres-rw.prt-iori.svc:5432/iori?", dsn)
                self.assertIn("sslmode=verify-full", dsn)
                self.assertNotIn("password", dsn.lower())
                if store in ("activation", "issuance-reader"):
                    if query is not None:
                        query(f"CREATE ROLE {login} LOGIN INHERIT PASSWORD NULL IN ROLE {group};")
                    continue
                self.assertEqual(refs.count({"name": name, "key": "contract.sql"}), 1)
                sql = docs["ConfigMap", name]["data"]["contract.sql"]
                if query is None:
                    continue
                query(sql)
                query(f"CREATE ROLE {login} LOGIN INHERIT PASSWORD NULL IN ROLE {group};")
                self.assertEqual(query(f"""
                    SELECT NOT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb
                        AND NOT rolreplication AND NOT rolbypassrls
                        AND NOT has_database_privilege(oid, 'iori', 'CREATE')
                    FROM pg_roles WHERE rolname = '{login}_owner' OR rolname = '{group}' ORDER BY rolname;
                """), "t\nt")
        if query is not None:
            self.assert_job_pod_activation(query)
            self.assertEqual(query("""
                SELECT count(*) = 1 AND bool_and(p.proname = 'read_admitted_pod' AND p.prosecdef
                    AND p.provolatile = 's' AND pg_get_userbyid(p.proowner) = 'iori_job_pod_reader_owner'
                    AND has_function_privilege('iori_job_pod_reader', p.oid, 'EXECUTE')
                    AND NOT has_function_privilege('iori_job_plan', p.oid, 'EXECUTE')
                    AND NOT has_function_privilege('iori_job_issuance_reader', p.oid, 'EXECUTE'))
                FROM pg_proc p WHERE p.pronamespace = 'iori_job_pod_native'::regnamespace;
            """), "t")
            self.assertEqual(query("""
                SELECT count(*) = 6 AND NOT bool_or(has_table_privilege('iori_job_pod_reader', name, 'SELECT,INSERT,UPDATE,DELETE'))
                    AND bool_and(has_table_privilege('iori_job_pod_reader_owner', name, 'SELECT'))
                    AND NOT bool_or(has_table_privilege('iori_job_pod_reader_owner', name, 'INSERT,UPDATE,DELETE'))
                FROM (VALUES ('iori_job_ledger.runs'), ('iori_job_ledger.gates'), ('iori_job_ledger.pod_attempts'),
                    ('iori_job_ledger.pod_admission_lifetimes'), ('iori_job_ledger.pod_admission_activations'),
                    ('iori_job_plan.approved_plans')) AS roles(name);
            """), "t")
            self.assertEqual(query("""
                SELECT count(*)=4 AND bool_and(
                    has_function_privilege(r.oid, p.oid, 'EXECUTE') =
                        ((r.rolname='iori_job_issuance_reader') = (p.proname='confirm_native_receipt'))
                    AND NOT has_table_privilege(r.oid,'iori_job_issuance_native.receipts','SELECT,INSERT,UPDATE,DELETE')
                    AND has_function_privilege(r.oid,'pg_catalog.pg_control_system()','EXECUTE'))
                FROM pg_roles r CROSS JOIN pg_proc p
                WHERE r.rolname IN ('iori_job_issuance_reader','iori_job_issuance')
                  AND p.pronamespace='iori_job_issuance_native'::regnamespace;
            """), "t")
            self.assertEqual(query("""
                SELECT NOT pg_has_role('iori_job_issuance','iori_job_issuance_runtime','MEMBER')
                   AND has_function_privilege('iori_job_issuance',
                     'iori_job_issuance_native.record_native_receipt(bytea)','EXECUTE')
                   AND NOT has_table_privilege('iori_job_issuance','iori_job_issuance_native.receipts','SELECT,INSERT,UPDATE,DELETE')
                   AND NOT has_table_privilege('iori_job_issuance','iori_job_plan.approved_plans','SELECT,UPDATE')
                   AND NOT has_table_privilege('iori_job_issuance','iori_job_ledger.runs','SELECT,UPDATE')
                   AND NOT has_function_privilege('iori_job_plan',
                     'iori_job_issuance_native.record_native_receipt(bytea)','EXECUTE');
            """), "t")
            query("CREATE ROLE iori_job_outcome_reader LOGIN INHERIT PASSWORD NULL IN ROLE iori_job_outcome_read_runtime")
            self.assertEqual(query("""
                SELECT count(*) = 1 AND bool_and(p.proname = 'read_outcome' AND p.prosecdef
                    AND has_function_privilege('iori_job_outcome_reader', p.oid, 'EXECUTE')
                    AND NOT has_function_privilege('iori_job_ledger', p.oid, 'EXECUTE')
                    AND NOT has_function_privilege('iori_job_issuance_reader', p.oid, 'EXECUTE'))
                FROM pg_proc p WHERE p.pronamespace = 'iori_job_outcome_native'::regnamespace;
            """), "t")
            self.assertEqual(query("""
                SELECT has_schema_privilege('iori_job_outcome_reader', 'iori_job_outcome_native', 'USAGE')
                   AND NOT has_schema_privilege('iori_job_outcome_reader', 'iori_job_outcome_native', 'CREATE')
                   AND has_function_privilege('iori_job_outcome_reader', 'pg_catalog.pg_control_system()', 'EXECUTE')
                   AND NOT has_table_privilege('iori_job_outcome_reader', 'iori_job_ledger.outcomes', 'SELECT,INSERT,UPDATE,DELETE')
                   AND NOT has_table_privilege('iori_job_outcome_reader', 'iori_job_ledger.runs', 'SELECT,INSERT,UPDATE,DELETE')
                   AND NOT has_table_privilege('iori_job_outcome_reader', 'iori_job_ledger.gates', 'SELECT,INSERT,UPDATE,DELETE');
            """), "t")
            query("CREATE ROLE iori_job_migration_reader LOGIN INHERIT PASSWORD NULL IN ROLE iori_job_migration_read")
            self.assertEqual(query("""
                SELECT count(*) = 4 AND bool_and(
                    has_schema_privilege(oid, 'iori_job_migration_api', 'USAGE') = (rolname = 'iori_api')
                    AND NOT has_schema_privilege(oid, 'iori_job_migration_api', 'CREATE')
                    AND has_function_privilege(oid, 'iori_job_migration_api.read_lease(jsonb)', 'EXECUTE') = (rolname = 'iori_api')
                    AND NOT has_table_privilege(oid, 'iori_job_migration.leases', 'SELECT,INSERT,UPDATE,DELETE'))
                FROM pg_roles WHERE rolname IN ('iori_api','iori_runtime','iori_job_migration_reader','iori_job_migration');
            """), "t")
            self.assertEqual(query("""
                SELECT bool_and(has_function_privilege(r.oid, p.oid, 'EXECUTE') =
                                ((p.proname = 'read_lease') = (r.rolname = 'iori_job_migration_reader')))
                    AND count(*) = 12
                    AND count(*) FILTER (WHERE p.proname IN ('remember_network', 'network_intents', 'network_intent')) = 6
                    AND NOT bool_or(has_table_privilege(r.oid, 'iori_job_migration.leases', 'SELECT,INSERT,UPDATE,DELETE'))
                    AND NOT bool_or(has_column_privilege(r.oid, 'iori_job_migration.leases', 'network_intent', 'SELECT,INSERT,UPDATE'))
                FROM pg_roles r CROSS JOIN pg_proc p
                WHERE r.rolname IN ('iori_job_migration_reader','iori_job_migration')
                  AND p.pronamespace = 'iori_job_migration'::regnamespace;
            """), "t")
            self.assertEqual(query("""
                SELECT count(*) = 20 AND bool_and(
                    has_schema_privilege(r.oid, n.oid, 'USAGE') = (CASE WHEN r.rolname='iori_job_issuance'
                        THEN n.nspname='iori_job_issuance_native' ELSE r.rolname=n.nspname END)
                    AND NOT has_schema_privilege(r.oid, n.oid, 'CREATE')
                    AND has_function_privilege(r.oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
                )
                FROM pg_roles r CROSS JOIN pg_namespace n
                WHERE r.rolname IN ('iori_job_ledger','iori_job_plan','iori_job_issuance','iori_job_migration')
                  AND n.nspname IN ('iori_job_ledger','iori_job_plan','iori_job_issuance','iori_job_migration','iori_job_issuance_native');
            """), "t")

    def assert_job_pod_activation(self, query):
        namespace = "acc0123456789abcdefg"
        uid = "11111111-2222-4333-8444-555555555555"
        service_uid = "dddddddd-1111-4aaa-8ccc-ffffffffffff"
        creator = "system:serviceaccount:kube-system:job-controller"
        profile = "sha256:" + "a" * 64
        definition = "sha256:" + "b" * 64
        targets = "sha256:" + "c" * 64
        identity = f"'iori-mvp', 'iori-kind', '{namespace}', '{uid}', '{profile}', '{creator}', '{service_uid}'"
        query(f"""
            SET SESSION AUTHORIZATION iori_job_activation;
            SELECT iori_job_ledger.activate_job_pod_admission({identity});
        """, expected_error="permission denied")
        statement = f"""
            SET SESSION AUTHORIZATION iori_job_activation;
            SELECT iori_job_ledger.activate_job_pod_admission_for_plan(
              {identity}, 'prj0123456789abcdefg', 'iap-0123456789abcdefg', 'ien-0123456789abcdefg',
              'sva00000000000000001', 1, 9007199254740993, '{targets}', 'task', 'run-1', '{definition}', NULL, NULL, NULL);
        """
        query(statement, expected_error="exact frozen native Job plan is required")
        query(f"""
            INSERT INTO iori_job_plan.approved_plans
                (installation_id, account_id, project_id, application_id, environment_id, owner_id, target_id, controller_id,
                 assignment_generation, spec_revision, protected_targets_digest, component_id, run_key, definition_digest,
                 snapshot_digest, change_digest, image_digest, manifest_digest, cluster_id, namespace_uid, job_name,
                 pod_template, delivery_profile)
            VALUES ('iori-mvp', '{namespace}', 'prj0123456789abcdefg', 'iap-0123456789abcdefg', 'ien-0123456789abcdefg',
                    'native-jobs', 'native-jobs', 'sva00000000000000001', 1, 9007199254740993, '{targets}', 'task',
                    'run-1', '{definition}', '{profile}', 'sha256:{sha256(b"{}").hexdigest()}', '{profile}', '{profile}',
                    'iori-kind', '{uid}', 'iori-job-{"a" * 52}', '{{}}', '{{"directDelivery":{{}}}}');
        """)
        for before, after in (("iori-kind", "other-cluster"), ("iori-mvp", "other-installation")):
            query(statement.replace(before, after), expected_error="invalid native Job activation coordinates")
        for before, after in ((namespace, "prt-iori"), (namespace, "acc0123456789abcdefh"),
                              (uid, "00000000-0000-0000-0000-000000000000"), ("run-1", "run-2"),
                              ("9007199254740993", "9007199254740992"), (definition, targets)):
            query(statement.replace(before, after), expected_error="exact frozen native Job plan is required")
        query(statement.replace("NULL, NULL, NULL", "'decision', NULL, NULL"),
              expected_error="ordinary Job activation conflicts with migration approval")
        query(statement.replace(creator, "system:anonymous"), expected_error="invalid Kind Job admission identity")
        self.assertEqual(query("SELECT count(*) FROM iori_job_ledger.pod_admission_activations"), "0")
        self.assertEqual(query("""
            SELECT NOT r.rolcanlogin AND NOT r.rolsuper
               AND NOT has_table_privilege(r.oid, 'iori_job_plan.approved_plans', 'SELECT,INSERT,UPDATE,DELETE')
               AND NOT has_column_privilege(r.oid, 'iori_job_plan.approved_plans', 'pod_template', 'SELECT')
               AND has_column_privilege(r.oid, 'iori_job_plan.approved_plans', 'delivery_profile', 'SELECT')
               AND has_column_privilege(r.oid, 'iori_job_plan.migration_approvals', 'receipt', 'SELECT')
               AND NOT has_any_column_privilege('iori_job_activation', 'iori_job_plan.approved_plans', 'SELECT,INSERT,UPDATE')
               AND NOT has_any_column_privilege('iori_job_activation', 'iori_job_plan.migration_approvals', 'SELECT,INSERT,UPDATE')
               AND NOT has_any_column_privilege('iori_job_ledger', 'iori_job_plan.migration_approvals', 'SELECT,INSERT,UPDATE')
            FROM pg_roles r WHERE r.rolname = 'iori_job_ledger_owner'
        """), "t")
        activation = query(statement)
        self.assertRegex(activation, r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertEqual(query(statement), activation)
        for before, after in ((profile, "sha256:" + "d" * 64), (service_uid, uid)):
            query(statement.replace(before, after), expected_error="conflicting Job admission activation")
        for login in ("iori_job_plan", "iori_job_ledger", "iori_job_issuance"):
            query(statement.replace("iori_job_activation", login), expected_error="permission denied")
        table = "iori_job_ledger.pod_admission_activations"
        query(f"SET SESSION AUTHORIZATION iori_job_activation; SELECT * FROM {table}", expected_error="permission denied")
        query(f"SET SESSION AUTHORIZATION iori_job_activation; UPDATE {table} SET retired_at=now()", expected_error="permission denied")
        self.assertEqual(query(f"SELECT count(*) FROM {table}"), "1")
        query(f"UPDATE {table} SET retired_at=now() WHERE activation_id='{activation}';")
        query(statement, expected_error="retired Job admission profile")
        self.assertEqual(query(f"SELECT count(*) FROM {table} WHERE retired_at IS NULL"), "0")

    def assert_database_order_genesis(self, docs):
        cluster = docs["Cluster", "iori-postgres"]["spec"]
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in docs.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        installed = controller["accountTemplate"]["installationWorkload"]
        self.assertEqual(installed["databaseOrderRegistry"], {
            "infraNamespaceUid": CNPG_NAMESPACE_UID, "requiredPlatforms": ["linux/amd64"],
        })
        registrar = "iori_db_order_scope_registrar"
        roles = cluster["managed"]["roles"]
        role, = [role for role in roles if role["name"] == registrar]
        self.assertEqual(role, {"name": registrar, "login": True, "inherit": False, "disablePassword": True,
                                **{attribute: False for attribute in
                                   ("superuser", "createdb", "createrole", "replication", "bypassrls")}})
        postgres = cluster["postgresql"]
        self.assertEqual([line for line in postgres["pg_ident"] if registrar in line],
                         [f"iori_controller iori_controller {registrar}"])
        rule, = [line for line in postgres["pg_hba"] if registrar in line]
        kind, database, users, peer, method, mapping = rule.split()
        self.assertEqual((kind, database, peer, method, mapping),
                         ("hostssl", "iori", "${podselector:iori-controller}", "cert", "map=iori_controller"))
        self.assertIn(registrar, users.split(","))
        controller, = [selector for selector in cluster["podSelectorRefs"] if selector["name"] == "iori-controller"]
        labels = {"app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller"}
        self.assertEqual(controller["selector"], {"matchLabels": labels})
        conn = docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"]
        self.assertIn(labels, json.loads(conn)["clients"])
        directory = "iori_db_order_scope_directory"
        permission, = [entry for entry in roles if entry["name"] == directory]
        self.assertEqual(permission, {**role, "name": directory})
        self.assertEqual([line for line in postgres["pg_ident"] if directory in line],
                         [f"iori_proxy iori_proxy {directory}"])
        directory_rule, = [line for line in postgres["pg_hba"] if directory in line]
        kind, database, users, peer, method, mapping = directory_rule.split()
        self.assertEqual((kind, database, peer, method, mapping),
                         ("hostssl", "iori", "${podselector:iori-proxy}", "cert", "map=iori_proxy"))
        self.assertIn(directory, users.split(","))
        self.assertEqual([line for line in postgres["pg_hba"] if "iori_db_order_" in line and line not in
                          (rule, directory_rule)], [
            "hostssl iori +iori_db_order_runtime ${podselector:iori-controller} cert map=iori_controller_db_order",
            "hostssl iori +iori_db_order_metadata ${podselector:iori-proxy} cert map=iori_proxy_db_order",
        ])
        self.assertEqual([line for line in postgres["pg_ident"] if "_db_order " in line], [
            "iori_controller_db_order iori_controller /^iori_dbo_w_[0-9a-f]{48}$",
            "iori_proxy_db_order iori_proxy /^iori_dbo_r_[0-9a-f]{48}$",
        ])
        self.assertTrue({"iori-controller", "iori-proxy"}.issubset(
            selector["name"] for selector in cluster["podSelectorRefs"]))
        self.assertNotIn(("ConfigMap", "iori-db-order-install"), docs)
        self.assertFalse(any(kind == "DatabaseRole" for kind, _ in docs))

        sql = docs["ConfigMap", "iori-db-order-bootstrap"]["data"]["application.sql"]
        tokens = ("CREATE ROLE iori_db_order_installer NOLOGIN",
                  f"CREATE ROLE {registrar} LOGIN NOINHERIT",
                  f"GRANT CONNECT ON DATABASE iori TO {registrar}",
                  "SET LOCAL ROLE iori_db_order_installer", "CREATE TABLE iori_db_order.runtime_scopes",
                  "CREATE TABLE iori_db_order.effect_plans", "CREATE POLICY scoped_qualification",
                  "GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_scope_registrar",
                  "CREATE TABLE iori_openbao_lease.generations", "RESET ROLE;",
                  "FROM iori_db_order_installer CASCADE;", "CREATE TABLE iori_db_order.scope_provider_pairs",
                  "ADD COLUMN openbao_enrollment_generation uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid()",
                  "CREATE FUNCTION iori_db_order.confirm_scope_provider_openbao_generation",
                  "CREATE FUNCTION iori_db_order.lookup_scope_directory(",
                  "CREATE FUNCTION iori_db_order.lookup_scope_directory_pair(",
                  "CREATE FUNCTION iori_db_order.lookup_scope_directory_enrollment(",
                  "CREATE FUNCTION iori_db_order.list_scope_directory_enrollment_candidates(",
                  "CREATE FUNCTION iori_db_order.lock_scope_enrollment_witness_pair(")
        positions = [sql.index(token) for token in tokens]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual([line for line in sql.splitlines() if line in ("BEGIN;", "COMMIT;")],
                         ["BEGIN;", "COMMIT;"])
        lease_sql = (SOURCE / "deploy/postgresql/openbao-binding-leases.sql").read_text(encoding="utf-8")
        lease_body = re.sub(r"(?m)^(BEGIN|COMMIT);[ \t]*\r?$", "", lease_sql).strip()
        installer_sql = sql.split("SET LOCAL ROLE iori_db_order_installer;", 1)[1].split("RESET ROLE;", 1)[0]
        self.assertIn(lease_body, installer_sql)
        generation_source = SOURCE / "internal/dborderowner/scope_provider_openbao_generation.sql"
        generation_sql = generation_source.read_text(encoding="utf-8").strip()
        self.assertEqual(sql.count(generation_sql), 1)
        self.assertNotRegex(generation_sql, r"(?i)\b(?:CREATE|ALTER)\s+(?:ROLE|USER)\b|\bPASSWORD\b")
        for table, enrollment_check in (
            ("publications", "publication_openbao_enrollment"),
            ("effect_binding_issuances", "issuance_openbao_enrollment"),
        ):
            with self.subTest(table=table):
                definition = sql.split(f"CREATE TABLE iori_db_order.{table} (\n", 1)[1].split("\n);", 1)[0]
                columns = re.findall(r"""^    (openbao_\w+) text COLLATE "C" NOT NULL DEFAULT '',""",
                                     definition, re.MULTILINE)
                self.assertEqual(columns, ["openbao_generation", "openbao_namespace_id", "openbao_mount_accessor"])
                self.assertIn(f"CONSTRAINT {enrollment_check} CHECK (", definition)

    def test_iori_database_offer_is_confined_to_controller_and_infrastructure(self):
        docs = self.render("iori", values=self.iori_inputs())
        pod = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        volume, = [v for v in pod["volumes"] if v["name"] == "controller-kubernetes"]
        sources = volume["projected"]["sources"]
        audience = "iori://kind/iori-database-offer-reader"
        self.assertIn({"serviceAccountToken": {"path": "database-offer-token", "expirationSeconds": 600,
                                             "audience": audience}}, sources)
        self.assertIn({"configMap": {"name": "trust-openbao-root",
                                     "items": [{"key": "ca.crt", "path": "openbao-root.crt"}]}}, sources)
        self.assertEqual(sum(json.dumps(doc).count(audience) for doc in docs.values()), 1)
        consumers = [(container["name"], mount["mountPath"], mount.get("readOnly"))
                     for container in pod["containers"] + pod.get("initContainers", [])
                     for mount in container.get("volumeMounts", []) if mount["name"] == volume["name"]]
        self.assertEqual(consumers, [(pod["containers"][0]["name"], "/var/run/iori/kubernetes", True)])
        webhook = docs["ValidatingWebhookConfiguration", "iori-controller-cnpg-create"]
        native = docs["ValidatingWebhookConfiguration", "iori-controller-native-create"]
        self.assertEqual(webhook["metadata"]["annotations"]["cert-manager.io/inject-ca-from"],
                         native["metadata"]["annotations"]["cert-manager.io/inject-ca-from"])
        hook, = webhook["webhooks"]
        self.assertEqual(hook, {
            "name": "cnpg-create.iori.pro-robotech.io", "admissionReviewVersions": ["v1"],
            "failurePolicy": "Fail", "matchPolicy": "Exact", "sideEffects": "NoneOnDryRun", "timeoutSeconds": 5,
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-cnpg"}},
            "clientConfig": {"service": {"namespace": "prt-iori", "name": "iori-controller-native-create",
                                         "port": 443, "path": "/validate-cnpg-create"}},
            "rules": [{"operations": ["CREATE"], "apiGroups": ["postgresql.cnpg.io"], "apiVersions": ["v1"],
                       "resources": ["clusters", "databases", "databaseroles"], "scope": "Namespaced"}],
        })

    def test_iori_enrollment_reader_only_mounts_public_inputs_and_scoped_token_for_receiver(self):
        original = charts.members
        path = "files/kind/assignment-controller.yaml"
        profile = {"openBaoProfileFile": "/var/run/iori/kubernetes/openbao-profile.json"}
        audience = "iori://kind/iori-database-enrollment-reader"

        def render(directory, error=None):
            def with_receiver(source, item, **options):
                members = original(source, item, **options)
                if item.domain == "iori":
                    cfg = yaml.safe_load(members[path])
                    cfg["databaseOrderDirectory"] = directory
                    members[path] = yaml.safe_dump(cfg).encode()
                return members
            with patch.object(charts, "members", side_effect=with_receiver):
                return self.render("iori", values=self.iori_inputs(), error=error)

        peer = {"peerUri": "spiffe://iori-kind.local/ns/prt-openbao/sa/openbao-platform-controller",
                "peerSpkiSha256": sha256(b"test controller").hexdigest(), "useActiveAssignment": True}
        self.assertFalse(any(audience in json.dumps(doc) for doc in render({"publicationPeer": peer}).values()))
        docs = render({"publicationPeer": peer, "enrollmentReport": profile})
        pod = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        volume, = [v for v in pod["volumes"] if v["name"] == "controller-kubernetes"]
        sources = volume["projected"]["sources"]
        self.assertIn({"serviceAccountToken": {"path": "database-enrollment-token", "expirationSeconds": 600,
                                             "audience": audience}}, sources)
        self.assertIn({"configMap": {"name": "openbao-iori-projection-profile", "optional": True,
                                     "items": [{"key": "profile.json", "path": "openbao-profile.json"}]}}, sources)
        self.assertIn({"configMap": {"name": "trust-d5-binding-client",
                                     "items": [{"key": "ca.crt", "path": "d5-binding-client.ca.crt"}]}}, sources)
        self.assertFalse(any("secret" in entry for entry in sources))
        self.assertEqual(sum(json.dumps(doc).count(audience) for doc in docs.values()), 1)
        kubernetes = profile | {"enrollmentVersion": 2}
        docs = render({"publicationPeer": peer, "enrollmentReport": kubernetes})
        pod = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        volume, = [v for v in pod["volumes"] if v["name"] == "controller-kubernetes"]
        sources = volume["projected"]["sources"]
        self.assertNotIn("d5-binding-client", json.dumps(sources))
        self.assertEqual(json.dumps(sources).count(audience), 1)
        self.assertIn("openbao-profile.json", json.dumps(sources))
        self.assertFalse(any("secret" in entry for entry in sources))
        for change in ({"enrollmentReport": profile},
                       {"publicationPeer": peer | {"useActiveAssignment": False}, "enrollmentReport": kubernetes},
                       {"publicationPeer": peer | {"address": {}}, "enrollmentReport": kubernetes},
                       {"publicationPeer": peer, "enrollmentReport": profile | {"enrollmentVersion": 3}},
                       {"publicationPeer": peer, "enrollmentReport": profile | {"enrollmentVersion": "2"}},
                       {"publicationPeer": peer, "enrollmentReport": {"openBaoProfileFile": "/tmp/profile.json"}},
                       {"publicationPeer": peer, "enrollmentReport": profile | {"spkiSha256": "a" * 64}}):
            with self.subTest(change=change):
                render(change, error="database enrollment requires the installed registry")

    def test_iori_order_sql_package_contains_canonical_contracts(self):
        item = PLAN["iori"]
        owners = SOURCE / "internal/dborderowner"
        paths = [owners / filename for filename in (
            "schema.sql", "effects.sql", "qualification.sql", "scope_enrollment_grants.sql",
            "scope_provider.sql", "scope_provider_openbao_generation.sql", "scope_directory.sql",
            "scope_directory_enrollment.sql", "scope_directory_enrollment_witness.sql",
        )]
        paths.append(SOURCE / "deploy/postgresql/openbao-binding-leases.sql")
        prefix = f"{item.chart}/files/kind/sql/database-order/"
        expected = {prefix + path.name: path.read_bytes() for path in paths}
        with tarfile.open(fileobj=BytesIO(charts.package(SOURCE, item)), mode="r:gz") as archive:
            members = [member for member in archive.getmembers() if member.name.startswith(prefix)]
            self.assertCountEqual([member.name for member in members], expected)
            for member in members:
                with self.subTest(name=member.name), archive.extractfile(member) as packaged:
                    self.assertEqual(packaged.read(), expected[member.name])

    @unittest.skipUnless(os.environ.get("IORI_TEST_POSTGRES_BIN"), "requires an isolated PostgreSQL 18 binary directory")
    def test_iori_order_sql_on_postgres(self):
        values = self.iori_inputs()
        values["nativeJobs"] = {"enabled": True}
        self.publish_native_job_key()
        docs = self.render("iori", values=values)
        self.assert_database_order_genesis(docs)
        cluster = docs["Cluster", "iori-postgres"]["spec"]
        init = cluster["bootstrap"]["initdb"]
        self.publish_database_endpoints()
        database = self.render_database_qualification(values)
        sql = database["ConfigMap", "iori-db-order-bootstrap"]["data"]["application.sql"]
        self.assertEqual(sql, docs["ConfigMap", "iori-db-order-bootstrap"]["data"]["application.sql"])
        binaries = Path(os.environ["IORI_TEST_POSTGRES_BIN"]).resolve(strict=True)
        directory = Path(self.work.name) / "postgres"
        directory.mkdir(mode=0o700)
        data = directory / "data"
        psql = binaries / "psql"
        openssl = which("openssl")
        if not psql.is_file():
            system_psql = which("psql")
            self.assertIsNotNone(system_psql, "PostgreSQL 18 psql is required")
            psql = Path(system_psql)

        env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
        env.update(LC_ALL="C", PGCONNECT_TIMEOUT="3", PGPASSFILE=str(directory / "no-passwords"))

        def run(program, *args, sql=None, expected_error=None):
            result = subprocess.run([str(binaries / program), *args], text=True, input=sql,
                                    capture_output=True, timeout=30, env=env)
            if expected_error is not None:
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertIn(expected_error, result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout.strip()

        self.assertRegex(run(psql, "--version"), r"^psql \(PostgreSQL\) 18(?:\.|$)")
        # Match the CNPG bootstrap even when initdb --no-locale would select SQL_ASCII.
        self.assertEqual(init["encoding"], "UTF8")
        run("initdb", "-D", data, "-U", "postgres", "--auth-local=trust", "--auth-host=reject", "--no-locale",
            "--encoding", init["encoding"])
        listen = "''"
        port = "5432"
        if openssl:
            tls = prepare_order_role_tls(openssl, data, cluster["postgresql"])
            # The migration driver connects as the owner over the private fixture socket.
            with (data / "pg_hba.conf").open("a") as hba:
                hba.write("local iori iori_migrate trust\n")
            listen = "127.0.0.1"
            with socket.socket() as port_probe:
                port_probe.bind((listen, 0))
                port = str(port_probe.getsockname()[1])

        def stop():
            if (data / "postmaster.pid").is_file():
                run("pg_ctl", "-D", data, "-m", "fast", "-w", "-t", "20", "stop")

        def start():
            run("pg_ctl", "-D", data, "-l", directory / "postgres.log", "-w", "-t", "20", "start",
                "-o", f"-c listen_addresses={listen} -c port={port} -c unix_socket_permissions=0700 "
                      f"-c cluster_name=iori-dl01 -k {quote(str(directory))}")

        self.addCleanup(stop)
        start()

        def query(statement, database="iori", *, expected_error=None):
            return run(psql, "-XwqAt", "-h", directory, "-p", port, "-U", "postgres", "-d", database,
                       "-v", "ON_ERROR_STOP=1", sql=statement, expected_error=expected_error)

        def run_installed_contracts(tests, packages, **connection):
            check = subprocess.run(
                ["go", "test", "-mod=readonly", "-count=1", "-p=1", "-v", "-run",
                 "^(" + "|".join(tests) + ")$", *packages],
                cwd=SOURCE, text=True, capture_output=True, timeout=180,
                env=env | {"GOWORK": "off", "IORI_CHART_GRANTS_SOCKET": str(directory),
                           "IORI_CHART_GRANTS_PORT": port} | connection)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            for test in tests:
                self.assertIn(f"--- PASS: {test} ", check.stdout)

        self.assertEqual(query("SELECT current_setting('server_version_num')::integer / 10000", "postgres"), "18")
        query("CREATE ROLE iori_migrate LOGIN;\nCREATE DATABASE iori OWNER iori_migrate;", "postgres")
        self.assertEqual(query("SHOW server_encoding"), init["encoding"])
        query(";\n".join(init["postInitApplicationSQL"]) + ";\n" + sql)
        self.assertEqual(query("""
            SELECT rolcanlogin AND rolinherit AND rolpassword IS NULL
                AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
                AND pg_has_role(oid, 'iori_runtime', 'USAGE')
                AND has_database_privilege(oid, current_database(), 'CONNECT')
                AND NOT has_database_privilege(oid, current_database(), 'CREATE, TEMPORARY')
                AND has_schema_privilege(oid, 'iori_db_order', 'USAGE')
                AND NOT has_schema_privilege(oid, 'iori_db_order', 'CREATE')
                AND NOT has_table_privilege(oid, 'iori_db_order.scope_provider_pairs', 'SELECT, INSERT, UPDATE, DELETE')
                AND NOT has_table_privilege(oid, 'iori_db_order.scope_provider_enrollments', 'SELECT, INSERT, UPDATE, DELETE')
                AND NOT has_function_privilege(oid,
                    'iori_db_order.lookup_scope_directory_pair(text,text,text,text,text)', 'EXECUTE')
                AND NOT has_function_privilege(oid,
                    'iori_db_order.lookup_scope_directory(text,text,text,text,text)', 'EXECUTE')
            FROM pg_authid WHERE rolname = 'iori_api';
        """), "t")
        self.assertEqual(query("""
            SELECT count(*) = 3 AND bool_and(
                p.proowner = 'iori_db_order_scope_provider'::regrole
                AND p.prosecdef AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp']
                AND has_function_privilege('iori_api', p.oid, 'EXECUTE')
                AND NOT has_function_privilege('iori_api', p.oid, 'EXECUTE WITH GRANT OPTION')
                AND NOT has_function_privilege('iori_runtime', p.oid, 'EXECUTE')
                AND NOT has_function_privilege('iori_migrate', p.oid, 'EXECUTE')
                AND NOT has_function_privilege('iori_db_order_scope_directory', p.oid, 'EXECUTE'))
            FROM pg_proc AS p WHERE p.pronamespace = 'iori_db_order'::regnamespace
              AND p.proname IN ('list_scope_directory_enrollment_candidates', 'lookup_scope_directory_enrollment',
                                'lock_scope_enrollment_witness_pair');
        """), "t")
        self.assert_job_storage(docs, query)

        # CNPG applies the journal ConfigMaps before reconciling managed
        # certificate logins. The fence reader is created by postInit SQL.
        contracts = {"iori-vault-route-ledger-init": "attempts.sql",
                     "iori-vault-projection-ledger-init": "journal.sql",
                     "iori-workload-fence-init": "contract.sql",
                     "iori-workload-plan-init": "contract.sql",
                     "iori-workload-readback-init": "contract.sql"}
        for ref in init["postInitApplicationSQLRefs"]["configMapRefs"]:
            name = ref["name"]
            if name in contracts:
                self.assertEqual(ref["key"], contracts.pop(name))
                query(docs["ConfigMap", name]["data"][ref["key"]])
        self.assertEqual(contracts, {})
        for login, group in (("iori_vault_route", "iori_vault_route_runtime"),
                             ("iori_vault_workload_guard", "iori_vault_route_runtime"),
                             ("iori_vault_projection_proof", "iori_vault_projection_reader"),
                             ("iori_workload_plan", "iori_workload_plan_runtime"),
                             ("iori_workload_readback", "iori_workload_readback_runtime")):
            role, = [entry for entry in cluster["managed"]["roles"] if entry["name"] == login]
            self.assertTrue(role["login"] and role["inherit"] and role["disablePassword"])
            self.assertEqual(role["inRoles"], [group])
            self.assertFalse(any(role.get(flag, False) for flag in
                                 ("superuser", "createdb", "createrole", "replication", "bypassrls")))
            query(f"CREATE ROLE {login} LOGIN INHERIT PASSWORD NULL IN ROLE {group};")
        self.assertEqual(query("""
            WITH wal_tables (relation, role_name) AS (VALUES
                ('iori_db_order.publications'::regclass, 'iori_db_order_runtime'),
                ('iori_db_order.effect_binding_issuances'::regclass, 'iori_db_order_effect_runtime')
            )
            SELECT count(*) = 6 AND bool_and(
                attr.attnotnull AND attr.atttypid = 'text'::regtype
                AND has_column_privilege(role_name::name, relation::oid, attr.attname::text, 'INSERT')
            )
            FROM wal_tables JOIN pg_attribute AS attr ON attr.attrelid = relation
            WHERE NOT attr.attisdropped
              AND attr.attname IN ('openbao_generation', 'openbao_namespace_id', 'openbao_mount_accessor');
        """), "t")
        privileges = query("""
            SELECT
                rolpassword IS NULL
                AND NOT (rolinherit OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
                AND rolcanlogin AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member = registrar.oid)
                AND has_database_privilege(oid, current_database(), 'CONNECT')
                AND NOT has_database_privilege(oid, current_database(), 'CREATE, TEMPORARY')
                AND has_schema_privilege(oid, 'iori_db_order', 'USAGE')
                AND NOT has_schema_privilege(oid, 'iori_db_order', 'CREATE')
                AND NOT has_schema_privilege(oid, 'iori_openbao_lease', 'USAGE')
                AND NOT has_table_privilege(oid, 'iori_db_order.runtime_scopes', 'SELECT, INSERT, UPDATE, DELETE')
                AND NOT has_table_privilege(oid, 'iori_db_order.orders', 'SELECT, INSERT, UPDATE, DELETE')
                AND has_function_privilege(oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
                AND has_function_privilege(oid, 'iori_db_order.change_scope_enrollment(
                    boolean,text,text,text,text,text,bigint,oid,text,oid,text,text)', 'EXECUTE')
                AND NOT has_function_privilege('iori_db_order_installer', 'pg_catalog.pg_control_system()', 'EXECUTE')
                AND NOT has_function_privilege('iori_db_order_effect_runtime', 'pg_catalog.pg_control_system()', 'EXECUTE')
                AND has_function_privilege('iori_db_order_qualification', 'pg_catalog.pg_control_system()', 'EXECUTE')
                AND has_function_privilege('iori_db_order_runtime', 'pg_catalog.pg_control_system()', 'EXECUTE')
                AND has_function_privilege('iori_db_order_metadata', 'pg_catalog.pg_control_system()', 'EXECUTE')
                AND NOT has_database_privilege('iori_db_order_effect_runtime', current_database(), 'CONNECT')
                AND NOT has_database_privilege('iori_db_order_installer', current_database(), 'CONNECT')
                AND NOT EXISTS (SELECT FROM iori_db_order.runtime_scopes)
                AND NOT EXISTS (SELECT FROM iori_db_order.orders)
                AND NOT EXISTS (SELECT FROM iori_openbao_lease.generations)
            FROM pg_authid AS registrar WHERE rolname = 'iori_db_order_scope_registrar';
        """)
        self.assertEqual(privileges, "t")
        self.assertEqual(query("""
            WITH readback AS (
                SELECT 'iori_db_order.confirm_scope_provider_openbao_generation(
                    text,text,text,text,text,bigint,oid,text,oid,text)'::regprocedure AS signature
            )
            SELECT has_function_privilege('iori_db_order_scope_registrar', signature, 'EXECUTE')
                AND NOT has_function_privilege('iori_db_order_runtime', signature, 'EXECUTE')
                AND NOT has_function_privilege('iori_db_order_metadata', signature, 'EXECUTE')
                AND EXISTS (
                    SELECT FROM pg_attribute AS attr JOIN pg_attrdef AS def
                      ON (def.adrelid, def.adnum) = (attr.attrelid, attr.attnum)
                    WHERE attr.attrelid = 'iori_db_order.scope_provider_pairs'::regclass
                      AND attr.attname = 'openbao_enrollment_generation' AND attr.atttypid = 'uuid'::regtype
                      AND attr.attnotnull AND pg_get_expr(def.adbin, def.adrelid) = 'gen_random_uuid()')
                AND NOT EXISTS (SELECT FROM iori_db_order.scope_provider_pairs)
            FROM readback;
        """), "t")
        lease_wal_privileges = query("""
            SELECT rolname,
                NOT (rolcanlogin OR rolinherit OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
                AND has_function_privilege(oid, 'pg_catalog.pg_control_system()', 'EXECUTE')
                AND NOT has_function_privilege(oid, 'pg_catalog.pg_control_system()', 'EXECUTE WITH GRANT OPTION')
            FROM pg_roles WHERE rolname IN ('iori_openbao_lease_signer', 'iori_openbao_lease_manager')
            ORDER BY rolname;
        """)
        self.assertEqual(lease_wal_privileges.splitlines(), ["iori_openbao_lease_manager|t", "iori_openbao_lease_signer|t"])
        # Reconcile the signer's certificate login from the installed D5
        # profile. The WAL observer gets no USAGE on the protected schema.
        lease_role, = [role for role in database["Cluster", "iori-postgres"]["spec"]["managed"]["roles"]
                       if role["name"] == "iori_db_order_lease"]
        self.assertEqual(lease_role, {"name": "iori_db_order_lease", "login": True, "inherit": True,
                                      "disablePassword": True, "inRoles": ["iori_openbao_lease_signer"],
                                      **{flag: False for flag in
                                         ("superuser", "createdb", "createrole", "replication", "bypassrls")}})
        query("CREATE ROLE iori_db_order_lease LOGIN INHERIT PASSWORD NULL IN ROLE iori_openbao_lease_signer;")

        # Admission starts only after the API migrator has granted access to
        # the narrowly scoped local registration resolver. Use its real SQL
        # role and the same ordered migrations as the compiled API.
        migrate = SOURCE / "internal/store/migrate.go"
        embedded = re.findall(r"^//go:embed migrations/([0-9]{14}_[a-z_0-9]+\.sql)$",
                              migrate.read_text(), re.MULTILINE)
        self.assertTrue(embedded and embedded == sorted(set(embedded)))
        self.assertIn("20261219010000_database_order_scope_provider.sql", embedded)
        provider = (migrate.parent / "migrations" / "20261219010000_database_order_scope_provider.sql").read_text()
        activate, deactivate = provider.split("-- +goose Down\n", 1)
        # Roles are cluster-wide. Neither a second database nor its old
        # split-profile schema alone should opt in to provider grants.
        query("CREATE DATABASE legacy_iori OWNER iori_migrate;", "postgres")
        execute = "SET SESSION AUTHORIZATION iori_migrate;\nBEGIN;\n"
        query(execute + "CREATE SCHEMA iori_db_order;\n" + activate + deactivate + "\nCOMMIT;", "legacy_iori")
        query(execute + "CREATE TABLE iori_db_order.scope_provider_installation (id int);\n" +
              activate + "\nCOMMIT;", "legacy_iori", expected_error="invalid database order scope provider")
        run_installed_contracts(("TestInstalledWALMigratePostgres",), ("./internal/walauthority",))
        self.assertEqual(query("""
            SELECT NOT role.rolcanlogin AND NOT role.rolsuper AND NOT role.rolinherit
                AND NOT role.rolbypassrls AND role.rolcreaterole
                AND has_schema_privilege(role.oid, 'iori', 'USAGE')
                AND has_function_privilege(role.oid, 'iori.locate_environment_registration(text)', 'EXECUTE')
                AND NOT has_table_privilege(role.oid, 'iori.environments', 'SELECT, INSERT, UPDATE, DELETE')
                AND NOT has_table_privilege('iori_db_order_scope_registrar',
                                            'iori_db_order.scope_provider_pairs', 'SELECT, INSERT, UPDATE, DELETE')
                AND NOT EXISTS (SELECT FROM iori_db_order.scope_provider_pairs)
                AND (SELECT installation_id FROM iori_db_order.scope_provider_installation) = 'iori-mvp'
            FROM pg_roles role WHERE role.rolname = 'iori_db_order_scope_provider';
        """), "t")
        self.assertEqual(query("""
            SET SESSION AUTHORIZATION iori_db_order_scope_registrar;
            SELECT outcome FROM iori_db_order.allocate_scope_provider_pair(
                'iori-mvp', 'account', 'project', 'iap-0123456789abcdefg', 'ien-123456789abcdefgh');
        """), "denied")
        self.assertEqual(query("""
            SET SESSION AUTHORIZATION iori_db_order_scope_registrar;
            SELECT iori_db_order.change_scope_enrollment(NULL, NULL, NULL, NULL, NULL, NULL,
                NULL, NULL, NULL, NULL, NULL, NULL);
        """), "invalid")

        query(execute + deactivate + "\nCOMMIT;")
        self.assertEqual(query("""
            SELECT NOT has_schema_privilege('iori_db_order_scope_provider', 'iori', 'USAGE') AND
                NOT has_function_privilege('iori_db_order_scope_provider',
                    'iori.locate_environment_registration(text)', 'EXECUTE');
        """), "t")
        query(execute + activate + "\nCOMMIT;")

        with self.subTest("database order client certificates"):
            if not openssl:
                self.skipTest("requires OpenSSL to issue temporary PostgreSQL test certificates")

            def switch_to_qualification():
                stop()
                postgres = database["Cluster", "iori-postgres"]["spec"]["postgresql"]
                write_order_role_tls_rules(data, postgres, controller_only=True)
                start()

            assert_order_role_tls(self, query, psql, port, tls, env, switch_to_qualification)

            # Exercise the actual controller queries with each restricted login.
            # The server, CA and loopback endpoint belong only to this test.
            run_installed_contracts(("TestInstalledControllerGrantsPostgres", "TestInstalledWALContractsPostgres"),
                                    ("./internal/dborderowner", "./internal/walauthority"),
                                    IORI_CHART_GRANTS_TLS=str(tls))

    def test_iori_rejects_unified_carrier_input_drift(self):
        values = self.iori_inputs()
        application = values["kindApplication"]
        for override, reason in (
            ({"carrierDigest": "sha256:" + "A" * 64}, "requires kindApplication.carrierDigest"),
            ({"carrierDigest": "sha256:" + "a" * 64}, "invalid Kind carrier publication"),
            ({"images": applications.IMAGES}, "six image digests"),
        ):
            with self.subTest(override=tuple(override), reason=reason):
                self.render("iori", values=values | {"kindApplication": application | override}, error=reason)

    def test_notes_import_uses_only_the_verified_publisher_and_the_supplied_digest(self):
        values = self.iori_inputs()
        digest = "sha256:" + "5" * 64
        values["kindApplication"]["notesDigest"] = digest
        values["admin"] = {"notesImage": "untrusted.example:5000/iori/imports/notes@" + digest}
        docs = self.render("iori", values=values)
        pod = docs["StatefulSet", "iori-admin"]["spec"]["template"]["spec"]
        admin, = pod["containers"]
        pinned = [env for env in admin["env"] if env["name"] == "IORI_ADMIN_NOTES_IMAGE"]
        self.assertEqual(pinned, [{"name": "IORI_ADMIN_NOTES_IMAGE", "value": IMPORT_REGISTRY + "/iori/imports/notes@" + digest}])
        for invalid in ("", "latest", "sha256:" + "f" * 63, "other.test/iori/imports/notes@" + digest):
            with self.subTest(invalid=invalid):
                values["kindApplication"]["notesDigest"] = invalid
                self.render("iori", values=values, error="kindApplication.notesDigest requires")

    def test_iori_rejects_untrusted_import_publication(self):
        values = self.iori_inputs()
        published = self.server.documents[IMPORT_CONFIG]
        owner = published["metadata"]["annotations"]
        owner["meta.helm.sh/release-name"] = "another-publisher"
        self.render("iori", values=values, error="missing immutable public record prt-oci-publish/application-publisher-config")
        owner["meta.helm.sh/release-name"] = "application-publisher"
        published["immutable"] = False
        self.render("iori", values=values, error="missing immutable public record prt-oci-publish/application-publisher-config")
        published["immutable"] = True

        config = json.loads(published["data"]["server.json"])
        for field, value, reason in (
            ("registry", "import.example.test:5443", "literal IPv4:port authority"),
            ("registry", "192.0.2.17:65536", "reachable IPv4 authority with a valid port"),
            ("registry", "127.0.0.1:5443", "reachable IPv4 authority with a valid port"),
            ("registry", "10.96.0.50:5000", "separate from Kubernetes and Zot"),
            ("registry", f"{applications.API_BACKEND}:6443", "separate from Kubernetes and Zot"),
            ("apiEndpoint", "172.19.0.3:6443", "does not match the installed adapter and API endpoint"),
            ("adapterImage", IMAGE, "does not match the installed adapter and API endpoint"),
        ):
            with self.subTest(field=field, value=value):
                published["data"]["server.json"] = json.dumps(config | {field: value})
                self.render("iori", values=values, error=reason)

    def assert_issued_certificates(self, docs, profile):
        certificates = {name for (kind, name), resource in docs.items()
                        if kind == "Certificate" and resource["spec"]["issuerRef"]["name"].startswith("bao-")}
        self.assertEqual(certificates, {certificate["certificateName"] for certificate in profile.values()})
        token_rules = docs["Role", "bao-certificates-tokenrequest"]["rules"]
        self.assertEqual(token_rules, [{
            "apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"],
            "resourceNames": sorted("bao-" + role for role in profile),
        }])

    def test_iori_full_certificate_profile(self):
        full_pki = install_pki(self.server.documents, self.full_inventory)
        self.assertEqual(len(full_pki["data"]), 26)
        self.assertEqual(set(full_pki["data"]) - set(self.pki["data"]),
                         {"plan-owner-client.ca.crt", "owner-control-client.ca.crt", "d5-lease-client.ca.crt"})
        self.assertNotIn("projection-client.ca.crt", full_pki["data"])
        # The unified profiles exclude unused roles. Exercise full issuance independently.
        docs = self.render("iori", values={
            "certificateProfile": "full",
            "kindApplication": {"enabled": False, "unifiedInstallation": False},
        })
        self.assert_issued_certificates(docs, self.full_inventory["prt-iori"]["certificates"])
        self.assertIn(("ConfigMap", "iori-d5-certificates-public"), docs)

    def render_openbao(self, profile="iori-base", *, trust_profile=None, error=None,
                       release_version=charts.CURRENT_RELEASE_VERSION, **extra):
        docs = self.server.documents
        expected_bundles = trust_bundle_plan(self.inventory)
        docs.pop(trust.SOURCE, None)
        manager = self.render("trust-manager", values={"certificateProfile": trust_profile or profile})
        docs[trust.SOURCE] = manager["ConfigMap", "openbao-trust-source"]
        for name in expected_bundles:
            docs.pop(trust.TARGETS + name, None)
        docs["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"namespace": "prt-cert-manager", "name": "cert-manager", "uid": fixture.UID}}
        return self.render("openbao", error=error, release_version=release_version, values={"certificateProfile": profile,
                                              "openbao": {"ioriAdapterImage": IMAGE, "server": {
                                                  "extraEnvironmentVars": {"IORI_CERTIFICATE_PROFILE": profile}}},
                                              **extra})

    def test_openbao_v78_renders_the_same_server_with_direct_start_and_native_shutdown(self):
        for profile in ("iori-base", "iori-database"):
            with self.subTest(profile=profile):
                legacy = self.render_openbao(profile, release_version=77)
                current = self.render_openbao(profile)
                vendor_test = "Pod", "openbao-server-test"
                self.assertEqual(legacy.pop(vendor_test)["metadata"]["annotations"]["helm.sh/hook"], "test")
                self.assertNotIn(vendor_test, current)
                self.assertEqual(current["Pod", "iori-openbao-https-health"]["metadata"]["annotations"]["helm.sh/hook"],
                                 "test")
                config_map = "ConfigMap", "openbao-config"
                self.assertEqual(current[config_map], legacy[config_map])
                hcl = current[config_map]["data"]["extraconfig-from-values.hcl"]
                for placeholder in ("HOST_IP", "POD_IP", "HOSTNAME", "API_ADDR", "TRANSIT_ADDR", "RAFT_ADDR"):
                    self.assertNotIn(placeholder, hcl)

                stateful_set = "StatefulSet", "openbao"
                before = legacy[stateful_set]["spec"]["template"]["spec"]
                after = current[stateful_set]["spec"]["template"]["spec"]
                self.assertFalse(after.get("shareProcessNamespace"))
                old_server, = (c for c in before["containers"] if c["name"] == "openbao")
                new_server, = (c for c in after["containers"] if c["name"] == "openbao")
                self.assertEqual(old_server["command"], ["/bin/sh", "-ec"])
                self.assertIn("/tmp/storageconfig.hcl", old_server["args"][0])
                self.assertIn("kill -SIGTERM $(pidof bao)", old_server["lifecycle"]["preStop"]["exec"]["command"][-1])
                self.assertEqual(new_server["command"], ["/usr/bin/bao"])
                self.assertEqual(new_server["args"], ["server", "-config=/openbao/config/extraconfig-from-values.hcl"])
                self.assertEqual(new_server["lifecycle"]["preStop"], {"sleep": {"seconds": 5}})

                self.assertNotIn("runtimeClassName", before)
                self.assertEqual(after["runtimeClassName"], "iori-openbao")
                self.assertEqual(current["RuntimeClass", "iori-openbao"]["handler"], "iori-openbao")
                before["runtimeClassName"] = after["runtimeClassName"]
                old_server["command"] = new_server["command"]
                old_server["args"] = new_server["args"]
                old_server["lifecycle"]["preStop"] = new_server["lifecycle"]["preStop"]
                self.assertNotIn("startupProbe", old_server)
                self.assertEqual(new_server["startupProbe"], {
                    "httpGet": {"scheme": "HTTPS", "path": "/v1/sys/health", "port": 8200},
                    "periodSeconds": 5, "timeoutSeconds": 3, "failureThreshold": 60,
                })
                old_server["startupProbe"] = new_server["startupProbe"]
                self.assertEqual(current, legacy)

    def test_openbao_v78_rejects_unsupported_server_profiles(self):
        for override in (
            {"server": {"extraArgs": "-log-level=debug"}},
            {"server": {"standalone": {"config": 'listener "tcp" { address = "POD_IP:8200" }'}}},
            {"server": {"dev": {"enabled": True}}},
            {"server": {"ha": {"enabled": True}}},
            {"server": {"enabled": False}},
            {"global": {"externalBaoAddr": "https://openbao.example.invalid:8200"}},
            {"server": {"shareProcessNamespace": True}},
            {"server": {"readinessProbe": {"path": ""}}},
            {"server": {"livenessProbe": {"enabled": True, "execCommand": ["/bin/sh", "-ec", "bao status"]}}},
        ):
            with self.subTest(override=override):
                self.render_openbao(openbao={"ioriAdapterImage": IMAGE, **override},
                                    error="Iori OpenBao v78 requires the pinned standalone HCL")

    def test_openbao_v78_native_direct_start_shutdown_and_restart(self):
        binary = os.environ.get("IORI_TEST_OPENBAO_2_7_3")
        if not binary:
            self.skipTest("set IORI_TEST_OPENBAO_2_7_3 to the pinned OpenBao server binary")
        binary = Path(binary).resolve(strict=True)
        version = subprocess.run([binary, "version"], capture_output=True, text=True, check=True, timeout=5)
        self.assertRegex(version.stdout, r"^OpenBao v2\.7\.3\b")

        docs = self.render_openbao()
        pod = docs["StatefulSet", "openbao"]["spec"]["template"]["spec"]
        server, = (c for c in pod["containers"] if c["name"] == "openbao")
        self.assertEqual(server["command"], ["/usr/bin/bao"])
        self.assertEqual(server["args"], ["server", "-config=/openbao/config/extraconfig-from-values.hcl"])
        hcl = docs["ConfigMap", "openbao-config"]["data"]["extraconfig-from-values.hcl"]

        with TemporaryDirectory(prefix="iori-openbao-direct-") as directory:
            root = Path(directory)
            with socket.socket() as first, socket.socket() as second:
                first.bind(("127.0.0.1", 0))
                second.bind(("127.0.0.1", 0))
                public_port, renewal_port = first.getsockname()[1], second.getsockname()[1]
            certificate, key, pem_file = (root / name for name in ("tls.crt", "tls.key", "tls.pem"))
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", str(key), "-out", str(certificate), "-days", "1",
            ], check=True, capture_output=True, timeout=5)
            pem_file.write_bytes(certificate.read_bytes() + key.read_bytes())
            tls = ssl.create_default_context(cafile=certificate)
            (root / "audit").mkdir(mode=0o700)

            # Map the Pod's mounts and listeners to private test files and loopback ports.
            for old, fixture_value in {
                "/bao/data/storage": root / "storage",
                "/bao/audit/private/events.jsonl": root / "audit/events.jsonl",
                "/var/run/iori/openbao-listener/tls.pem": pem_file,
                "/etc/iory-tls/tls.crt": certificate,
                "/etc/iory-tls/tls.key": key,
                "0.0.0.0:8200": f"127.0.0.1:{public_port}",
                "127.0.0.1:8216": f"127.0.0.1:{renewal_port}",
            }.items():
                self.assertIn(f'"{old}"', hcl)
                hcl = hcl.replace(f'"{old}"', f'"{fixture_value}"')
            config = root / "extraconfig-from-values.hcl"
            config.write_text(hcl)
            config.chmod(0o400)

            def request(path, payload=None, port=public_port):
                connection = HTTPSConnection("127.0.0.1", port, timeout=1, context=tls)
                try:
                    if payload is None:
                        connection.request("GET", path)
                    else:
                        connection.request("PUT", path, json.dumps(payload), {"Content-Type": "application/json"})
                    response = connection.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    connection.close()

            def healthy_response(process, port):
                deadline = time.monotonic() + 10
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        return request("/v1/sys/health", port=port)
                    except (ConnectionRefusedError, TimeoutError):
                        time.sleep(0.05)
                self.fail(f"OpenBao health endpoint did not start, process status {process.poll()}")

            @contextmanager
            def running():
                process = subprocess.Popen(
                    [binary, server["args"][0], f"-config={config}"], cwd=root,
                    env={"BAO_API_ADDR": f"https://127.0.0.1:{public_port}"},
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                try:
                    yield process
                    process.terminate()
                    self.assertEqual(process.wait(timeout=10), 0)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)

            with running() as process:
                for port in (public_port, renewal_port):
                    status, body = healthy_response(process, port)
                    self.assertEqual(status, 501)
                    self.assertFalse(body["initialized"])
                status, seal = request("/v1/sys/init", {"secret_shares": 1, "secret_threshold": 1})
                self.assertEqual(status, 200)
                share = seal["keys_base64"][0]
                status, body = request("/v1/sys/unseal", {"key": share})
                self.assertEqual(status, 200)
                self.assertFalse(body["sealed"])
                self.assertEqual(request("/v1/sys/health")[0], 200)

            with running() as process:
                status, body = healthy_response(process, public_port)
                self.assertEqual(status, 503)
                self.assertTrue(body["initialized"])
                status, body = request("/v1/sys/unseal", {"key": share})
                self.assertEqual(status, 200)
                self.assertFalse(body["sealed"])
                self.assertEqual(request("/v1/sys/health", port=renewal_port)[0], 200)

    def test_openbao_rejects_crossed_certificate_profiles_before_startup(self):
        for server, trust_profile in (("iori-database", "iori-base"), ("iori-base", "iori-database")):
            with self.subTest(server=server, trust=trust_profile):
                self.render_openbao(server, trust_profile=trust_profile,
                                    error="openbao and trust-manager certificateProfile must match")

    def test_openbao_database_v2_extends_the_platform_pod(self):
        docs = self.render_openbao("iori-database")
        self.assertEqual(docs["ClusterRole", "openbao-public-ca-namespaces"]["rules"], [{
            "apiGroups": [""], "resources": ["namespaces"],
            "resourceNames": ["prt-cnpg", "prt-envoy", "prt-iori", "prt-kaname", "prt-kyverno", "prt-openbao"], "verbs": ["get"],
        }])
        ca_guard = docs["ValidatingAdmissionPolicy", "openbao-consumer-cas"]["spec"]
        self.assertIn("iori-cnpg-server-ca", ca_guard["matchConditions"][0]["expression"])
        self.assertIn("iori-cnpg-server-ca", next(v for v in ca_guard["variables"] if v["name"] == "destination")["expression"])
        name = "openbao-platform-controller"
        self.assertNotIn(("Service", name), docs)
        self.assertEqual(docs["NetworkPolicy", name]["spec"]["ingress"], [])
        pod = docs["Deployment", name]["spec"]["template"]["spec"]
        authority = next(v for v in pod["volumes"] if v["name"] == "database-v2")["projected"]["sources"]
        self.assertIn({"configMap": {"name": "openbao-database-v2-runtime", "optional": True}}, authority)
        self.assertTrue(all(source["secret"]["optional"] for source in authority if "secret" in source))
        self.assertEqual({doc["metadata"]["name"] for (kind, _), doc in docs.items()
                          if kind == "Certificate" and "platform-database" in doc["metadata"]["name"]},
                         {"tls-openbao-platform-database-client", "tls-openbao-platform-database-server"})
        agent = docs["ConfigMap", name + "-agent"]["data"]["database-v2.hcl"]
        self.assertIn("database-v2/grant-seed/v1", agent)
        self.assertIn("database-v2/enrollment-lease-seed/v1", agent)
        self.assertNotIn("database-v2/close-seed", agent)
        self.assertNotIn("iori://kind/iori-database-current-audit", json.dumps(pod))
        self.assertNotIn("tls-openbao-platform-database-server", json.dumps(authority))
        self.assertFalse(any(port["containerPort"] == 21443 for stage in ("containers", "initContainers")
                             for c in pod.get(stage, []) for port in c.get("ports", [])))
        server = docs["StatefulSet", "openbao"]["spec"]["template"]["spec"]
        maintainer, = [c for c in server["containers"] if c["name"] == "openbao-tls"]
        self.assertIn({"name": "IORI_OPENBAO_NATIVE_AUDIT_PROFILE", "value": "/var/run/iori/openbao-native-audit/audit.json"}, maintainer["env"])
        self.assertIn({"name": "audit", "mountPath": "/bao/audit", "readOnly": True}, maintainer["volumeMounts"])
        self.assertNotIn("hook-access", {m["name"] for m in maintainer["volumeMounts"]})
        self.assertEqual(docs["Service", "openbao-native-audit"]["spec"]["ports"], [
            {"name": "native-audit", "port": 22443, "targetPort": 22443, "protocol": "TCP"},
        ])
        self.assert_rbac_binding(docs, "RoleBinding", "openbao-native-audit-client", "Role",
                                 {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"})
        self.assertEqual(docs["Role", "openbao-native-audit-client"]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["openbao-native-audit-client"], "verbs": ["get", "patch"]},
        ])

    def test_migration_stage_uses_only_the_platform_peers(self):
        def openbao_inputs(profile):
            return {"ioriAdapterImage": IMAGE, "server": {"extraEnvironmentVars": {
                "IORI_CERTIFICATE_PROFILE": profile, "IORI_NATIVE_JOBS": "true",
            }}}

        platform = "openbao-platform-controller"
        bao = self.render_openbao("iori-database", openbao=openbao_inputs("iori-database"))
        base = self.render_openbao(openbao=openbao_inputs("iori-base"))
        self.assertNotIn(("Service", platform), base)
        base_pod = base["Deployment", platform]["spec"]["template"]["spec"]
        self.assertNotIn("migration-stage", {volume["name"] for volume in base_pod["volumes"]})
        stage = {"name": "migration-stage", "port": 21444, "targetPort": "migration-stage", "protocol": "TCP"}
        self.assertIn(stage, bao["Service", platform]["spec"]["ports"])
        pod = bao["Deployment", platform]["spec"]["template"]["spec"]
        controller, = pod["initContainers"]
        self.assertEqual(controller["name"], "controller")
        self.assertEqual(controller["restartPolicy"], "Always")
        self.assertEqual(controller["startupProbe"]["httpGet"]["path"], "/readyz")
        self.assertEqual([c["name"] for c in pod["containers"]], ["openbao-database-v2-agent"])
        self.assertIn({"name": "IORI_NATIVE_JOBS", "value": "true"}, controller["env"])
        self.assertIn({"name": "IORI_CNPG_MIGRATION_STAGE_PROFILE",
                       "value": "/var/run/iori/cnpg-migration-stage/profile.json"}, controller["env"])
        projected, = [v["projected"] for v in pod["volumes"] if v["name"] == "migration-stage"]
        self.assertEqual({v["serviceAccountToken"]["audience"] for v in projected["sources"] if "serviceAccountToken" in v},
                         {"iori://kind/iori-db-migration-stage-reader", "iori://kind/iori-db-migration-stage-issuer"})
        mounted = applications.secret_sources(pod, "migration-stage")
        self.assertEqual(set(mounted), {"tls-openbao-platform-to-iori-postgres-client"})
        self.assertTrue(all("ca.key" != item["key"] for item in mounted["tls-openbao-platform-to-iori-postgres-client"]))
        proxy_peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
                      "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-proxy",
                                                       "app.kubernetes.io/instance": "iori-proxy"}}}
        policy = bao["NetworkPolicy", platform]["spec"]
        self.assertIn({"from": [proxy_peer], "ports": [{"protocol": "TCP", "port": 21444}]}, policy["ingress"])
        self.assertIn({"to": [proxy_peer], "ports": [{"protocol": "TCP", "port": 10443}]}, policy["egress"])
        self.assertIn({"to": [{
            "namespaceSelector": proxy_peer["namespaceSelector"],
            "podSelector": {"matchLabels": {"cnpg.io/cluster": "iori-postgres", "cnpg.io/podRole": "instance",
                                            "cnpg.io/instanceRole": "primary"}},
        }], "ports": [{"protocol": "TCP", "port": 5432}]}, policy["egress"])

    def test_iori_without_enrolled_migration_issuers_has_no_stage_or_wal_access(self):
        values = self.iori_inputs() | {"nativeJobs": {"enabled": True}}
        self.publish_native_job_key()
        self.publish_database_endpoints()
        iori = self.render_database_qualification(values)
        policy = iori["NetworkPolicy", "iori-proxy"]["spec"]
        self.assertFalse(any(port["port"] == 21444 for rule in policy["egress"] for port in rule["ports"]))
        wal, = [rule for rule in policy["ingress"] if rule["ports"] == [{"protocol": "TCP", "port": "postgres-wal"}]]
        self.assertNotIn("openbao-platform-controller", json.dumps(wal))
        for (kind, _), doc in iori.items():
            if kind == "ConfigMap":
                config = json.loads(doc.get("data", {}).get("config.json", "{}"))
                self.assertNotIn("migrationStageIssuer", config.get("allowedCallers", {}))

    def test_openbao_leaves_the_cnpg_writer_fence_to_the_api(self):
        docs = self.render_openbao("iori-database")
        name = "openbao-platform-controller"
        self.assertNotIn(("ConfigMap", "openbao-cnpg-writer-fence"), docs)
        self.assertNotIn(("Certificate", "tls-iori-cnpg-operator-fence-signer"), docs)
        self.assertNotIn(("Issuer", "bao-iori-cnpg-operator-fence-signing"), docs)
        self.assertNotIn(("Service", name), docs)
        self.assertFalse(any(port.get("port") == 20447 or port.get("targetPort") == 20447
                             for (kind, _), resource in docs.items() if kind == "Service"
                             for port in resource["spec"]["ports"]))
        pod = docs["Deployment", name]["spec"]["template"]["spec"]
        self.assertFalse(any(v["name"] == "cnpg-writer-fence" for v in pod["volumes"]))
        self.assertFalse(any(port["port"] == 20447 for rule in docs["NetworkPolicy", name]["spec"]["ingress"]
                             for port in rule["ports"]))

    def test_gateway_oauth_network_path(self):
        iori = self.render("iori", values=self.iori_inputs())
        bao = self.render_openbao()
        gateway = iori["StatefulSet", "iori-gateway"]["spec"]["template"]
        server = bao["StatefulSet", "openbao"]["spec"]["template"]
        self.assertEqual(gateway["spec"]["serviceAccountName"], "kacho-iori-gateway")
        self.assertFalse(gateway["spec"].get("initContainers"))
        self.assertFalse(gateway["spec"]["automountServiceAccountToken"])
        self.assertCountEqual([v["name"] for v in gateway["spec"]["volumes"]], ["gateway", "metrics-registry"])
        acceptance.verify_metrics_reader(gateway["spec"], "iori-gateway")
        self.assertNotIn("serviceAccountToken", json.dumps(gateway["spec"]["volumes"]))
        for kind in ("Role", "RoleBinding"):
            self.assertNotIn((kind, "kacho-iori-gateway"), iori)
        gateway_labels = {"app.kubernetes.io/name": "iori-gateway", "app.kubernetes.io/instance": "iori-gateway"}
        server_labels = {"app.kubernetes.io/name": "openbao", "app.kubernetes.io/instance": "openbao",
                         "component": "server"}
        for labels, pod in ((gateway_labels, gateway), (server_labels, server)):
            self.assertLessEqual(labels.items(), pod["metadata"]["labels"].items())

        def assert_path(doc, policy, direction, local, peer_namespace, remote, *, granted=True):
            spec = doc["NetworkPolicy", policy]["spec"]
            self.assertEqual(spec["podSelector"], {"matchLabels": local})
            self.assertIn(direction.title(), spec["policyTypes"])
            target = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": peer_namespace}},
                      "podSelector": {"matchLabels": remote}}
            key = "from" if direction == "ingress" else "to"
            grants = [rule["ports"] for rule in spec[direction] if target in rule.get(key, [])]
            self.assertEqual(grants, [[{"protocol": "TCP", "port": 8200}]] if granted else [])

        controller_labels = {"app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller"}
        controller = iori["Deployment", "iori-controller"]["spec"]["template"]
        self.assertLessEqual(controller_labels.items(), controller["metadata"]["labels"].items())
        self.assertEqual(controller["spec"]["serviceAccountName"], "iori-controller")
        assert_path(iori, "iori-controller", "egress", controller_labels, "prt-openbao", server_labels)
        assert_path(bao, "openbao-iori-ingress", "ingress", server_labels, "prt-iori", controller_labels)
        assert_path(iori, "iori-gateway", "egress", gateway_labels, "prt-openbao", server_labels, granted=False)
        assert_path(bao, "openbao-iori-ingress", "ingress", server_labels, "prt-iori", gateway_labels, granted=False)
        self.assertNotIn("iori-oauth-initializer", json.dumps(bao["NetworkPolicy", "openbao-iori-ingress"]))

    def test_openbao(self):
        expected_bundles = trust_bundle_plan(self.inventory)
        docs = self.render_openbao()
        self.assert_system_webhook_trust(docs, self.inventory, (23, 61))
        self.assertIn(("StatefulSet", "openbao"), docs)
        self.assertNotIn(("Service", "openbao-native-audit"), docs)
        pod = docs["StatefulSet", "openbao"]["spec"]["template"]["spec"]
        maintainer, = [c for c in pod["containers"] if c["name"] == "openbao-tls"]
        self.assertNotIn("audit", {m["name"] for m in maintainer["volumeMounts"]})
        for name in ("openbao-ca", "openbao-pki", "openbao-bootstrap-ca"):
            self.assertNotIn(("ConfigMap", name), docs)
        self.assertFalse(docs["ConfigMap", "openbao-iori-jwt-bootstrap"].get("data"))
        self.assertIn(("Deployment", "openbao-platform-controller"), docs)
        self.assertNotIn(("Job", "openbao-authorization-controller"), docs)
        self.assertFalse([name for kind, name in docs if kind == "Bundle"])
        self.assertNotIn("trust-projection-client", expected_bundles)
        self.assertNotIn("trust-application-publisher-server", expected_bundles)
        self.assertEqual(expected_bundles["trust-application-publisher-client"][1], ["prt-iori", "prt-oci-publish", "prt-openbao"])
        self.assertEqual(expected_bundles["trust-iori-signing"][1], ["prt-iori", "prt-kaname", "prt-openbao"])
        self.assertEqual(expected_bundles["bao-certificates-trust"], (KANAME_POSTGRES_CA, ["prt-kaname", "prt-openbao"]))
        plan = docs["ConfigMap", "openbao-trust-plan"]
        self.assertEqual(plan["metadata"]["namespace"], "prt-openbao")
        self.assertIs(plan["immutable"], True)
        self.assertEqual(set(plan["data"]), {"distribution.json"})
        distribution = plan["data"]["distribution.json"]
        self.assertEqual(plan["metadata"]["annotations"]["iori.pro-robotech.io/distribution-sha256"],
                         sha256(distribution.encode("utf-8")).hexdigest())
        trust_keys = {key for key, _ in expected_bundles.values()}
        self.assertEqual({key for key, _ in trust_bundle_plan(self.full_inventory).values()} - trust_keys,
                         INACTIVE_CA_KEYS)
        controller = docs["Deployment", "openbao-platform-controller"]["spec"]["template"]["spec"]
        self.assertIn({"name": "trust-plan", "configMap": {"name": "openbao-trust-plan",
                                                          "items": [{"key": "distribution.json", "path": "distribution.json"}]}},
                      controller["volumes"])
        self.assertEqual([(container["name"], mount)
                          for container in controller["containers"] + controller.get("initContainers", [])
                          for mount in container.get("volumeMounts", []) if mount["name"] == "trust-plan"],
                         [("controller", {"name": "trust-plan", "mountPath": "/var/run/iori/trust-plan", "readOnly": True})])
        projected = next(v for v in controller["volumes"] if v["name"] == "consumer-ca")["projected"]["sources"]
        self.assertEqual(projected, [
            {"configMap": {"name": "openbao-iori-jwt-bootstrap", "optional": True,
                           "items": [{"key": "openbao-pki.sha256", "path": "openbao-pki.sha256"}]}},
            *({"configMap": {"name": bundle, "optional": True, "items": [{
                "key": key if key == KANAME_POSTGRES_CA else "ca.crt", "path": key,
            }]}}
              for key, bundle in sorted((key, name) for name, (key, targets) in expected_bundles.items()
                                        if "prt-openbao" in targets)),
        ])
        publisher = "openbao-platform-controller"
        serving_ca = "openbao-serving-ca"
        namespace_reader = "openbao-public-ca-namespaces"
        subject = {"kind": "ServiceAccount", "name": publisher, "namespace": "prt-openbao"}
        self.assertEqual(controller["serviceAccountName"], publisher)
        self.assertEqual(docs["Role", serving_ca]["rules"], [{
            "apiGroups": [""], "resources": ["secrets"], "resourceNames": [serving_ca],
            "verbs": ["get", "patch", "create"],
        }])
        self.assert_rbac_binding(docs, "RoleBinding", serving_ca, "Role", subject)
        self.assertEqual(docs["ClusterRole", namespace_reader]["rules"], [{
            "apiGroups": [""], "resources": ["namespaces"],
            "resourceNames": ["prt-envoy", "prt-iori", "prt-kaname", "prt-kyverno", "prt-openbao"], "verbs": ["get"],
        }])
        self.assert_rbac_binding(docs, "ClusterRoleBinding", namespace_reader, "ClusterRole", subject)

        vault = docs["Issuer", "bao-managed-https-issuer-client"]["spec"]["vault"]
        self.assertEqual(vault["server"], "https://openbao.prt-openbao.svc.cluster.local:8200")
        self.assertEqual(vault["caBundleSecretRef"], {"name": serving_ca, "key": "ca.crt"})
        self.assertNotIn("caBundle", vault)
        bootstrap = docs["Issuer", "bao-openbao-server"]["spec"]["vault"]
        self.assertEqual(bootstrap["caBundleSecretRef"], {"name": "openbao-tls", "key": "tls.crt"})
        self.assertNotIn(("Issuer", "iori-kind-openbao-ca"), docs)
        self.assertNotIn(("Certificate", "tls-openbao-bootstrap-ca"), docs)
        initial = docs["Certificate", "tls-openbao-bootstrap-server"]["spec"]
        self.assertEqual(initial["issuerRef"]["name"], "iori-kind-selfsigned")
        self.assertFalse(initial["isCA"])
        self.assertEqual(initial["privateKey"]["rotationPolicy"], "Always")

        bootstrap_sources = next(v for v in controller["volumes"] if v["name"] == "openbao-bootstrap")["projected"]["sources"]
        self.assertIn({"secret": {"name": serving_ca, "optional": True,
                                  "items": [{"key": "ca.crt", "path": "serving-issuer.crt"}]}}, bootstrap_sources)
        self.assertNotIn("tls.key", json.dumps(bootstrap_sources))
        targets = json.loads(docs["ConfigMap", "bao-certificate-publication"]["data"]["certificates.json"])["certificates"]
        self.assertEqual(targets["openbao-server"], {"name": "tls-openbao-server", "secretName": "tls-openbao-server"})
        guard = docs["ValidatingAdmissionPolicy", "iori-public-trust"]["spec"]
        self.assertEqual(guard["failurePolicy"], "Fail")
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", "iori-public-trust"]["spec"],
                         {"policyName": "iori-public-trust", "validationActions": ["Deny"]})
        self.assertIn("system:serviceaccount:prt-openbao:openbao", guard["validations"][0]["expression"])
        self.assertIn("system:serviceaccount:prt-trust-manager:trust-manager", guard["validations"][1]["expression"])
        self.assertIn(f"size(object.data) == {len(trust_keys)}", guard["validations"][0]["expression"])
        for key in trust_keys:
            self.assertIn(f"'{key}' in object.data", guard["validations"][0]["expression"])
        for key in INACTIVE_CA_KEYS:
            self.assertNotIn(f"'{key}' in object.data", guard["validations"][0]["expression"])
        for name in expected_bundles:
            self.assertIn(f'"{name}"', guard["matchConditions"][0]["expression"])
        finalizers = "trust-manager-platform-owners"
        self.assertEqual(docs["ClusterRole", finalizers]["rules"], [{
            "apiGroups": ["trust.cert-manager.io"], "resources": ["bundles/finalizers"],
            "verbs": ["update"], "resourceNames": sorted(expected_bundles),
        }])
        self.assert_rbac_binding(docs, "ClusterRoleBinding", finalizers, "ClusterRole", TRUST_MANAGER_SUBJECT)
        bundle_guard = "openbao-trust-bundles"
        self.assertEqual(docs["ClusterRole", bundle_guard]["rules"], [
            {"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles"],
             "resourceNames": sorted(expected_bundles), "verbs": ["get", "patch", "create"]},
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"],
             "resourceNames": [finalizers], "verbs": ["get"]},
            {"apiGroups": ["admissionregistration.k8s.io"], "resources": ["validatingwebhookconfigurations"],
             "resourceNames": ["trust-manager"], "verbs": ["get"]},
        ])
        self.assert_rbac_binding(docs, "ClusterRoleBinding", bundle_guard, "ClusterRole", subject)
        policy = docs["ValidatingAdmissionPolicy", bundle_guard]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertEqual(policy["paramKind"], {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole"})
        self.assertEqual(policy["matchConstraints"], {"matchPolicy": "Exact", "resourceRules": [{
            "apiGroups": ["trust.cert-manager.io"], "apiVersions": ["v1alpha1"],
            "operations": ["CREATE", "UPDATE"], "resources": ["bundles"], "scope": "Cluster",
        }]})
        self.assertEqual(policy["matchConditions"], [{"name": publisher,
                         "expression": f"request.userInfo.username == 'system:serviceaccount:prt-openbao:{publisher}'"}])
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", bundle_guard]["spec"], {
            "policyName": bundle_guard, "paramRef": {"name": finalizers, "parameterNotFoundAction": "Deny"},
            "validationActions": ["Deny"],
        })
        maps = {v["name"]: json.loads(v["expression"]) for v in policy["variables"] if v["name"] != "metadata"}
        self.assertEqual(maps["sources"], {name: key for name, (key, _) in expected_bundles.items()})
        self.assertEqual(maps["targets"], {
            name: key if key == KANAME_POSTGRES_CA else "ca.crt" for name, (key, _) in expected_bundles.items()})
        self.assertEqual(maps["destinations"], {key: consumers for key, consumers in expected_bundles.values()})
        policies = {name: acceptance.managed_https_issuer_admission_digest(obj["spec"])
                    for (kind, name), obj in docs.items()
                    if kind == "ValidatingAdmissionPolicy" and name.startswith("managed-https-issuer-")}
        self.assertEqual(policies, acceptance.MANAGED_HTTPS_ISSUER_POLICY_DIGESTS)
        for name in policies:
            self.assertEqual(docs["ValidatingAdmissionPolicyBinding", name]["spec"],
                             {"policyName": name, "validationActions": ["Deny"]})

    def test_openbao_database_system_webhook_trust(self):
        docs = self.render_openbao("iori-database")
        self.assert_system_webhook_trust(docs, self.database_inventory, (24, 67), cnpg_audit=True)

    def test_cert_manager(self):
        docs = self.render("cert-manager")
        self.assertIn(("Deployment", "cert-manager"), docs)
        self.assertIn(("Deployment", "cert-manager-cainjector"), docs)

    def test_trust_manager(self):
        docs = self.render("trust-manager")
        self.assertNotIn(("Pod", "trust-manager-startupapicheck"), docs)
        self.assertNotIn(("NetworkPolicy", "trust-manager-startupapicheck"), docs)
        self.assertFalse([name for (_, name), doc in docs.items()
                          if doc["metadata"].get("annotations", {}).get("helm.sh/hook") == "post-install"])
        crd_doc = docs["CustomResourceDefinition", "bundles.trust.cert-manager.io"]
        self.assertEqual(crd_doc["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
        crd = crd_doc["spec"]
        self.assertEqual(crd["scope"], "Cluster")
        self.assertEqual(crd["group"], "trust.cert-manager.io")
        self.assertEqual(crd["names"]["kind"], "Bundle")
        self.assertTrue(any(version["name"] == "v1alpha1" and version["served"] and version["storage"]
                            for version in crd["versions"]))
        deployment = docs["Deployment", "trust-manager"]["spec"]
        self.assertEqual(deployment["replicas"], 1)
        pod = deployment["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "trust-manager")
        self.assertTrue(pod["automountServiceAccountToken"])
        self.assertEqual(pod["nodeSelector"], {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"})
        self.assertFalse(pod.get("initContainers"))
        self.assertFalse(docs["ServiceAccount", "trust-manager"]["automountServiceAccountToken"])
        container, = pod["containers"]
        self.assertEqual(container["image"], TRUST_MANAGER_IMAGE)
        self.assertEqual(container["volumeMounts"], [{"mountPath": "/tls", "name": "tls", "readOnly": True}])
        self.assertEqual(pod["volumes"], [{"name": "tls", "secret": {"defaultMode": 0o644, "secretName": "trust-manager-tls"}}])
        flags = container["args"]
        for flag in ("--trust-namespace=prt-trust-manager", "--filter-expired-certificates=true",
                     "--filter-non-ca-certs=true", "--leader-elect=false", "--webhook-certificate-dir=/tls"):
            self.assertIn(flag, flags)
        self.assertFalse(any(flag.startswith(("--secret-targets-enabled", "--default-package-location")) for flag in flags))

        self.assertEqual({(kind, name) for kind, name in docs
                          if kind in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"}}, {
            ("ClusterRole", "trust-manager"), ("ClusterRoleBinding", "trust-manager"),
            ("Role", "trust-manager"), ("RoleBinding", "trust-manager"),
            ("Role", "openbao-trust-source"), ("RoleBinding", "openbao-trust-source"),
        })
        self.assertEqual(docs["ClusterRole", "trust-manager"]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps", "namespaces"], "verbs": ["get", "list", "watch"]},
            {"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles"], "verbs": ["get", "list", "watch"]},
            {"apiGroups": ["trust.cert-manager.io"], "resources": ["bundles/status"], "verbs": ["patch"]},
            {"apiGroups": ["", "events.k8s.io"], "resources": ["events"], "verbs": ["create", "patch"]},
        ])
        self.assertEqual(docs["Role", "trust-manager"]["rules"], [
            {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"]},
        ])
        self.assert_rbac_binding(docs, "ClusterRoleBinding", "trust-manager", "ClusterRole", TRUST_MANAGER_SUBJECT)
        self.assert_rbac_binding(docs, "RoleBinding", "trust-manager", "Role", TRUST_MANAGER_SUBJECT)

        self.assertEqual(docs["ConfigMap", "openbao-trust-source"], {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "openbao-trust-source", "namespace": TRUST_MANAGER_NAMESPACE,
                         "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"meta.helm.sh/release-name": "trust-manager",
                                         "meta.helm.sh/release-namespace": TRUST_MANAGER_NAMESPACE}},
        })
        self.assertEqual(docs["Role", "openbao-trust-source"]["rules"], [{
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["openbao-trust-source"],
            "verbs": ["get", "patch"],
        }])
        self.assert_rbac_binding(docs, "RoleBinding", "openbao-trust-source", "Role",
                                 {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"})

        self.assertEqual(docs["Issuer", "trust-manager"]["spec"], {"selfSigned": {}})
        certificate = docs["Certificate", "trust-manager"]["spec"]
        self.assertEqual(certificate["secretName"], "trust-manager-tls")
        self.assertEqual(certificate["dnsNames"], ["trust-manager.prt-trust-manager.svc"])
        self.assertEqual(certificate["issuerRef"], {"name": "trust-manager", "kind": "Issuer", "group": "cert-manager.io"})
        self.assertEqual(certificate["secretTemplate"]["annotations"], {"cert-manager.io/allow-direct-injection": "true"})
        webhook = docs["ValidatingWebhookConfiguration", "trust-manager"]
        self.assertEqual(webhook["metadata"]["annotations"]["cert-manager.io/inject-ca-from-secret"],
                         "prt-trust-manager/trust-manager-tls")
        handler, = webhook["webhooks"]
        self.assertEqual(handler["failurePolicy"], "Fail")
        self.assertEqual(handler["rules"], [{"apiGroups": ["trust.cert-manager.io"], "apiVersions": ["v1alpha1"],
                                             "operations": ["CREATE", "UPDATE"], "resources": ["bundles"]}])
        service = docs["Service", "trust-manager"]["spec"]
        self.assertEqual(service["selector"], {"app": "trust-manager"})
        self.assertEqual(service["ports"], [{"name": "webhook", "port": 443, "targetPort": 6443, "protocol": "TCP"}])
        self.assertEqual(handler["clientConfig"], {"service": {
            "name": "trust-manager", "namespace": TRUST_MANAGER_NAMESPACE,
            "path": "/validate-trust-cert-manager-io-v1alpha1-bundle",
        }})

    def test_cnpg(self):
        docs = self.render("cnpg")
        self.assertIn(("Deployment", "cnpg"), docs)
        operator = docs["Deployment", "cnpg"]["spec"]["template"]["spec"]["containers"][0]
        scopes = [item["value"] for item in operator["env"] if item["name"] == "WATCH_NAMESPACE"]
        self.assertEqual(scopes, ["prt-iori,prt-kaname,prt-cnpg"])
        self.assert_system_webhook_certificate(
            docs, "prt-cnpg", "cnpg-webhook", "tls-cnpg-webhook-server", "cnpg-webhook-cert",
            ["cnpg-webhook-service.prt-cnpg.svc", "cnpg-webhook-service.prt-cnpg.svc.cluster.local"],
        )
        for kind, name in (("MutatingWebhookConfiguration", "cnpg-mutating-webhook-configuration"),
                           ("ValidatingWebhookConfiguration", "cnpg-validating-webhook-configuration")):
            annotations = docs[kind, name]["metadata"]["annotations"]
            self.assertEqual(annotations["cert-manager.io/inject-ca-from"], "prt-cnpg/tls-cnpg-webhook-server")

    def test_system_webhook_inventory_rejects_invalid_root_roles(self):
        inventory_path = "files/platform/inventory.yaml"
        packaged_members = charts.members
        inventory = yaml.safe_load(packaged_members(SOURCE, PLAN["cnpg"])[inventory_path])
        role = "cnpg-webhook"
        namespace = "prt-cnpg"
        location = f"bao-certificates inventory {namespace}/{role}"
        profile_error = "requires the pinned webhook namespace, system issuer and a DNS-only server profile"

        def render_invalid(profiles, error):
            def members(*args, **kwargs):
                files = packaged_members(*args, **kwargs)
                files[inventory_path] = yaml.safe_dump(profiles).encode()
                return files

            with patch.object(charts, "members", side_effect=members):
                self.render("cnpg", error=error)

        for description, changes in (
            ("intermediate issuer", {"authority": role}), ("client auth", {"usage": "client auth"}),
            ("dual usage", {"controlPlane": True}), ("no DNS SAN", {"dnsNames": []}),
            ("URI SAN", {"uris": ["spiffe://iori-kind.local/owners/cnpg"]}),
            ("IP SAN", {"ipAddresses": ["192.0.2.42"]}), ("common name", {"commonName": role}),
            ("invalid certificate name", {"certificateName": "cnpg-webhook"}),
        ):
            with self.subTest(case=description):
                profiles = deepcopy(inventory)
                profiles[namespace]["certificates"][role].update(changes)
                error = ("certificateName must be a lowercase DNS name with the tls- prefix"
                         if "certificateName" in changes else profile_error)
                render_invalid(profiles, f"{location} {error}")

        for description, new_namespace, new_role, error in (
            ("foreign role", namespace, "foreign-webhook",
             f"bao-certificates inventory {namespace}/foreign-webhook {profile_error}"),
            ("wrong namespace", "prt-kyverno", role, f"bao-certificates inventory prt-kyverno/{role} {profile_error}"),
            ("missing webhook", None, None, "the system issuer requires all four platform webhooks"),
        ):
            with self.subTest(case=description):
                profiles = deepcopy(inventory)
                certificate = profiles[namespace]["certificates"].pop(role)
                if new_namespace is not None:
                    profiles[new_namespace]["certificates"][new_role] = certificate
                render_invalid(profiles, error)

    def test_system_webhook_trust_rejects_missing_or_replaced_root(self):
        documents = self.server.documents
        anchors = self.pki["data"]
        for description, data in (
            ("missing system CA", {key: pem for key, pem in anchors.items() if key != "root.crt"}),
            ("legacy system CA key", {**anchors, "root.ca.crt": anchors["root.crt"]}),
            ("legacy webhook CA key", {**anchors, "cnpg-webhook.ca.crt": trust.pem("cnpg-webhook")}),
        ):
            with self.subTest(case=description):
                trust.install(documents, fixture.UID, data)
                self.render("cnpg", error="openbao-trust-source has unexpected public CA keys")

        trust.install(documents, fixture.UID, anchors)
        path = trust.TARGETS + "trust-openbao-root"
        target = documents.pop(path)
        self.render("cnpg", error="expected the current trust-manager Bundle target prt-openbao/trust-openbao-root")
        documents[path] = target
        wrong = anchors["openbao-server.ca.crt"]
        target["data"]["ca.crt"] = wrong
        target["metadata"]["annotations"]["trust.cert-manager.io/hash"] = sha256(wrong.encode()).hexdigest()
        self.render("cnpg", error="Bundle trust-openbao-root does not match the single sealed CA for root.crt")

    def test_public_trust_rejects_foreign_owner_and_issuer(self):
        annotations = self.pki["metadata"]["annotations"]
        annotations["meta.helm.sh/release-name"] = "openbao-materials"
        self.render("cnpg", error="owned by Helm release trust-manager")
        annotations["meta.helm.sh/release-name"] = "trust-manager"
        digest_key = "iori.pro-robotech.io/openbao-pki-sha256"
        good = annotations[digest_key]
        annotations[digest_key] = "0" * 64
        self.render("cnpg", error="UID or digest does not match")
        annotations[digest_key] = good
        path = trust.TARGETS + "trust-openbao-server"
        target = self.server.documents.pop(path)
        self.render("cnpg", error="expected the current trust-manager Bundle target")
        self.server.documents[path] = target
        owner = target["metadata"]["ownerReferences"][0]
        owner["controller"] = False
        self.render("cnpg", error="expected the current trust-manager Bundle target")
        owner["controller"] = True
        wrong = trust.pem("wrong")
        target["data"]["ca.crt"] = wrong
        target["metadata"]["annotations"]["trust.cert-manager.io/hash"] = sha256(wrong.encode()).hexdigest()
        self.render("cnpg", error="does not match the single sealed CA")
        self.render("cert-manager", release="second", error="install cert-manager in prt-cert-manager")

    def test_public_trust_rejects_formatted_ca_even_with_matching_hashes(self):
        docs = self.server.documents
        key = "openbao-server.ca.crt"
        anchors = self.pki["data"].copy()
        canonical = anchors[key]
        for invalid in (canonical + "\n", canonical.replace("\n", "\r\n"), " " + canonical):
            with self.subTest(ca=repr(invalid)):
                trust.install(docs, fixture.UID, {**anchors, key: invalid})
                self.render("cnpg", error="requires one canonical CA without a trailing LF")

        trust.install(docs, fixture.UID, anchors)
        target = docs[trust.TARGETS + "trust-openbao-server"]
        target["data"]["ca.crt"] = canonical + "\n"
        target["metadata"]["annotations"]["trust.cert-manager.io/hash"] = sha256((canonical + "\n").encode()).hexdigest()
        self.render("cnpg", error="does not match the single sealed CA")

    def test_retained_observation_registry_is_never_overwritten_or_adopted_from_another_release(self):
        name = "iori-observation-registry"
        path = "/api/v1/namespaces/prt-observability/configmaps/" + name
        registry = publication("prt-observability", "iori-observability", name, {
            "registry.json": '{"version":1,"tenants":{},"routes":{},"revoked":{}}'})
        registry.pop("immutable")
        registry["metadata"]["annotations"]["helm.sh/resource-policy"] = "keep"
        self.server.documents[path] = registry
        docs = self.render("observability")
        self.assertNotIn(("ConfigMap", name), docs)
        self.assertIn(("Role", name + "-writer"), docs)
        registry["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
        self.render("observability", error="cannot reuse an unowned, immutable or incomplete Iori observation registry")

    def metrics_registry_reinstall_fixture(self):
        values = self.iori_inputs()
        source = self.server.documents["/api/v1/namespaces/prt-observability/configmaps/iori-observation-registry"]
        name = "iori-metrics-registry"
        path = f"/api/v1/namespaces/prt-iori/configmaps/{name}"
        destination = publication("prt-iori", "iori", name, {"registry.json": source["data"]["registry.json"]})
        del destination["immutable"]
        destination["metadata"]["uid"] = "072058b7-4a94-44f8-ad6b-08bcfe7c8d96"
        destination["metadata"]["annotations"]["helm.sh/resource-policy"] = "keep"
        self.server.documents[path] = destination
        return values, source, path, destination

    def test_retained_metrics_registry_resumes_bootstrap_and_preserves_projection(self):
        values, source, _, destination = self.metrics_registry_reinstall_fixture()
        source_snapshot = json.loads(source["data"]["registry.json"])
        source_uid = source["metadata"]["uid"]
        destination_uid = destination["metadata"]["uid"]
        name = destination["metadata"]["name"]
        for state in ("before source pin", "after source pin", "after projection"):
            with self.subTest(state=state):
                if state == "after source pin":
                    source_snapshot["metric_destination_uid"] = destination_uid
                    source["data"]["registry.json"] = json.dumps(source_snapshot)
                if state == "after projection":
                    snapshot = json.loads(destination["data"]["registry.json"])
                    snapshot["metric_projection"] = {"source_uid": source_uid, "destination_uid": destination_uid}
                    destination["data"]["registry.json"] = json.dumps(snapshot)
                docs = self.render("iori", values=values)
                self.assertNotIn(("ConfigMap", name), docs)
                self.assertIn(("Role", name + "-writer"), docs)
                self.assertIn(("RoleBinding", name + "-writer"), docs)

    def test_retained_metrics_registry_rejects_replacement_and_foreign_provenance(self):
        values, source, path, destination = self.metrics_registry_reinstall_fixture()
        original = json.loads(source["data"]["registry.json"])
        source["data"]["registry.json"] = json.dumps(original | {
            "metric_destination_uid": destination["metadata"]["uid"]})
        del self.server.documents[path]
        self.render("iori", values=values, error="pins a missing Iori metrics registry")
        self.server.documents[path] = destination
        for changes, error in (
            ({"uid": "172058b7-4a94-44f8-ad6b-08bcfe7c8d96"}, "pins a different Iori metrics registry UID"),
            ({"annotations": destination["metadata"]["annotations"] | {"meta.helm.sh/release-name": "foreign"}},
             "cannot reuse an unowned, immutable or incomplete Iori metrics registry"),
        ):
            with self.subTest(changes=changes):
                self.server.documents[path] = destination | {"metadata": destination["metadata"] | changes}
                self.render("iori", values=values, error=error)
        self.server.documents[path] = destination
        wrong_placement = {"source_uid": "172058b7-4a94-44f8-ad6b-08bcfe7c8d96",
                           "destination_uid": destination["metadata"]["uid"]}
        destination["data"]["registry.json"] = json.dumps(original | {"metric_projection": wrong_placement})
        self.render("iori", values=values, error="does not belong to the primary observation registry")

    def test_retained_victoria_data_requires_its_original_registry(self):
        installed = self.render("observability")
        for kind, version in (("VLSingle", "v1"), ("VMSingle", "v1beta1")):
            with self.subTest(kind=kind):
                api = "operator.victoriametrics.com/" + version
                name = "iori-observability"
                path = f"/apis/{api}/namespaces/prt-observability/{kind.lower()}s/{name}"
                backend = installed[kind, name]
                self.assertEqual(backend["apiVersion"], api)
                backend["metadata"].update(uid=fixture.UID, resourceVersion="103")
                self.server.documents[path] = backend
                self.render("observability", error="cannot allocate new observation tenant numbers")
                del self.server.documents[path]

    def test_cnpg_exporters_are_scraped_by_one_private_vmagent(self):
        docs = self.render("observability")
        sa = "iori-observability-vmagent"
        principal = {"kind": "ServiceAccount", "name": sa, "namespace": "prt-observability"}
        self.assertFalse(docs["ServiceAccount", sa]["automountServiceAccountToken"])
        self.assertEqual(docs["Role", sa]["rules"], [{
            "apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"],
            "resourceNames": ["vmagent-iori-observability"]}])
        self.assertEqual(docs["RoleBinding", sa]["subjects"], [principal])
        self.assertFalse(any(k == "ClusterRoleBinding" and principal in obj.get("subjects", [])
                             for (k, _), obj in docs.items()))
        writer = "iori-cnpg-tenant-metrics"
        self.assertEqual(docs["Role", writer]["rules"], [{
            "apiGroups": ["operator.victoriametrics.com"], "resources": ["vmpodscrapes"],
            "verbs": ["get", "list", "create", "delete"]}])
        self.assertEqual(docs["RoleBinding", writer]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"}])
        guard = writer + ".iori.pro-robotech.io"
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", guard]["spec"], {
            "policyName": guard, "validationActions": ["Deny", "Audit"]})
        policy = docs["ValidatingAdmissionPolicy", guard]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertEqual(policy["matchConstraints"]["resourceRules"], [{
            "apiGroups": ["operator.victoriametrics.com"], "apiVersions": ["v1beta1"],
            "resources": ["vmpodscrapes"], "scope": "Namespaced", "operations": ["CREATE", "UPDATE", "DELETE"]}])
        agent, = [obj for (k, _), obj in docs.items() if k == "VMAgent"]
        cfg = agent["spec"]
        self.assertEqual(cfg["serviceAccountName"], sa)
        self.assertTrue(cfg["disableAutomountServiceAccountToken"])
        self.assertTrue(cfg["useStrictSecurity"])
        self.assertFalse(cfg["selectAllByDefault"])
        self.assertEqual(cfg["remoteWrite"][0]["url"],
                         "https://vmsingle-iori-observability.prt-observability.svc:8428/api/v1/write")
        self.assertEqual(cfg["remoteWrite"][0]["tlsConfig"], {"caFile": "/etc/iori/victoria/ca.crt"})
        self.assertEqual(len(cfg["remoteWrite"]), 1)
        for role, reference in [
            ("vmagent", cfg["image"]["repository"] + "@" + cfg["image"]["tag"]),
            ("vmagent-reloader", cfg["configReloaderImage"]),
        ]:
            raw = (VENDOR.parent / "upstream" / (role + ".manifest.json")).read_bytes()
            name = "vmagent" if role == "vmagent" else "operator"
            self.assertEqual(reference, f"docker.io/victoriametrics/{name}@sha256:{sha256(raw).hexdigest()}")
        reader = docs["NetworkPolicy", sa]["spec"]
        self.assertEqual(reader["ingress"], [])
        labels = {"app.kubernetes.io/name": "vmagent", "app.kubernetes.io/instance": "iori-observability",
                  "managed-by": "vm-operator", "app.kubernetes.io/component": "monitoring",
                  "app.kubernetes.io/part-of": "iori-observability"}
        self.assertEqual(reader["podSelector"]["matchLabels"], labels)
        backend = docs["NetworkPolicy", "vmagent-write"]["spec"]
        self.assertEqual(backend["podSelector"], docs["NetworkPolicy", "iori-observability-metrics"]["spec"]["podSelector"])
        self.assertEqual(backend["ingress"], [{"from": [{"podSelector": reader["podSelector"]}],
                                               "ports": [{"protocol": "TCP", "port": 8428}]}])
        self.assertNotIn("vmagent", json.dumps(docs["NetworkPolicy", "iori-observability-logs"]))
        self.assertEqual({n for k, n in docs if k == "VMPodScrape"}, {"kaname-postgres", "iori-postgres"})
        self.assertEqual(len(cfg["volumes"]), 3)
        self.assertEqual(len(cfg["volumeMounts"]), 3)
        root, = [v["configMap"] for v in cfg["volumes"] if v["name"] == "victoria-ca"]
        self.assertEqual(root, {"name": "trust-backend-servers", "items": [{"key": "ca.crt", "path": "ca.crt"}]})
        for app in ("iori", "kaname"):
            namespace = "prt-" + app
            cluster = app + "-postgres"
            source = docs["VMPodScrape", cluster]
            self.assertEqual(source["metadata"]["annotations"]["helm.sh/hook"], "post-install")
            self.assertEqual(source["metadata"]["labels"]["iori.pro-robotech.io/scrape"], "cnpg-system")
            self.assertEqual(cfg["podScrapeSelector"], {"matchExpressions": [
                {"key": "iori.pro-robotech.io/scrape", "operator": "In", "values": ["cnpg-system", "cnpg-tenant"]}]})
            spec = source["spec"]
            self.assertEqual(spec["namespaceSelector"], {"matchNames": [namespace]})
            self.assertEqual(spec["selector"], {"matchLabels": {"cnpg.io/cluster": cluster, "cnpg.io/podRole": "instance"}})
            ep, = spec["podMetricsEndpoints"]
            self.assertEqual((ep["port"], ep["path"], ep["scheme"]), ("metrics", "/metrics", "https"))
            self.assertFalse(ep["follow_redirects"] or ep["honorLabels"] or ep["honorTimestamps"])
            mount, = [m for m in cfg["volumeMounts"] if m["name"] == app + "-server-ca"]
            self.assertTrue(mount["readOnly"])
            self.assertNotIn("subPath", mount)
            volume, = [v for v in cfg["volumes"] if v["name"] == mount["name"]]
            self.assertEqual(volume["configMap"], {"name": "trust-" + cluster + "-anchor",
                                                    "items": [{"key": "ca.crt", "path": "ca.crt"}]})
            self.assertEqual(ep["tlsConfig"], {"caFile": mount["mountPath"] + "/ca.crt",
                                               "serverName": f"{cluster}-rw.{namespace}.svc"})
            self.assertEqual(ep["metricRelabelConfigs"], [{"action": "keep", "sourceLabels": ["__name__"],
                                                            "regex": "cnpg_.+"}])
            values = self.iori_inputs() if app == "iori" else {"kaname": {"image": IMAGE}}
            app_docs = self.render(app, values=values)
            self.assertEqual(app_docs["Cluster", cluster]["spec"]["monitoring"],
                             {"disableDefaultQueries": False, "enablePodMonitor": False, "tls": {"enabled": True}})
            discovery = "iori-cnpg-metrics-discovery"
            self.assertEqual(app_docs["Role", discovery]["rules"], [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]}])
            self.assertEqual(app_docs["RoleBinding", discovery]["subjects"], [principal])
            policy = "iori-wal-genesis-fence" if app == "iori" else "iori-cnpg-metrics"
            ingress = app_docs["NetworkPolicy", policy]["spec"]
            if app == "iori":
                self.assertNotIn(("NetworkPolicy", "iori-cnpg-metrics"), app_docs)
                self.assertEqual(ingress["podSelector"], {"matchLabels": {"cnpg.io/cluster": cluster}})
            else:
                self.assertEqual(ingress["podSelector"], spec["selector"])
            grants = [rule for rule in ingress["ingress"] if any(p["port"] == 9187 for p in rule.get("ports", []))]
            self.assertEqual(grants, [{"from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-observability"}},
                "podSelector": reader["podSelector"]}], "ports": [{"protocol": "TCP", "port": 9187}]}])

    def test_observability(self):
        docs = self.render("observability")
        self.assertIn(("Deployment", "iori-victoria-operator"), docs)
        name = "iori-observation-registry"
        store = docs["ConfigMap", name]
        self.assertEqual(store["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
        self.assertEqual(json.loads(store["data"]["registry.json"]), {"version": 1, "tenants": {}, "routes": {}, "revoked": {}})
        self.assertNotIn("immutable", store)
        writer = name + "-writer"
        self.assertEqual(docs["Role", writer]["rules"], [{
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": [name], "verbs": ["get", "update"]}])
        self.assertEqual(docs["RoleBinding", writer]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"}])
        self.assertTrue(store["data"]["registry.json"].endswith("\n"))
        reader = name + "-reader"
        self.assertEqual(docs["Role", reader]["rules"], [{
            "apiGroups": [""], "resources": ["configmaps"], "resourceNames": [name], "verbs": ["get"]}])
        self.assertEqual(docs["RoleBinding", reader]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-api", "namespace": "prt-iori"}])
        self.assertFalse(any(n == "iori-observability-query" for _, n in docs))
        for component, kind in (("logs", "VLSingle"), ("metrics", "VMSingle")):
            peers = docs["NetworkPolicy", f"iori-observability-{component}"]["spec"]["ingress"][0]["from"]
            self.assertIn({"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
                           "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api",
                                                           "app.kubernetes.io/instance": "iori-api"}}}, peers)
            self.assertEqual(len(peers), 2 if component == "logs" else 1)
            backend, = [o["spec"] for (resource, _), o in docs.items() if resource == kind]
            self.assertEqual(backend["extraArgs"], {"tls": "true", "tlsMinVersion": "TLS13",
                "tlsCertFile": "/etc/iori/tls/tls.crt", "tlsKeyFile": "/etc/iori/tls/tls.key"})
            self.assertEqual(backend["volumes"][0]["secret"]["secretName"], f"tls-victoria-{component}-server")
            self.assertTrue(backend["volumeMounts"][0]["readOnly"])

    def test_envoy(self):
        docs = self.render("envoy", values={"gateway-helm": {"global": {"images": {"envoyGateway": {"image": IMAGE}}}}})
        self.assertIn(("GatewayClass", "envoy"), docs)
        self.assertIn(("ConfigMap", "bao-agent-keys-state"), docs)
        for (kind, name), obj in docs.items():
            self.assertNotEqual(kind, "Job", name)
            self.assertNotIn("certgen", name)
            self.assertNotIn("helm.sh/hook", obj["metadata"].get("annotations") or {}, (kind, name))

        for name, role, secret in (
            ("tls-envoy-gateway-peer", "envoy-gateway", "envoy-gateway"),
            ("tls-envoy-peer", "envoy", "envoy"),
            ("tls-envoy-rate-limit-peer", "envoy-rate-limit", "envoy-rate-limit"),
            ("tls-public-gateway-server", "public-gateway", "tls-public-gateway"),
        ):
            with self.subTest(certificate=name):
                certificate = docs["Certificate", name]["spec"]
                issuer = "bao-" + role
                self.assertEqual(certificate["secretName"], secret)
                self.assertEqual(certificate["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": issuer})
                self.assertIn(("Issuer", issuer), docs)
        deployment = docs["Deployment", "envoy-gateway"]["spec"]["template"]["spec"]
        self.assertIn({"name": "certs", "secret": {"secretName": "envoy-gateway"}}, deployment["volumes"])
        listeners = docs["Gateway", "public-gw"]["spec"]["listeners"]
        self.assertEqual(len(listeners), 4)
        for listener in listeners:
            self.assertEqual(listener["protocol"], "HTTPS")
            self.assertEqual(listener["tls"], {"mode": "Terminate", "certificateRefs": [
                {"group": "", "kind": "Secret", "name": "tls-public-gateway"},
            ]})

    def test_kyverno(self):
        item = PLAN["kyverno"]
        helper = SOURCE / charts.PLATFORM / item.domain / "registry-helper.yaml"
        image = f"kyverno.admissionController.extraInitContainers[0].image={IMAGE}"
        docs = self.render(item.domain, flags=["-f", str(helper), "--set-string", image])
        self.render(item.domain, error="Kyverno requires the pinned Iori registry helper", flags=["--set-string", image])
        guard = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/iori-kyverno-init-isolation"
        obj = self.server.documents.pop(guard)
        self.render(item.domain, error="Kyverno requires OpenBao's installed", flags=["-f", str(helper), "--set-string", image])
        obj["spec"]["validationActions"] = ["Audit"]
        self.server.documents[guard] = obj
        self.render(item.domain, error="unexpected Kyverno Pod guard", flags=["-f", str(helper), "--set-string", image])
        self.assertNotIn(("Job", "bao-kyverno-profile"), docs)
        for role, service in (("kyverno-admission", "iori-kyverno-svc"),
                              ("kyverno-cleanup", "kyverno-cleanup-controller")):
            self.assert_system_webhook_certificate(
                docs, "prt-kyverno", role, f"tls-{role}-server",
                f"{service}.prt-kyverno.svc.kyverno-tls-pair",
                [service, f"{service}.prt-kyverno", f"{service}.prt-kyverno.svc", f"{service}.prt-kyverno.svc.cluster.local"],
            )
        self.assertEqual(set(docs["ConfigMap", "iori-zot-admission-ca"]["data"]), {"docker-config.json"})
        self.assertIn('"name": "trust-zot-server"', json.dumps(docs["Deployment", "kyverno-admission-controller"]))
        self.assertEqual(sum(1 for kind, _ in docs if kind == "Deployment"), 4)
        core = docs["ClusterRole", "iori-kyverno:admission-controller:core"]["rules"]
        policy_roles = {resource: rule["verbs"] for rule in core for resource in rule["resources"] if "admissionpolic" in resource}
        self.assertEqual(policy_roles, {resource: ["get", "list", "watch"] for resource in (
            "validatingadmissionpolicies", "validatingadmissionpolicybindings", "mutatingadmissionpolicies", "mutatingadmissionpolicybindings",
        )})
        admission = docs["Deployment", "kyverno-admission-controller"]["spec"]["template"]["spec"]["containers"]
        args = next(container["args"] for container in admission if container["name"] == "kyverno")
        self.assertIn("--generateValidatingAdmissionPolicy=false", args)
        self.assertIn("--generateMutatingAdmissionPolicy=false", args)

    def test_zot(self):
        docs = self.render("zot", values={"carrierDigest": applications.CARRIER_DIGEST})
        self.assertIn(("Service", "zot"), docs)
        self.assertEqual({(kind, name) for (kind, name), obj in docs.items()
                          if (obj["metadata"].get("annotations") or {}).get("helm.sh/hook") == "test"}, {
            ("Pod", "iori-zot-anonymous-authentication"), ("Pod", "iori-zot-carrier-read"),
        })
        self.assertNotIn(("Job", "iori-launch-publisher"), docs)
        self.assertFalse(docs["ConfigMap", "iori-launch-publisher"].get("data"))
        self.assertEqual(docs["ConfigMap", "iori-launch-publisher-config"]["data"],
                         {"carrier-digest": applications.CARRIER_DIGEST})
        self.assertIn(("DaemonSet", "iori-kind-zot-trust"), docs)
        self.assertNotIn(("ConfigMap", "zot-ca"), docs)
        volumes = docs["DaemonSet", "iori-kind-zot-trust"]["spec"]["template"]["spec"]["volumes"]
        sources = next(volume for volume in volumes if volume["name"] == "issuer")["projected"]["sources"]
        self.assertEqual(sources, [
            {"configMap": {"name": "trust-zot-server", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"configMap": {"name": "trust-openbao-root", "items": [{"key": "ca.crt", "path": "root.crt"}]}},
        ])

    def test_application_publisher(self):
        docs = self.server.documents
        docs["/api/v1/namespaces/prt-zot/services/zot"] = service("prt-zot", "zot", "10.96.0.50", 5000, "zot", "zot")
        docs["/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config"] = publication(
            "prt-kaname", "kaname", "iori-kind-identity-config", {"config.json": json.dumps({
                "version": 1, "apiServiceIp": "10.96.0.1", "apiEndpointIp": "172.19.0.2", "apiEndpointPort": 6443})})
        docs["/api/v1/namespaces/prt-zot/configmaps/iori-launch-publisher-config"] = publication(
            "prt-zot", "zot", "iori-launch-publisher-config", {"carrier-digest": applications.CARRIER_DIGEST})
        docs = self.render("oci-publish", values={"source": {"registry": REGISTRY, "caPEM": pem("registry")}})
        self.assertIn(("Deployment", "application-publisher"), docs)


if __name__ == "__main__":
    unittest.main()
