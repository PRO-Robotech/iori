#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the Kaname release against a read-only loopback Kubernetes API."""

from base64 import b64encode
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

import yaml

CHART = Path(__file__).resolve().parents[1]
DEPLOY = CHART.parents[1]
REPO = DEPLOY.parent
SOURCE = DEPLOY / "kind-mvp/prerequisites"
INVENTORY = SOURCE / "helm/bao-certificates/files/inventory.yaml"
NAMESPACE = "prt-kaname"
SERVICE_PATH = "/api/v1/namespaces/default/services/kubernetes"
ENDPOINT_PATH = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes"
IDENTITY = "iori-kind-identity"
RECEIPT = "kaname-publication-receipt"
OWNER = "kaname-publication-owner"
MODEL_DATABASE = "kaname-model-database"
AUTHORITY_DELIVERY = "kaname-authority-delivery"
MODEL_PROFILE = "kaname-model-installation/v1"
KANAME_IMAGE = "fixture.test/kaname@sha256:f0bcf783536b2341bf84f116ceeec3a90764fb4fc7a74b19bd1c637632a34b23"
PROFILE = "kaname.cloud/publication-profile"
FINGERPRINT = "kaname.cloud/publication-delivery-fingerprint"
PUBLIC_PATH = f"/api/v1/namespaces/{NAMESPACE}/configmaps/"
DEPLOYMENT_PATH = f"/apis/apps/v1/namespaces/{NAMESPACE}/deployments/kaname"
CLUSTER_PATH = f"/apis/postgresql.cnpg.io/v1/namespaces/{NAMESPACE}/clusters/kaname-postgres"

sys.path.insert(0, str(DEPLOY / "iori/tests"))
sys.path.insert(0, str(REPO / "scripts"))
import proxy as fixture  # noqa: E402
import trust_manager_fixture as trust  # noqa: E402
import release_namespace_charts as charts  # noqa: E402


def published_map(namespace, name, release, data, annotations=None):
    return {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
        "metadata": {"name": name, "namespace": namespace, "uid": fixture.UID, "resourceVersion": "1",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"},
                     "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace,
                                     **(annotations or {})}},
    }


def native_publication_documents(docs, identity, bootstrap_sha):
    deployment = deepcopy(docs["Deployment", "kaname"])
    annotations = docs["ConfigMap", RECEIPT]["metadata"]["annotations"]
    deployment["metadata"].update(published_map(NAMESPACE, "kaname", "kaname", {}, annotations)["metadata"], generation=1)
    deployment["status"] = {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1,
                            "readyReplicas": 1, "availableReplicas": 1}
    federation_sha = identity["initial-federation.sha256"]
    acl_federation_sha = identity["acl-initial-federation.sha256"]
    owner = docs["ConfigMap", OWNER]["data"]
    descriptor = json.loads(owner["delivery.json"])
    database = {"clusterUID": fixture.UID, "systemIdentifier": "1020304050607080", "databaseOID": "16384"}
    state = {"phase": "sealed", "database": database}
    delivery = {
        "profile": MODEL_PROFILE, "manifestSha256": descriptor["manifestSha256"],
        "bootstrapPemSha256": bootstrap_sha, "initialFederationSha256": federation_sha,
        "aclInitialFederationSha256": acl_federation_sha,
    }
    delivery_digest = "sha256:" + sha256(json.dumps(delivery, separators=(",", ":")).encode()).hexdigest()
    origin = {"revision": 1, "digest": "sha256:" + "b" * 64, "catalogId": "c" * 64}
    receipt = {
        "profile": MODEL_PROFILE, "database": database, "migrationHead": descriptor["migrationHead"],
        "delivery": delivery, "deliveryDigest": delivery_digest, "origin": origin,
        "active": {**origin, "revision": 2, "digest": "sha256:" + "d" * 64, "projectorVersion": "granteffect/v2"},
    }
    cluster = deepcopy(docs["Cluster", "kaname-postgres"])
    cluster["metadata"].update(uid=fixture.UID, resourceVersion="1")
    fixture_documents = {
        DEPLOYMENT_PATH: deployment, CLUSTER_PATH: cluster,
        PUBLIC_PATH + OWNER: published_map(NAMESPACE, OWNER, "kaname", owner, annotations),
        PUBLIC_PATH + MODEL_DATABASE: published_map(NAMESPACE, MODEL_DATABASE, "kaname", {
            "database.json": json.dumps(database, separators=(",", ":")),
        }, annotations),
        PUBLIC_PATH + AUTHORITY_DELIVERY: published_map(NAMESPACE, AUTHORITY_DELIVERY, "kaname",
                                                      docs["ConfigMap", AUTHORITY_DELIVERY]["data"]),
        PUBLIC_PATH + "bao-certificates-public": published_map(NAMESPACE, "bao-certificates-public", "kaname", {
            "bootstrap-public.sha256": bootstrap_sha,
        }),
        PUBLIC_PATH + IDENTITY: published_map(NAMESPACE, IDENTITY, "kaname", identity),
        PUBLIC_PATH + RECEIPT: published_map(NAMESPACE, RECEIPT, "kaname", {
            "state.json": json.dumps(state, separators=(",", ":")),
            "receipt.json": json.dumps(receipt, separators=(",", ":")),
        }, annotations),
    }
    return fixture_documents, state, receipt


class KanameReleaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        item = next(item for item in charts.installations(REPO) if item.namespace == NAMESPACE)
        cls.chart = Path(cls.work.name) / item.archive
        cls.chart.write_bytes(charts.package(REPO, item))

        cls.cnpg = Path(cls.work.name) / "cnpg-profile"
        (cls.cnpg / "templates").mkdir(parents=True)
        (cls.cnpg / "Chart.yaml").write_text("apiVersion: v2\nname: cnpg-profile\nversion: 0.1.0\n")
        for name in ("cnpg-profile.yaml", "_trust-manager.tpl"):
            shutil.copyfile(DEPLOY / "platform/shared/templates" / name, cls.cnpg / "templates" / name)

        cls.consumer = Path(cls.work.name) / "iori-pins"
        templates = cls.consumer / "templates"
        templates.mkdir(parents=True)
        (cls.consumer / "Chart.yaml").write_text("apiVersion: v2\nname: iori-pins\nversion: 0.1.0\n")
        for name in ("_kaname-publication.tpl", "_kind-application.tpl", "_openbao-agent.tpl"):
            shutil.copyfile(DEPLOY / "iori/templates" / name, templates / name)
        (templates / "pins.yaml").write_text('''
{{- $receipt := lookup "v1" "ConfigMap" "prt-kaname" "kaname-publication-receipt" -}}
{{- $deployment := lookup "apps/v1" "Deployment" "prt-kaname" "kaname" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: pinned-publication
{{- if eq .Values.consumer "application" }}
{{- include "iori.kindApplicationPublication" (dict "root" . "deployment" $deployment) }}
{{- else }}
data:
  pins: {{ include "iori.kanamePublicationPins" (dict "receipt" $receipt "deployment" $deployment "image" .Values.api.kanamePublicationImage) | quote }}
{{- end }}
''')

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        self.server.requests = []
        docs = self.server.documents
        for group, members in {
            "batch/v1": [("jobs", "Job", True)],
            "discovery.k8s.io/v1": [("endpointslices", "EndpointSlice", True)],
            "gateway.envoyproxy.io/v1alpha1": [("backends", "Backend", True), ("httproutefilters", "HTTPRouteFilter", True),
                                               ("backendtrafficpolicies", "BackendTrafficPolicy", True)],
            "postgresql.cnpg.io/v1": [("clusters", "Cluster", True), ("databases", "Database", True), ("databaseroles", "DatabaseRole", True)],
        }.items():
            path = f"/apis/{group}"
            if path in docs:
                docs[path]["resources"].extend(fixture.discovery(group, members)["resources"])
            else:
                name, _, version = group.partition("/")
                discovery = {"groupVersion": group, "version": version}
                docs["/apis"]["groups"].append({"name": name, "versions": [discovery], "preferredVersion": discovery})
                docs[path] = fixture.discovery(group, members)
        docs[SERVICE_PATH] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": "kubernetes", "namespace": "default"},
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.1",
                     "ports": [{"name": "https", "port": 443, "targetPort": 6443, "protocol": "TCP"}]},
        }
        docs[ENDPOINT_PATH] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": "kubernetes", "namespace": "default", "labels": {"kubernetes.io/service-name": "kubernetes"}},
            "endpoints": [{"addresses": ["172.19.0.2"], "conditions": {"ready": True}}],
            "ports": [{"name": "https", "port": 6443, "protocol": "TCP"}],
        }
        stock = yaml.safe_load(INVENTORY.read_text())
        active = yaml.safe_load(INVENTORY.with_name("iori-base.yaml").read_text())
        trust.install(docs, fixture.UID, trust.platform_anchors(stock, active))

    def render(self, *args, release="kaname", namespace=NAMESPACE, chart=None, error=None):
        app = {"prt-iori": "iori", "prt-kaname": "kaname"}.get(namespace)
        expected_names = {f"{app}-cnpg-owner"} if app == release else set()
        secret_paths = {f"/api/v1/namespaces/{namespace}/secrets/{name}" for name in expected_names}
        before = len(self.server.requests)
        result = subprocess.run([
            "helm", "template", release, str(chart or self.chart), "-n", namespace, "--kube-version", "1.36.1",
            "--dry-run=server", "--disable-openapi-validation", "--kubeconfig", str(self.kubeconfig),
            "--set-string", f"adapterImage={fixture.IMAGE}",
            "--set-string", f"kaname.image={KANAME_IMAGE}",
            "--set", "authEdge.enabled=true", "--set", "mailbox.enabled=true", *args,
        ], env={**os.environ, "KUBECONFIG": "/dev/null", "KACHO_REMOTE_KUBECONFIG": "/dev/null"},
            text=True, capture_output=True, timeout=30, check=False)
        # The dry-run Helm installer can check ownership of each rendered Secret.
        requests = [path for path in self.server.requests[before:] if "secrets" in path.split("/")]
        self.assertLessEqual(set(requests), secret_paths)
        self.assertEqual(len(requests), len(set(requests)))
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        rendered = [resource for resource in yaml.safe_load_all(result.stdout) if resource]
        docs = {(resource["kind"], resource["metadata"]["name"]): resource for resource in rendered}
        self.assertEqual(len(docs), len(rendered))
        secrets = {name: obj for (kind, name), obj in docs.items() if kind == "Secret"}
        self.assertEqual(set(secrets), expected_names)
        owner = {"iori": "iori_migrate", "kaname": "kaname_migrator"}[app]
        owner_name = f"{app}-cnpg-owner"
        self.assertEqual(secrets[owner_name], {
            "apiVersion": "v1", "kind": "Secret", "metadata": {
                "name": owner_name, "namespace": namespace, "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": app, "meta.helm.sh/release-namespace": namespace,
                                "helm.sh/resource-policy": "keep", "cnpg.io/passwordPassthrough": "enabled"},
            },
            "type": "kubernetes.io/basic-auth", "immutable": True,
            "data": {"username": b64encode(owner.encode()).decode(), "password": ""},
        })
        return docs

    def test_fresh_release_gates_start_on_same_release_publications(self):
        docs = self.render()
        self.assertEqual([name for kind, name in docs if kind == "Deployment"], ["kaname"])
        self.assertIn(("StatefulSet", "kaname-mailbox"), docs)
        self.assertIn(("HTTPRoute", "kaname-auth-edge"), docs)
        self.assertNotIn(("Job", "bao-agent-keys"), docs)
        self.assertEqual(docs["RoleBinding", "openbao-platform-key-state"]["subjects"], [
            {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
        for kind in ("Job", "ServiceAccount", "Role", "RoleBinding"):
            self.assertNotIn((kind, "bao-cnpg-profile"), docs)
        self.assertNotIn(("Job", "bao-certificates-verify"), docs)
        self.assertEqual(docs["RoleBinding", "bao-certificate-publication"]["subjects"], [
            {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
        for name in (IDENTITY, "bao-certificates-public", "kaname-server-public", RECEIPT, MODEL_DATABASE):
            self.assertFalse(docs["ConfigMap", name].get("data"))
            # Helm's dry-run may check ownership of each rendered object once.
            self.assertLessEqual(self.server.requests.count(f"/api/v1/namespaces/{NAMESPACE}/configmaps/{name}"), 1)
        cert_requests = [path for path in self.server.requests if f"/namespaces/{NAMESPACE}/certificates/" in path]
        self.assertEqual(len(cert_requests), len(set(cert_requests)))
        self.assertEqual(docs["ConfigMap", IDENTITY]["metadata"]["annotations"]["meta.helm.sh/release-name"], "kaname")
        for kind in ("Job", "ServiceAccount", "NetworkPolicy"):
            self.assertNotIn((kind, IDENTITY), docs)
        for kind in ("RoleBinding", "ClusterRoleBinding"):
            self.assertEqual(docs[kind, IDENTITY]["subjects"], [
                {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
        self.assertEqual(docs["Role", IDENTITY]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [IDENTITY], "verbs": ["get", "patch"]},
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [IDENTITY+"-config"], "verbs": ["get"]}])

        workload = docs["Deployment", "kaname"]["spec"]["template"]
        receipt = docs["ConfigMap", RECEIPT]["metadata"]["annotations"]
        self.assertEqual(receipt[PROFILE], MODEL_PROFILE)
        self.assertEqual(receipt[FINGERPRINT], workload["metadata"]["annotations"][FINGERPRINT])
        self.assertEqual(receipt[FINGERPRINT], docs["ConfigMap", MODEL_DATABASE]["metadata"]["annotations"][FINGERPRINT])
        descriptor = docs["ConfigMap", OWNER]["data"]["delivery.json"]
        self.assertEqual(receipt[FINGERPRINT], "sha256:" + sha256(descriptor.encode()).hexdigest())
        self.assertEqual(json.loads(descriptor)["migrationHead"], 20261220130000)
        pod = workload["spec"]
        stages = {stage["name"]: stage for stage in pod["initContainers"]}
        self.assertEqual(list(stages), ["openbao-private-agent", "migrate", "publish-model"])
        self.assertEqual(stages["migrate"]["command"], ["/usr/local/bin/kaname-migrator", "up"])
        self.assertNotIn("restartPolicy", stages["migrate"])
        self.assertNotIn("startupProbe", stages["migrate"])
        model = stages["publish-model"]
        self.assertEqual(model["command"], ["/usr/local/bin/kaname-migrator"])
        self.assertEqual(model["args"][:2], ["model", "startup"])
        self.assertIn("--installation-state-file", model["args"])
        self.assertEqual(model["args"][-4:], ["--acl-initial-federation-file", "/etc/kaname/publication-input/acl-initial-federation.json",
                                             "--acl-initial-federation-sha256", "$(ACL_INITIAL_FEDERATION_SHA256)"])
        self.assertNotIn("restartPolicy", model)
        pins = {"BOOTSTRAP_PUBLIC_KEY_SHA256": ("bao-certificates-public", "bootstrap-public.sha256"),
                "INITIAL_FEDERATION_SHA256": (IDENTITY, "initial-federation.sha256"),
                "ACL_INITIAL_FEDERATION_SHA256": (IDENTITY, "acl-initial-federation.sha256")}
        env = {var["name"]: var for var in model["env"]}
        for pin, (record, key) in pins.items():
            self.assertEqual(env[pin]["valueFrom"]["configMapKeyRef"], {"name": record, "key": key})
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertNotIn("receipt-kube", volumes)
        self.assertNotIn("iori-hook", volumes)
        self.assertIn({"name": "module-manifests", "mountPath": "/etc/kaname/manifests", "readOnly": True},
                      model["volumeMounts"])
        self.assertEqual(volumes["module-manifests"]["projected"]["sources"], [{"configMap": {
            "name": AUTHORITY_DELIVERY, "optional": False,
            "items": [{"key": name, "path": name} for name in
                      ("iori.iam.yaml", "iori-installation.iam.yaml", "iori-controller.iam.yaml", "iori-acl-controller.iam.yaml")],
        }}])
        self.assertEqual(volumes["publication-input"]["configMap"]["items"],
                         [{"key": name, "path": name} for name in ("initial-federation.json", "acl-initial-federation.json")])
        self.assertEqual(volumes["publication-state"]["projected"], {
            "defaultMode": 0o440, "sources": [
                {"configMap": {"name": RECEIPT, "optional": optional, "items": [{"key": key, "path": key}]}}
                for key, optional in (("state.json", False), ("receipt.json", True))]})
        for container in [*stages.values(), *pod["containers"]]:
            expected = ("IORI_MODEL_PUBLICATION_RECEIPT", "receipt.json") if container["name"] == "kaname" else None
            mounts = [m for m in container.get("volumeMounts", []) if m["name"] == "publication-state"]
            self.assertEqual(mounts, [{"name": "publication-state", "mountPath": "/etc/kaname/publication",
                                       "readOnly": True}] if container is model else [])
            refs = [var for var in container.get("env", [])
                    if var.get("valueFrom", {}).get("configMapKeyRef", {}).get("name") == RECEIPT
                    or var["name"].startswith("IORI_MODEL_")]
            self.assertEqual(refs, [] if not expected else [
                {"name": expected[0], "valueFrom": {"configMapKeyRef": {
                    "name": RECEIPT, "key": expected[1], "optional": False}}}])
        self.assertEqual(volumes["publication-database"]["configMap"]["name"], MODEL_DATABASE)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["containers"][0]["command"], ["/usr/local/bin/kaname", "serve"])
        self.assertNotIn("args", pod["containers"][0])
        self.assertEqual(stages["openbao-private-agent"]["restartPolicy"], "Always")
        self.assertEqual(stages["openbao-private-agent"]["startupProbe"]["exec"]["command"], [
            "/bin/busybox", "test", "-S", "/var/run/kaname/bao-private/agent.sock",
            "-a", "-s", "/var/run/kaname/bao-keys/jwks-encryption.key",
            "-a", "-s", "/var/run/kaname/bao-keys/second-factor-encryption.key",
        ])
        writer = docs["Role", "kaname-publication-controller"]["rules"]
        self.assertEqual(next(rule for rule in writer if "patch" in rule["verbs"])["resourceNames"], [MODEL_DATABASE, RECEIPT])
        self.assertEqual(docs["RoleBinding", "kaname-publication-controller"]["subjects"], [
            {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"},
        ])
        cluster = docs["Cluster", "kaname-postgres"]["spec"]
        self.assertEqual(cluster["postgresql"]["pg_hba"], [
            "hostssl kaname kaname_migrator,kaname_runtime all cert", "hostssl kaname kaname_role_writer all cert map=kaname_writer",
            "hostssl kaname kaname_publication_reader all cert",
            "host all all all reject", "host replication all all reject",
        ])
        initdb = cluster["bootstrap"]["initdb"]
        self.assertEqual(set(initdb), {"database", "owner", "secret", "dataChecksums", "encoding",
                                      "localeCollate", "localeCType", "postInitApplicationSQL"})
        self.assertEqual(initdb["postInitApplicationSQL"], ["REVOKE CONNECT, TEMPORARY ON DATABASE kaname FROM PUBLIC"])
        self.assertNotIn(("ConfigMap", "kaname-publication-reader-bootstrap"), docs)
        reader = docs["DatabaseRole", "kaname-postgres-publication-reader"]["spec"]
        self.assertEqual(reader, {"cluster": {"name": "kaname-postgres"}, "name": "kaname_publication_reader",
                                  "login": True, "inherit": False, "superuser": False, "createdb": False,
                                  "createrole": False, "password": {"mode": "setNull"},
                                  "databaseRoleReclaimPolicy": "retain"})
        permissions = docs["Database", "kaname-postgres-database"]["spec"]["permissions"]
        self.assertIn({"name": reader["name"], "type": "grant"}, permissions["connect"])
        self.assertIn({"name": "public", "type": "revoke"}, permissions["temporary"])
        self.assertFalse(any(entry["name"] == reader["name"] for entry in permissions["temporary"]))
        authority = docs["ConfigMap", AUTHORITY_DELIVERY]["data"]
        for name in ("iori.iam.yaml", "iori-installation.iam.yaml", "iori-controller.iam.yaml"):
            self.assertEqual(authority[name], (DEPLOY / "kaname" / name).read_text())
        name = "iori-acl-controller.iam.yaml"
        acl_manifest = authority[name]
        self.assertEqual(acl_manifest, (CHART / "files/authority" / name).read_text())
        self.assertEqual(yaml.safe_load(acl_manifest), {
            "apiVersion": "iam/v1", "module": "iori-acl-controller-installation", "revision": 1,
            "seed": {"serviceAccounts": [{"account": "system", "name": "kacho-iori-acl-controller",
                                          "description": "Iori ACL reconciliation identity"}]},
        })

    def test_runtime_projects_individual_ca_bundles_at_the_existing_paths(self):
        docs = self.render()
        pod = docs["Deployment", "kaname"]["spec"]["template"]["spec"]
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        stages = {stage["name"]: stage for stage in pod["initContainers"]}
        for volume, config, agent, directory in (
            ("bao-private-agent-config", "kaname-bao-private-agent-config", "openbao-private-agent",
             "/etc/iori/bao-private-agent"),
        ):
            with self.subTest(volume=volume):
                self.assertEqual(volumes[volume]["projected"]["sources"], [
                    {"configMap": {"name": config, "items": [{"key": "agent.hcl", "path": "agent.hcl"}]}},
                    {"configMap": {"name": "trust-openbao-server", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                ])
                files = docs["ConfigMap", config]["data"]
                self.assertEqual(set(files), {"agent.hcl"})
                self.assertIn(f'ca_cert = "{directory}/ca.crt"', files["agent.hcl"])
                for key in ("jwks-encryption", "second-factor-encryption"):
                    self.assertIn(f'/var/run/kaname/bao-keys/{key}.key', files["agent.hcl"])
                self.assertIn({"name": volume, "mountPath": directory, "readOnly": True},
                              stages[agent]["volumeMounts"])

        for volume, secret, trust in (
            ("tls-server", "tls-kaname-server", "trust-kaname-server"),
            ("tls-client", "tls-kaname-client", "trust-kaname-internal"),
        ):
            with self.subTest(volume=volume):
                self.assertEqual(volumes[volume]["projected"], {"defaultMode": 0o440, "sources": [
                    {"secret": {"name": secret, "items": [{"key": "tls.crt", "path": "tls.crt"},
                                                          {"key": "tls.key", "path": "tls.key"}]}},
                    {"configMap": {"name": trust, "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                ]})
        self.assertEqual(volumes["tls-login-edge-ca"]["configMap"], {
            "name": "trust-kaname-login-edge", "items": [{"key": "ca.crt", "path": "ca.crt"}],
        })

        main, = pod["containers"]
        for volume, path in (
            ("tls-server", "/etc/kaname/tls/server"), ("tls-client", "/etc/kaname/tls/client"),
            ("tls-login-edge-ca", "/etc/kaname/tls/login-edge"), ("postgres-ca", "/etc/kaname/postgres-ca"),
        ):
            mounts = [mount for mount in main["volumeMounts"] if mount["name"] == volume]
            self.assertEqual(mounts, [{"name": volume, "mountPath": path, "readOnly": True}])

        # The pinned Kaname PostgreSQL mTLS patch consumes one named key.
        self.assertEqual(volumes["postgres-ca"]["configMap"], {
            "name": "bao-certificates-trust", "items": [{"key": "kaname-postgres.ca.crt", "path": "ca.crt"}],
        })
        consumers = [volume["name"] for volume in volumes.values()
                     if volume.get("configMap", {}).get("name") == "bao-certificates-trust" or
                     any(item.get("configMap", {}).get("name") == "bao-certificates-trust"
                         for item in volume.get("projected", {}).get("sources", []))]
        self.assertEqual(consumers, ["postgres-ca"])

    def test_cnpg_profile_separates_owner_guard_and_vmagent_discovery_in_each_parent_release(self):
        for app in ("iori", "kaname"):
            with self.subTest(app=app):
                namespace, owner_name = f"prt-{app}", f"{app}-cnpg-owner"
                policy_name = f"bao-cnpg-profile-{namespace}"
                before = len(self.server.requests)
                docs = self.render(chart=self.cnpg, release=app, namespace=namespace)
                self.assertFalse([path for path in self.server.requests[before:] if "configmaps" in path.split("/")])
                reader = "iori-cnpg-metrics-discovery"
                expected = {("Secret", owner_name), ("ValidatingAdmissionPolicy", policy_name),
                            ("ValidatingAdmissionPolicyBinding", policy_name), ("Role", reader), ("RoleBinding", reader)}
                if app == "kaname":
                    expected.add(("NetworkPolicy", "iori-cnpg-metrics"))
                    self.assertEqual(docs["NetworkPolicy", "iori-cnpg-metrics"]["spec"], {
                        "podSelector": {"matchLabels": {"cnpg.io/cluster": "kaname-postgres", "cnpg.io/podRole": "instance"}},
                        "policyTypes": ["Ingress"],
                        "ingress": [{
                            "from": [{
                                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-observability"}},
                                "podSelector": {"matchLabels": {
                                    "app.kubernetes.io/name": "vmagent", "app.kubernetes.io/instance": "iori-observability",
                                    "app.kubernetes.io/component": "monitoring", "app.kubernetes.io/part-of": "iori-observability",
                                    "managed-by": "vm-operator",
                                }},
                            }],
                            "ports": [{"protocol": "TCP", "port": 9187}],
                        }],
                    })
                self.assertEqual(set(docs), expected)
                for kind in ("Role", "RoleBinding"):
                    self.assertEqual(docs[kind, reader]["metadata"]["namespace"], namespace)
                self.assertEqual(docs["Role", reader]["rules"], [
                    {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]}])
                binding = docs["RoleBinding", reader]
                self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": reader})
                self.assertEqual(binding["subjects"], [
                    {"kind": "ServiceAccount", "name": "iori-observability-vmagent", "namespace": "prt-observability"}])
                policy = docs["ValidatingAdmissionPolicy", policy_name]["spec"]
                self.assertEqual(policy["failurePolicy"], "Fail")
                self.assertEqual(policy["matchConstraints"], {"matchPolicy": "Exact", "resourceRules": [{
                    "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE", "DELETE"],
                    "resources": ["secrets"], "scope": "Namespaced",
                }]})
                self.assertEqual(policy["matchConditions"], [{"name": "cnpg-profile-owner", "expression":
                    f"request.namespace == '{namespace}' && "
                    f"(request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name) == '{owner_name}'"}])
                self.assertEqual(docs["ValidatingAdmissionPolicyBinding", policy_name]["spec"],
                                 {"policyName": policy_name, "validationActions": ["Deny"]})
                delete, content = policy["validations"]
                self.assertEqual(delete["expression"], "request.operation != 'DELETE' || "
                                 "(namespaceObject != null && namespaceObject.status.phase == 'Terminating')")
                self.assertEqual(delete["reason"], "Forbidden")
                self.assertEqual(content["reason"], "Forbidden")
                expression = content["expression"]
                owner_b64 = docs["Secret", owner_name]["data"]["username"]
                for expected in (
                    "object.type == 'kubernetes.io/basic-auth'", "has(object.immutable) && object.immutable",
                    "size(object.data) == 2", f"dyn(object.data['username']) == '{owner_b64}'",
                    "dyn(object.data['password']) == ''", "object.metadata.annotations['cnpg.io/passwordPassthrough'] == 'enabled'",
                    "object.metadata.labels == {'app.kubernetes.io/managed-by': 'Helm'}",
                    f"object.metadata.annotations['meta.helm.sh/release-name'] == '{app}'",
                    f"object.metadata.annotations['meta.helm.sh/release-namespace'] == '{namespace}'",
                    "object.metadata.annotations['helm.sh/resource-policy'] == 'keep'",
                    "size(object.metadata.annotations) == 4",
                ):
                    self.assertIn(expected, expression)
                self.assertNotIn("request.userInfo", str(policy))
                self.assertNotIn("postgres-ca", str(policy))
        self.render(chart=self.cnpg, release="kaname", namespace="prt-iori", error="requires the namespace release")

    def test_cnpg_profile_uses_helm_ownership_for_the_existing_owner_object(self):
        name = "kaname-cnpg-owner"
        path = f"/api/v1/namespaces/{NAMESPACE}/secrets/{name}"
        existing = deepcopy(self.render(chart=self.cnpg)["Secret", name])
        existing["metadata"].update(uid=fixture.UID, resourceVersion="1")
        self.server.documents[path] = existing
        self.render(chart=self.cnpg)
        existing["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
        self.render(chart=self.cnpg, error="invalid ownership metadata")

    def test_auth_edge_uses_the_fixed_gateway_origin(self):
        for key, value in (("port", "443"), ("hostname", "other.example.org")):
            with self.subTest(key=key):
                self.render("--set-string", f"authEdge.{key}={value}",
                            error="the public application gateway requires kaname.prt-kaname.svc.cluster.local:9096")

    def test_wrong_release_and_missing_live_backend_are_rejected(self):
        self.render(release="foreign", error="prt-kaname")
        self.server.documents[ENDPOINT_PATH]["endpoints"][0]["conditions"]["ready"] = False
        self.render(error="exactly one Ready IPv4 backend")

    def test_authority_delivery_requires_all_packaged_keys(self):
        self.render("--set-json", 'kaname.moduleManifests.configMaps=[{"name":"kaname-authority-delivery",'
                    '"keys":["iori.iam.yaml","iori-installation.iam.yaml","iori-controller.iam.yaml","unapproved.iam.yaml"]}]',
                    error="exact projected keys for kaname-authority-delivery")


    def test_iori_pins_the_sealed_receipt_and_rejects_drifting_inputs(self):
        docs = self.render()
        federation = '{"issuer":"https://kubernetes.default.svc.cluster.local"}'
        acl_federation = '{"subject":"system:serviceaccount:prt-iori:iori-vault-projection-reconcile"}'
        identity = {"initial-federation.json": federation, "initial-federation.sha256": sha256(federation.encode()).hexdigest(),
                    "acl-initial-federation.json": acl_federation, "acl-initial-federation.sha256": sha256(acl_federation.encode()).hexdigest(),
                    "signer.kid": "B" * 43}
        fixture_documents, state, receipt = native_publication_documents(docs, identity, "a" * 64)
        origin = receipt["origin"]
        self.server.documents.update(fixture_documents)
        destination = os.environ.get("KANAME_NATIVE_FIXTURE_JSON")
        if destination:
            Path(destination).write_text(json.dumps(fixture_documents, indent=2) + "\n")

        def render(consumer, image=KANAME_IMAGE):
            setting = {"application": "kindApplication.kanameImage", "api": "api.kanamePublicationImage"}[consumer]
            return subprocess.run([
                "helm", "template", "iori", str(self.consumer), "-n", "prt-iori", "--dry-run=server", "--disable-openapi-validation",
                "--kubeconfig", str(self.kubeconfig), "--set-string", f"consumer={consumer}",
                "--set-string", f"{setting}={image}",
            ], text=True, capture_output=True, timeout=30, check=False)

        application = render("application")
        self.assertEqual(application.returncode, 0, application.stderr)
        valid = render("api")
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual(json.loads(yaml.safe_load(valid.stdout)["data"]["pins"]), {
            "modelRevision": "1", "modelDigest": origin["digest"], "catalogRevision": origin["catalogId"],
        })
        foreign = "fixture.test/kaname@sha256:" + "0" * 64
        for consumer in ("application", "api"):
            with self.subTest(consumer=consumer):
                self.assertIn("differs from its immutable owner descriptor", render(consumer, foreign).stderr)

        def manifest_source(deployment):
            spec = deployment["spec"]["template"]["spec"]
            volume = next(volume for volume in spec["volumes"] if volume["name"] == "module-manifests")
            return volume["projected"]["sources"][0]["configMap"]

        def publication_source(deployment, index):
            volumes = deployment["spec"]["template"]["spec"]["volumes"]
            volume = next(v for v in volumes if v["name"] == "publication-state")
            return volume["projected"]["sources"][index]["configMap"]

        def publish_model(deployment):
            spec = deployment["spec"]["template"]["spec"]
            return next(stage for stage in spec["initContainers"] if stage["name"] == "publish-model")

        cases = [
            (PUBLIC_PATH + IDENTITY, "owned by the kaname release",
             lambda obj: obj["metadata"]["annotations"].update({"meta.helm.sh/release-name": "foreign"})),
            (PUBLIC_PATH + RECEIPT, "independent primary database pin",
             lambda obj: obj["data"].update({"state.json": json.dumps({**state, "phase": "initial"})})),
            (PUBLIC_PATH + RECEIPT, "exact bootstrap and federation inputs",
             lambda obj: obj["data"].update({"receipt.json": json.dumps({**receipt, "deliveryDigest": "sha256:" + "0" * 64})})),
            (PUBLIC_PATH + RECEIPT, "compatible active model",
             lambda obj: obj["data"].update({"receipt.json": json.dumps({**receipt,
                 "active": {**receipt["active"], "projectorVersion": "granteffect/v1"}})})),
            (CLUSTER_PATH, "independent primary database pin",
             lambda obj: obj["metadata"].update({"uid": "10000000-1234-4234-8234-999999999999"})),
            (DEPLOYMENT_PATH, "publication key must be mandatory",
             lambda obj: next(e for e in obj["spec"]["template"]["spec"]["containers"][0]["env"]
                              if e["name"] == "IORI_MODEL_PUBLICATION_RECEIPT")["valueFrom"]["configMapKeyRef"]
             .update({"optional": True})),
            (DEPLOYMENT_PATH, "exact publication projection of state.json",
             lambda obj: publication_source(obj, 0).update({"optional": True})),
            (DEPLOYMENT_PATH, "exact publication projection of receipt.json",
             lambda obj: publication_source(obj, 1).update({"optional": False})),
            (DEPLOYMENT_PATH, "exact read-only model projection publication-state",
             lambda obj: next(m for m in publish_model(obj)["volumeMounts"] if m["name"] == "publication-state")
             .update({"subPath": "state.json"})),
            (DEPLOYMENT_PATH, "Kaname Deployment must be ready",
             lambda obj: obj["status"].update({"readyReplicas": 0})),
            (DEPLOYMENT_PATH, "requires the read-only kaname-authority-delivery manifest projection",
             lambda obj: manifest_source(obj).update({"name": "foreign"})),
            (DEPLOYMENT_PATH, "requires the projected manifest iori.iam.yaml",
             lambda obj: next(item for item in manifest_source(obj)["items"] if item["key"] == "iori.iam.yaml")
             .update({"path": "different.iam.yaml"})),
            (DEPLOYMENT_PATH, "requires its pinned native serve, finite Goose, model startup and single private Agent",
             lambda obj: publish_model(obj).update({"command": ["/var/run/iori/hook/iori-adapter"],
                                                    "args": ["kaname-publication-catalog", "publish"]})),
            *[(DEPLOYMENT_PATH, "requires its native kaname-model-installation/v1 Deployment",
               lambda obj, profile=profile: obj["metadata"]["annotations"].update({PROFILE: profile}))
              for profile in ("initial-full-pod-v1", "initial-full-pod-v2")],
        ]
        for path, diagnostic, mutate in cases:
            for consumer in ("application", "api"):
                before = deepcopy(self.server.documents[path])
                try:
                    with self.subTest(consumer=consumer, diagnostic=diagnostic):
                        mutate(self.server.documents[path])
                        self.assertIn(diagnostic, render(consumer).stderr)
                finally:
                    self.server.documents[path] = before

        stages = self.server.documents[DEPLOYMENT_PATH]["spec"]["template"]["spec"]["initContainers"]
        stage = next(entry for entry in stages if entry["name"] == "publish-model")
        next(env for env in stage["env"] if env["name"] == "INITIAL_FEDERATION_SHA256")["valueFrom"]["configMapKeyRef"]["name"] = "foreign"
        for consumer in ("application", "api"):
            with self.subTest(consumer=consumer):
                self.assertIn("exact projected INITIAL_FEDERATION_SHA256", render(consumer).stderr)


if __name__ == "__main__":
    unittest.main()
