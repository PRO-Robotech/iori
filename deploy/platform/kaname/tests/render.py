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
OPENBAO_PATH = "/api/v1/namespaces/prt-openbao/configmaps/"
IDENTITY = "iori-kind-identity"
RECEIPT = "kaname-publication-receipt"
PROFILE = "kaname.cloud/publication-profile"
FINGERPRINT = "kaname.cloud/publication-delivery-fingerprint"
PUBLIC_PATH = f"/api/v1/namespaces/{NAMESPACE}/configmaps/"
DEPLOYMENT_PATH = f"/apis/apps/v1/namespaces/{NAMESPACE}/deployments/kaname"

sys.path.insert(0, str(DEPLOY / "iori/tests"))
sys.path.insert(0, str(REPO / "scripts"))
import proxy as fixture  # noqa: E402
import release_namespace_charts as charts  # noqa: E402


def pem(label):
    return f"-----BEGIN CERTIFICATE-----\n{b64encode(label.encode()).decode()}\n-----END CERTIFICATE-----\n"


def published_map(namespace, name, release, data, annotations=None):
    return {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
        "metadata": {"name": name, "namespace": namespace, "uid": fixture.UID, "resourceVersion": "1",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"},
                     "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace,
                                     **(annotations or {})}},
    }


class KanameReleaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        item = next(item for item in charts.installations(REPO) if item.namespace == NAMESPACE)
        cls.chart = Path(cls.work.name) / item.archive
        cls.chart.write_bytes(charts.package(REPO, item))

        cls.consumer = Path(cls.work.name) / "iori-pins"
        templates = cls.consumer / "templates"
        templates.mkdir(parents=True)
        (cls.consumer / "Chart.yaml").write_text("apiVersion: v2\nname: iori-pins\nversion: 0.1.0\n")
        for name in ("_kaname-publication.tpl", "_openbao-agent.tpl"):
            shutil.copyfile(DEPLOY / "iori/templates" / name, templates / name)
        (templates / "pins.yaml").write_text('''
{{- $receipt := lookup "v1" "ConfigMap" "prt-kaname" "kaname-publication-receipt" -}}
{{- $deployment := lookup "apps/v1" "Deployment" "prt-kaname" "kaname" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: pinned-publication
data:
  pins: {{ include "iori.kanamePublicationPins" (dict "receipt" $receipt "deployment" $deployment "image" .Values.image "adapter" .Values.image) | quote }}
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
            "postgresql.cnpg.io/v1": [("databases", "Database", True), ("databaseroles", "DatabaseRole", True)],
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
        authorities = {cert["authority"] for profile in stock.values() for cert in profile["certificates"].values()}
        keys = {"root.crt", "operator-client.ca.crt"} | {f"{a}.ca.crt" for a in authorities}
        keys |= {f"{a}.anchor.crt" for a in authorities if a.endswith("-postgres")}
        bundle = {key: pem(key) for key in keys}
        for name, data in (("openbao-pki", bundle), ("openbao-ca", {"ca.crt": bundle["openbao-server.ca.crt"]})):
            docs[OPENBAO_PATH + name] = published_map("prt-openbao", name, "openbao", data)

    def render(self, *args, release="kaname", namespace=NAMESPACE, error=None):
        result = subprocess.run([
            "helm", "template", release, str(self.chart), "-n", namespace, "--kube-version", "1.36.1",
            "--dry-run=server", "--disable-openapi-validation", "--kubeconfig", str(self.kubeconfig),
            "--set-string", f"adapterImage={fixture.IMAGE}",
            "--set-string", f"kaname.image={fixture.IMAGE}",
            "--set", "authEdge.enabled=true", "--set", "mailbox.enabled=true", *args,
        ], env={**os.environ, "KUBECONFIG": "/dev/null", "KACHO_REMOTE_KUBECONFIG": "/dev/null"},
            text=True, capture_output=True, timeout=30, check=False)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        rendered = [resource for resource in yaml.safe_load_all(result.stdout) if resource]
        docs = {(resource["kind"], resource["metadata"]["name"]): resource for resource in rendered}
        self.assertEqual(len(docs), len(rendered))
        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        self.assertFalse([path for path in self.server.requests if "secrets" in path.split("/")])
        return docs

    def test_fresh_release_gates_start_on_same_release_publications(self):
        docs = self.render()
        self.assertEqual([name for kind, name in docs if kind == "Deployment"], ["kaname"])
        self.assertIn(("StatefulSet", "kaname-mailbox"), docs)
        self.assertIn(("HTTPRoute", "kaname-auth-edge"), docs)
        self.assertIn(("Job", "bao-agent-keys"), docs)
        self.assertIn(("Job", "bao-cnpg-profile"), docs)
        self.assertIn(("Job", "bao-certificates-verify"), docs)
        for name in (IDENTITY, "bao-certificates-public", "kaname-server-public", RECEIPT):
            self.assertNotIn("data", docs["ConfigMap", name])
            # Helm's dry-run may check ownership of each rendered object once.
            self.assertLessEqual(self.server.requests.count(f"/api/v1/namespaces/{NAMESPACE}/configmaps/{name}"), 1)
        cert_requests = [path for path in self.server.requests if f"/namespaces/{NAMESPACE}/certificates/" in path]
        self.assertEqual(len(cert_requests), len(set(cert_requests)))
        self.assertEqual(docs["ConfigMap", IDENTITY]["metadata"]["annotations"]["meta.helm.sh/release-name"], "kaname")
        self.assertNotIn("helm.sh/hook", docs["Job", IDENTITY]["metadata"].get("annotations", {}))

        workload = docs["Deployment", "kaname"]["spec"]["template"]
        receipt = docs["ConfigMap", RECEIPT]["metadata"]["annotations"]
        self.assertEqual(receipt[PROFILE], "initial-full-pod-v2")
        self.assertEqual(receipt[FINGERPRINT], workload["metadata"]["annotations"][FINGERPRINT])
        pod = workload["spec"]
        stages = {stage["name"]: stage for stage in pod["initContainers"]}
        pins = {"BOOTSTRAP_PUBLIC_KEY_SHA256": ("bao-certificates-public", "bootstrap-public.sha256"),
                "INITIAL_FEDERATION_SHA256": (IDENTITY, "initial-federation.sha256")}
        for name in ("claim-receipt", "complete-publication", "publish-receipt"):
            env = {var["name"]: var for var in stages[name]["env"]}
            for pin, (record, key) in pins.items():
                self.assertEqual(env[pin]["valueFrom"]["configMapKeyRef"], {"name": record, "key": key})
        for name, phase in (("claim-receipt", "claim"), ("publish-receipt", "seal")):
            self.assertEqual(stages[name]["args"], ["kaname-publication-receipt", phase])
            self.assertIn({"name": "PUBLICATION_RECEIPT_PROFILE", "value": receipt[PROFILE]}, stages[name]["env"])
        self.assertEqual([stage["name"] for stage in pod["initContainers"]][-2:], ["confirm-database", "publish-receipt"])
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertIn({"configMap": {"name": IDENTITY, "items": [
            {"key": "initial-federation.json", "path": "initial-federation.json"},
        ]}}, volumes["owner"]["projected"]["sources"])
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["containers"][0]["args"], ["kaname-serve", "serve"])
        self.assertEqual(stages["openbao-private-agent"]["restartPolicy"], "Always")
        self.assertEqual(docs["Cluster", "kaname-postgres"]["spec"]["postgresql"]["pg_hba"], [
            "hostssl kaname kaname_migrator,kaname_runtime all cert", "hostssl kaname kaname_role_writer all cert map=kaname_writer",
            "host all all all reject", "host replication all all reject",
        ])
        authority = docs["ConfigMap", "kaname-authority-delivery"]["data"]
        for name in ("iori.iam.yaml", "iori-installation.iam.yaml", "iori-controller.iam.yaml"):
            self.assertEqual(authority[name], (DEPLOY / "kaname" / name).read_text())

    def test_wrong_release_and_missing_live_backend_are_rejected(self):
        self.render(release="foreign", error="prt-kaname")
        self.server.documents[ENDPOINT_PATH]["endpoints"][0]["conditions"]["ready"] = False
        self.render(error="exactly one Ready IPv4 backend")

    def test_authority_delivery_requires_all_three_packaged_keys(self):
        self.render("--set-json", 'kaname.moduleManifests.configMaps=[{"name":"kaname-authority-delivery",'
                    '"keys":["iori.iam.yaml","iori-installation.iam.yaml","unapproved.iam.yaml"]}]',
                    error="exact projected keys for kaname-authority-delivery")

    def test_iori_pins_the_sealed_receipt_and_rejects_drifting_inputs(self):
        docs = self.render()
        deployment = docs["Deployment", "kaname"]
        annotations = docs["ConfigMap", RECEIPT]["metadata"]["annotations"]
        deployment["metadata"].update(published_map(NAMESPACE, "kaname", "kaname", {}, annotations)["metadata"], generation=1)
        deployment["status"] = {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1,
                                "readyReplicas": 1, "availableReplicas": 1}
        federation = '{"issuer":"https://kubernetes.default.svc.cluster.local"}'
        federation_sha = sha256(federation.encode()).hexdigest()
        bootstrap_sha = "a" * 64
        digest = sha256("\n".join((annotations[PROFILE], annotations[FINGERPRINT], bootstrap_sha, federation_sha)).encode()).hexdigest()
        self.server.documents.update({
            DEPLOYMENT_PATH: deployment,
            PUBLIC_PATH + "bao-certificates-public": published_map(NAMESPACE, "bao-certificates-public", "kaname", {
                "bootstrap-public.sha256": bootstrap_sha,
            }),
            PUBLIC_PATH + IDENTITY: published_map(NAMESPACE, IDENTITY, "kaname", {
                "initial-federation.json": federation, "initial-federation.sha256": federation_sha, "signer.kid": "B" * 43,
            }),
            PUBLIC_PATH + RECEIPT: published_map(NAMESPACE, RECEIPT, "kaname", {
                "revision": "1", "deliveryFingerprint": f"sha256:{digest}", "digest": "sha256:" + "b" * 64,
                "catalogId": "c" * 64, "systemIdentifier": "1020304050607080", "databaseOID": "16384",
            }, annotations),
        })
        def render():
            return subprocess.run([
                "helm", "template", "iori", str(self.consumer), "-n", "prt-iori", "--dry-run=server", "--disable-openapi-validation",
                "--kubeconfig", str(self.kubeconfig), "--set-string", f"image={fixture.IMAGE}",
            ], text=True, capture_output=True, timeout=30, check=False)

        valid = render()
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual(json.loads(yaml.safe_load(valid.stdout)["data"]["pins"]), {
            "modelRevision": "1", "modelDigest": "sha256:" + "b" * 64, "catalogRevision": "c" * 64,
        })
        good_identity = deepcopy(self.server.documents[PUBLIC_PATH + IDENTITY])
        self.server.documents[PUBLIC_PATH + IDENTITY]["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
        self.assertIn("owned by the kaname release", render().stderr)
        self.server.documents[PUBLIC_PATH + IDENTITY] = good_identity
        self.server.documents[PUBLIC_PATH + RECEIPT]["data"]["deliveryFingerprint"] = annotations[FINGERPRINT]
        self.assertIn("verified delivery and database", render().stderr)
        self.server.documents[PUBLIC_PATH + RECEIPT]["data"]["deliveryFingerprint"] = f"sha256:{digest}"
        claim = next(stage for stage in deployment["spec"]["template"]["spec"]["initContainers"] if stage["name"] == "claim-receipt")
        next(env for env in claim["env"] if env["name"] == "INITIAL_FEDERATION_SHA256")["valueFrom"]["configMapKeyRef"]["name"] = "foreign"
        self.assertIn("exact projected INITIAL_FEDERATION_SHA256", render().stderr)


if __name__ == "__main__":
    unittest.main()
