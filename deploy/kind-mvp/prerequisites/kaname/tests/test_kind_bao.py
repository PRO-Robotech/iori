# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.parse import urlsplit

import yaml

from test_postgresql_tls import helm, resources, SOURCE


DIGEST = "a" * 64
ADAPTER_IMAGE = f"fixture.test/iori-adapter@sha256:{DIGEST}"
NAMESPACE = "/api/v1/namespaces/prt-kaname"
OPENBAO_CA = "/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"
BOOTSTRAP_PUBLIC = f"{NAMESPACE}/configmaps/bao-certificates-public"
TLS_TRUST = f"{NAMESPACE}/configmaps/bao-certificates-trust"
CERTIFICATE = "/apis/cert-manager.io/v1/namespaces/prt-kaname/certificates"


def configmap(namespace, name, release, data):
    return {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
        "metadata": {
            "name": name, "namespace": namespace, "uid": "fixture-public-configmap",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace},
        },
    }


def pem(label):
    return f"-----BEGIN CERTIFICATE-----\n{label}\n-----END CERTIFICATE-----\n"


def certificate(role, usages, **fields):
    name = f"tls-{role}"
    return {
        "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
        "metadata": {"name": name, "namespace": "prt-kaname", "uid": "fixture-certificate", "generation": 1},
        "spec": {"secretName": name, "usages": usages,
                 "issuerRef": {"group": "cert-manager.io", "kind": "Issuer", "name": f"bao-{role}"}, **fields},
        "status": {"notBefore": "2000-01-01T00:00:00Z", "notAfter": "2099-01-01T00:00:00Z",
                   "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]},
    }


def fixture_documents():
    groups = []
    for group in ("apps", "cert-manager.io", "postgresql.cnpg.io", "rbac.authorization.k8s.io"):
        version = {"groupVersion": f"{group}/v1", "version": "v1"}
        groups.append({"name": group, "versions": [version], "preferredVersion": version})
    documents = {
        "/api": {"kind": "APIVersions", "versions": ["v1"]},
        "/apis": {"kind": "APIGroupList", "groups": groups},
        "/version": {"major": "1", "minor": "36", "gitVersion": "v1.36.1"},
    }
    for paths, resources_ in {
        "/api/v1": [("configmaps", "ConfigMap", True), ("secrets", "Secret", True),
                    ("persistentvolumes", "PersistentVolume", False), ("persistentvolumeclaims", "PersistentVolumeClaim", True),
                    ("serviceaccounts", "ServiceAccount", True), ("services", "Service", True)],
        "/apis/apps/v1": [("deployments", "Deployment", True)],
        "/apis/cert-manager.io/v1": [("certificates", "Certificate", True)],
        "/apis/postgresql.cnpg.io/v1": [("clusters", "Cluster", True), ("databases", "Database", True),
                                        ("databaseroles", "DatabaseRole", True)],
        "/apis/rbac.authorization.k8s.io/v1": [("roles", "Role", True), ("rolebindings", "RoleBinding", True)],
    }.items():
        documents[paths] = {"kind": "APIResourceList", "groupVersion": paths.split("/", 2)[2], "resources": [
            {"name": name, "kind": kind, "namespaced": namespaced, "verbs": ["get", "list"]}
            for name, kind, namespaced in resources_
        ]}
    federation = json.dumps({
        "issuer": "https://kubernetes.default.svc.cluster.local", "keyAlgorithm": "RS256",
        "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        "module": "iori-controller-installation", "accountId": "acc1a18042d81fb438d6",
        "serviceAccountName": "kacho-iori-controller", "subject": "system:serviceaccount:prt-iori:iori-controller",
        "audience": "https://iori-api-private.prt-iori.svc.cluster.local:9443", "clientId": "soc" + "a" * 17,
        "expiresAt": int(datetime.now(timezone.utc).timestamp()) + 3600,
    }, separators=(",", ":"))
    documents.update({
        f"{NAMESPACE}/configmaps/iori-kind-identity": configmap("prt-kaname", "iori-kind-identity", "iori-kind-identity", {
            "initial-federation.json": federation, "initial-federation.sha256": sha256(federation.encode()).hexdigest(),
            "signer.kid": "A" * 43,
        }),
        BOOTSTRAP_PUBLIC: configmap("prt-kaname", "bao-certificates-public", "bao-certificates", {"bootstrap-public.sha256": DIGEST}),
        OPENBAO_CA: configmap("prt-openbao", "openbao-ca", "openbao-materials", {"ca.crt": pem("QkFP")}),
        TLS_TRUST: configmap("prt-kaname", "bao-certificates-trust", "bao-certificates", {
            "root.crt": pem("Uk9PVA=="), "kaname-internal.ca.crt": pem("SU5URVJOQUw="),
            "kaname-server.ca.crt": pem("U0VSVkVS"), "kaname-login-edge.ca.crt": pem("TE9HSU4="),
        }),
        f"{NAMESPACE}/persistentvolumeclaims": {"apiVersion": "v1", "kind": "PersistentVolumeClaimList", "items": []},
        "/api/v1/persistentvolumes": {"apiVersion": "v1", "kind": "PersistentVolumeList", "items": []},
        f"{CERTIFICATE}/tls-kaname-server": certificate("kaname-server", ["digital signature", "server auth"],
            dnsNames=["kaname.prt-kaname.svc.cluster.local", "kaname-internal.prt-kaname.svc.cluster.local"],
            uris=["spiffe://kaname.local/ns/prt-kaname/sa/kaname"]),
        f"{CERTIFICATE}/tls-kaname-client": certificate("kaname-client", ["digital signature", "client auth"],
            uris=["spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname"]),
        f"{CERTIFICATE}/tls-kaname-login-edge": certificate("kaname-login-edge", ["digital signature", "client auth"],
            uris=["spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"]),
        f"{CERTIFICATE}/tls-kaname-bootstrap-signer": certificate("kaname-bootstrap-signer", ["digital signature"],
            privateKey={"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Never"}),
    })
    return documents


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        self.server.requests.append(path)
        doc = self.server.docs.get(path)
        self.send_response(200 if doc is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(doc if doc is not None else {
            "apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404,
        }).encode())

    def log_message(self, *_):
        pass


class KindBaoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory(prefix="kaname-bao-test.")
        cls.addClassCleanup(scratch.cleanup)
        work = Path(scratch.name)
        metadata = yaml.safe_load((SOURCE / "Chart.yaml").read_text())
        cls.chart = Path(os.environ.get("KANAME_INSTALLATION_CHART")
                         or SOURCE.parent / "helm" / f'{metadata["name"]}-{metadata["version"]}.tgz')
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        worker = Thread(target=cls.server.serve_forever, daemon=True)
        worker.start()
        cls.addClassCleanup(worker.join)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        cls.kubeconfig = work / "kubeconfig"
        cls.kubeconfig.write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{cls.server.server_port}"}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
            "users": [{"name": "fixture", "user": {}}],
        }))
        cls.kubeconfig.chmod(0o600)
        cls.values = work / "values.yaml"
        cls.values.write_text(yaml.safe_dump({
            "publication": {"adapterImage": ADAPTER_IMAGE, "manifests": {"test.iam.yaml": "fixture authority delivery"}},
            "kaname": {"image": f"fixture.test/kaname@sha256:{DIGEST}",
                       "moduleManifests": {"configMaps": [{"name": "kaname-authority-delivery", "keys": ["test.iam.yaml"]}]}},
        }))

    def setUp(self):
        self.server.docs = fixture_documents()
        self.server.requests = []

    def render(self, *args):
        return helm("kaname", self.chart, "prt-kaname", "--dry-run=server", "--disable-openapi-validation",
                    "--kubeconfig", str(self.kubeconfig), "-f", str(SOURCE.parent / "kind-kaname.yaml"),
                    "-f", str(self.values), *args)

    def test_separates_secrets_tokens_and_tls_trust(self):
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        docs = {(doc["kind"], doc["metadata"]["name"]): doc for doc in resources(rendered)}
        self.assertNotIn(("Secret", "kaname-authn"), docs)
        self.assertFalse(any("/secrets/" in path and "kaname-postgres-" not in path for path in self.server.requests))
        spec = docs["Deployment", "kaname"]["spec"]["template"]["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["serviceAccountName"], "kaname")
        self.assertFalse(docs["ServiceAccount", "kaname"]["automountServiceAccountToken"])
        self.assertEqual(docs["RoleBinding", "kaname-publication-receipt"]["subjects"], [
            {"kind": "ServiceAccount", "name": "kaname", "namespace": "prt-kaname"},
        ])
        for name in ("runAsUser", "runAsGroup", "fsGroup"):
            self.assertEqual(spec["securityContext"][name], 65532)
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        containers = {container["name"]: container for container in spec["initContainers"] + spec["containers"]}
        mounts = {container["name"]: {mount["name"]: mount for mount in container.get("volumeMounts", [])}
                  for container in containers.values()}
        self.assertEqual(volumes["bao-agent-auth"]["projected"]["sources"], [{"serviceAccountToken": {
            "audience": "iori://kind/kaname-reader", "path": "token", "expirationSeconds": 600,
        }}])
        self.assertEqual(volumes["bao-keys"]["emptyDir"]["medium"], "Memory")
        for mount, consumers in {
            "bao-agent-auth": ["openbao-agent"], "bao-agent-config": ["openbao-agent"],
            "receipt-kube": ["claim-receipt", "publish-receipt"], "bao-keys": ["openbao-agent", "kaname"],
            "iori-hook": ["install-kaname-hook", "kaname"],
        }.items():
            self.assertCountEqual([name for name, container in mounts.items() if mount in container], consumers)
        for mount, path in (("bao-keys", "/var/run/kaname/bao-keys"), ("iori-hook", "/var/run/iori/hook")):
            self.assertEqual(mounts["kaname"][mount]["mountPath"], path)
            self.assertTrue(mounts["kaname"][mount]["readOnly"])
        self.assertEqual(containers["install-kaname-hook"]["image"], ADAPTER_IMAGE)
        self.assertEqual(containers["install-kaname-hook"]["args"], ["install-kaname-hook"])
        self.assertEqual(containers["kaname"]["command"], ["/var/run/iori/hook/iori-adapter"])
        self.assertEqual(containers["kaname"]["args"], ["kaname-serve", "serve"])
        variables = {variable["name"]: variable for variable in containers["kaname"]["env"]}
        self.assertNotIn("KANAME_JWKS_ENC_KEY", variables)
        self.assertNotIn("KANAME_SECOND_FACTOR_ENC_KEY", variables)
        self.assertEqual(variables["KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM"]["valueFrom"]["secretKeyRef"], {
            "name": "tls-kaname-bootstrap-signer", "key": "tls.key",
        })
        self.assertIn({"name": "BOOTSTRAP_PUBLIC_KEY_SHA256", "value": DIGEST}, containers["complete-publication"]["env"])
        for volume, secret, key in (("tls-server", "tls-kaname-server", "kaname-server.ca.crt"),
                                    ("tls-client", "tls-kaname-client", "kaname-internal.ca.crt")):
            leaf, trust = volumes[volume]["projected"]["sources"]
            self.assertEqual(leaf["secret"], {"name": secret, "items": [{"key": k, "path": k} for k in ("tls.crt", "tls.key")]})
            self.assertEqual(trust["configMap"], {"name": "bao-certificates-trust", "items": [{"key": key, "path": "ca.crt"}]})
        self.assertEqual(volumes["tls-login-edge-ca"]["configMap"], {
            "name": "bao-certificates-trust", "items": [{"key": "kaname-login-edge.ca.crt", "path": "ca.crt"}],
        })
        agent_config = docs["ConfigMap", "kaname-bao-agent-config"]
        self.assertTrue(agent_config["immutable"])
        self.assertEqual(agent_config["data"]["ca.crt"], self.server.docs[OPENBAO_CA]["data"]["ca.crt"])
        hcl = agent_config["data"]["agent.hcl"]
        self.assertIn("exit_after_auth = true", hcl)
        self.assertNotIn("sink", hcl)
        self.assertEqual(hcl.count('error_on_missing_key = true'), 2)
        self.assertEqual(hcl.count('backup = false'), 2)
        for name in ("jwks-encryption", "second-factor-encryption"):
            self.assertIn(f'contents = "{{{{ with secret \\"platform-secrets/data/prt-kaname/{name}/v1\\" }}}}{{{{ .Data.data.value }}}}{{{{ end }}}}"', hcl)
            self.assertIn(f'destination = "/var/run/kaname/bao-keys/{name}.key"', hcl)

    def test_rejects_unpinned_image_and_untrusted_config(self):
        cases = [
            (BOOTSTRAP_PUBLIC, "immutable", False, "must be immutable and owned by Helm release bao-certificates"),
            (OPENBAO_CA, "data", {"ca.crt": "not PEM"}, "must contain only public PEM ca.crt"),
            (TLS_TRUST, "data", {key: pem("AAAA") for key in self.server.docs[TLS_TRUST]["data"]},
             "requires separate server, internal and login trust anchors"),
        ]
        original = deepcopy(self.server.docs)
        for path, field, value, error in cases:
            with self.subTest(path=path):
                self.server.docs = deepcopy(original)
                self.server.docs[path][field] = value
                rendered = self.render()
                self.assertNotEqual(rendered.returncode, 0)
                self.assertIn(error, rendered.stderr)
        self.server.docs = original
        rendered = self.render("--set-string", "publication.adapterImage=fixture.test/iori-adapter:latest")
        self.assertNotEqual(rendered.returncode, 0)
        self.assertIn("publication.adapterImage must be pinned by sha256 digest", rendered.stderr)


if __name__ == "__main__":
    unittest.main()
