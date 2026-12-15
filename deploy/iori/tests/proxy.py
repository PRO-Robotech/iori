#!/usr/bin/env python3
"""Render the native proxy against a private, read-only Helm discovery fixture."""

from base64 import b64decode, b64encode
from copy import deepcopy
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.parse import urlsplit

import yaml


CHART = Path(__file__).resolve().parents[1]
KIND = CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml"
NAMESPACE = "prt-iori"
IMAGE = "fixture.test/iori-adapter@sha256:" + "a" * 64
REVISION = "a" * 40
UID = "10000000-1234-4234-8234-000000000000"


def discovery(group, items):
    return {"apiVersion": "v1", "kind": "APIResourceList", "groupVersion": group, "resources": [
        {"name": plural, "kind": kind, "namespaced": namespaced, "verbs": ["get", "list"]}
        for plural, kind, namespaced in items
    ]}


def kube_documents():
    docs = {
        "/api": {"kind": "APIVersions", "versions": ["v1"]},
        "/api/v1": discovery("v1", [(name, kind, True) for name, kind in [
            ("configmaps", "ConfigMap"), ("secrets", "Secret"), ("services", "Service"),
            ("serviceaccounts", "ServiceAccount"), ("pods", "Pod"),
            ("persistentvolumeclaims", "PersistentVolumeClaim"),
        ]]),
        "/version": {"major": "1", "minor": "36", "gitVersion": "v1.36.1"},
        "/api/v1/namespaces/prt-zot/configmaps/zot-ca": {
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "zot-ca", "namespace": "prt-zot"},
            "data": {"ca.crt": "fixture-zot-ca"},
        },
        "/api/v1/namespaces/prt-zot/secrets/zot-iori-reader": {
            "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/basic-auth",
            "metadata": {"name": "zot-iori-reader", "namespace": "prt-zot"},
            "data": {"username": "aW9yaS1yZWFkZXI=", "password": "Zml4dHVyZS1wYXNzd29yZA=="},
        },
    }
    groups = []
    for group, resources in {
        "apps/v1": [("deployments", "Deployment", True), ("statefulsets", "StatefulSet", True)],
        "networking.k8s.io/v1": [("networkpolicies", "NetworkPolicy", True)],
        "admissionregistration.k8s.io/v1": [
            ("validatingadmissionpolicies", "ValidatingAdmissionPolicy", False),
            ("validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", False),
        ],
        "iori.pro-robotech.io/v1alpha1": [("waladmissions", "WALAdmission", True)],
        "postgresql.cnpg.io/v1": [("clusters", "Cluster", True)],
        "gateway.envoyproxy.io/v1alpha1": [("envoyproxies", "EnvoyProxy", True)],
        "gateway.networking.k8s.io/v1": [("gateways", "Gateway", True), ("httproutes", "HTTPRoute", True),
                                         ("backendtlspolicies", "BackendTLSPolicy", True)],
        "rbac.authorization.k8s.io/v1": [
            ("roles", "Role", True), ("rolebindings", "RoleBinding", True),
            ("clusterroles", "ClusterRole", False), ("clusterrolebindings", "ClusterRoleBinding", False),
        ],
    }.items():
        name, version = group.split("/")
        v = {"groupVersion": group, "version": version}
        groups.append({"name": name, "preferredVersion": v, "versions": [v]})
        docs[f"/apis/{group}"] = discovery(group, resources)
    docs["/apis"] = {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups}
    return docs


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        doc = self.server.documents.get(urlsplit(self.path).path)
        self.send_response(200 if doc is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(doc if doc is not None else {
            "apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404,
        }).encode())

    def log_message(self, *_):
        pass


def provider_values():
    base = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION, "imagePullSecrets": [{"name": "adapter"}]}
    registry = {
        **base, "registryId": "zot", "callerUri": "spiffe://fixture.test/api/registry",
        "emptyScopes": True, "profiles": {"amd64": {"platforms": ["linux/amd64"]}},
        "materialFiles": {key: f"registry {key}" for key in ("tls.crt", "tls.key", "client-ca.crt")},
    }
    account = "account-fixture"

    def pin(name, namespace=account):
        return {"name": name, "namespace": namespace, "uid": UID}

    route = {
        **base, "accountId": account, "caller": {"uri": "spiffe://fixture.test/api/route", "spkiSha256": "a" * 64},
        "kaname": {"address": "kaname-internal.prt-kaname.svc.cluster.local:9091",
                   "peerUri": "spiffe://fixture.test/kaname"},
        "kubernetes": {"apiServerIP": "10.96.0.1", "apiServerEndpoints": [{"ip": "172.19.0.2", "port": 6443}]},
        "bindings": [{
            "address": {"accountId": account, "projectId": "project-fixture",
                        "applicationId": "iap-0123456789abcdefg", "environmentId": "ien-0123456789abcdefg"},
            "httpRoute": pin("route-one"), "gateway": pin("gateway-one"), "gatewayClass": pin("envoy", ""),
            "service": pin("backend"), "backendProtocol": "http", "componentId": "web", "routeId": "public",
            "routeVersion": "initial", "listenerName": "https", "hostname": "app.fixture.test",
            "controllerName": "gateway.envoyproxy.io/prt-envoy", "tlsSecretName": "route-tls", "servicePort": 8080,
        }],
        "materialFiles": {key: f"route {key}" for key in
                          ("tls.crt", "tls.key", "client-ca.crt", "kaname.crt", "kaname.key", "kaname-ca.crt")},
    }
    return {
        "proxy": {"enabled": True}, "registryOwner": registry, "routeReference": route,
        "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
    }


class ProxyRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = TemporaryDirectory(prefix="iori-proxy-render.")
        cls.addClassCleanup(cls.work.cleanup)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.documents = kube_documents()
        thread = Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()

        def stop_server():
            cls.server.shutdown()
            thread.join()
            cls.server.server_close()

        cls.addClassCleanup(stop_server)
        cls.kubeconfig = Path(cls.work.name) / "kubeconfig"
        cls.kubeconfig.write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{cls.server.server_port}"}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
            "users": [{"name": "fixture", "user": {}}],
        }))
        cls.kubeconfig.chmod(0o600)

    def setUp(self):
        self.server.documents = kube_documents()

    def render(self, values, expected=None, server=True, release="iori-proxy", chart=CHART, base_values=None):
        inputs = Path(self.work.name) / "values.json"
        inputs.write_text(json.dumps(values))
        command = [
            "helm", "template", release, str(chart), "-n", NAMESPACE,
            "--kubeconfig", str(self.kubeconfig), f"--dry-run={'server' if server else 'client'}",
            "--disable-openapi-validation", "--skip-crds",
        ]
        if base_values is not None:
            command.extend(["-f", str(base_values)])
        proc = subprocess.run(command + ["-f", str(inputs)], text=True, capture_output=True, timeout=15)
        if expected is not None:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(expected, proc.stderr)
            return {}
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = [resource for resource in yaml.safe_load_all(proc.stdout) if resource]
        by_key = {(resource["kind"], resource["metadata"]["name"]): resource for resource in docs}
        self.assertEqual(len(by_key), len(docs), "duplicate rendered object")
        return by_key

    def test_consolidated_listeners_preserve_scope_and_credentials(self):
        docs = self.render(provider_values())
        self.assertEqual([name for kind, name in docs if kind == "Deployment"], ["iori-proxy"])
        self.assertEqual([name for kind, name in docs if kind == "ServiceAccount"], ["iori-proxy"])
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod"})
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]
        spec = pod["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["imagePullSecrets"], [{"name": "adapter"}])
        container, = spec["containers"]
        self.assertEqual(container["args"], ["proxy", "--config", "/var/run/iori/proxy/config.json"])
        self.assertEqual(container["image"], IMAGE)
        self.assertEqual(container["readinessProbe"]["tcpSocket"]["port"], "route-reference")
        volumes = {v["name"]: v for v in spec["volumes"]}
        config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]
        self.assertTrue(config["immutable"])
        self.assertEqual(json.loads(config["data"]["config.json"]), {"version": 1, "listeners": [
            {"name": "registry", "mode": "registry", "configFile": "/var/run/iori/registry-owner/config.json"},
            {"name": "route-reference", "mode": "route-reference", "configFile": "/var/run/iori/route-reference/config.json"},
        ]})
        for mode, service, port in (
            ("registry", "iori-registry-owner", 8443), ("route-reference", "iori-route-reference", 9443)
        ):
            endpoint = docs["Service", service]["spec"]
            self.assertEqual(endpoint["type"], "ClusterIP")
            self.assertEqual(endpoint["selector"], docs["Deployment", "iori-proxy"]["spec"]["selector"]["matchLabels"])
            self.assertEqual(endpoint["ports"], [{"name": "https", "port": 443, "targetPort": mode, "protocol": "TCP"}])
            self.assertIn({"name": mode, "containerPort": port, "protocol": "TCP"}, container["ports"])
            sources = volumes[mode]["projected"]["sources"]
            material = docs["Secret", sources[0]["secret"]["name"]]
            self.assertTrue(material["immutable"])
            own = json.loads(b64decode(material["data"]["config.json"]))
            self.assertEqual(own["listen"]["address"], f":{port}")
            self.assertEqual(b64decode(material["data"]["tls.key"]).decode(),
                             f"{'registry' if mode == 'registry' else 'route'} tls.key")
            if mode == "registry":
                self.assertEqual(len(sources), 1)
                self.assertEqual(own["upstream"]["username"], "iori-reader")
                self.assertEqual(b64decode(material["data"]["zot-password"]), b"fixture-password")
                self.assertNotIn("kaname.key", material["data"])
            else:
                self.assertEqual(sources[1]["serviceAccountToken"]["path"], "kube-token")
                self.assertEqual(sources[2]["configMap"]["name"], "kube-root-ca.crt")
                self.assertEqual(own["bindings"][0]["httpRoute"]["uid"], UID)
                self.assertNotIn("zot-password", material["data"])
        for kind, name in (("RoleBinding", "iori-route-reference"), ("ClusterRoleBinding", "iori-route-reference-prt-iori")):
            self.assertEqual(docs[kind, name]["subjects"], [
                {"kind": "ServiceAccount", "name": "iori-proxy", "namespace": NAMESPACE},
            ])
        for kind, name in (("Role", "iori-route-reference"), ("ClusterRole", "iori-route-reference-prt-iori")):
            for rule in docs[kind, name]["rules"]:
                self.assertEqual(rule["verbs"], ["get"])
                self.assertEqual(len(rule["resourceNames"]), 1)
                self.assertNotIn("*", rule["resourceNames"])
        net = docs["NetworkPolicy", "iori-proxy"]["spec"]
        source, = net["ingress"]
        self.assertEqual(source["from"], [{"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api",
        }}}])
        self.assertEqual([port["port"] for port in source["ports"]], ["registry", "route-reference"])
        self.assertTrue(all(rule["to"] and rule["ports"] for rule in net["egress"]))

    def test_single_provider_and_standalone_render(self):
        values = provider_values()
        values["routeReference"]["enabled"] = False
        registry_only = self.render(values)
        self.assertIn(("Deployment", "iori-proxy"), registry_only)
        self.assertNotIn(("RoleBinding", "iori-route-reference"), registry_only)
        self.assertNotIn(("Service", "iori-route-reference"), registry_only)
        values["registryOwner"]["enabled"] = False
        values["routeReference"]["enabled"] = True
        route_only = self.render(values, server=False)
        self.assertIn(("Deployment", "iori-proxy"), route_only)
        self.assertNotIn(("Service", "iori-registry-owner"), route_only)
        values["proxy"]["enabled"] = False
        values["registryOwner"]["enabled"] = True
        standalone = self.render(values)
        self.assertIn(("Deployment", "iori-registry-owner"), standalone)
        self.assertIn(("Deployment", "iori-route-reference"), standalone)
        self.assertNotIn(("Deployment", "iori-proxy"), standalone)
        self.assertEqual(standalone["RoleBinding", "iori-route-reference"]["subjects"][0]["name"], "iori-route-reference")

    def test_refuses_mixed_images_empty_proxy_or_missing_zot(self):
        values = provider_values()
        mismatch = deepcopy(values)
        mismatch["routeReference"]["image"] = "fixture.test/other@sha256:" + "b" * 64
        self.render(mismatch, expected="same pinned adapter image and source revision")
        empty = {"proxy": {"enabled": True}}
        self.render(empty, expected="at least one enabled registryOwner or routeReference", server=False)
        self.render(values, expected="install the Zot CA and scoped reader", server=False)

    def test_refuses_prepackaged_provider_and_foreign_route_scope(self):
        values = provider_values()
        duplicate = deepcopy(values)
        duplicate["components"] = [{"apiVersion": "apps/v1", "kind": "Deployment",
                                    "metadata": {"name": "iori-registry-owner", "namespace": NAMESPACE}}]
        self.render(duplicate, expected="prepackaged proxy provider resources")
        values["routeReference"]["bindings"][0]["service"]["namespace"] = "foreign"
        self.render(values, expected="Service must be an exact name in the expected scope")

    def add_installed_resource(self, kind, document, release):
        plural = {
            "ServiceAccount": "serviceaccounts", "Role": "roles", "RoleBinding": "rolebindings",
            "ValidatingAdmissionPolicy": "validatingadmissionpolicies",
            "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings",
            "WALAdmission": "waladmissions", "Cluster": "clusters", "ConfigMap": "configmaps",
            "Pod": "pods", "PersistentVolumeClaim": "persistentvolumeclaims",
            "Service": "services", "Deployment": "deployments", "Secret": "secrets",
        }[kind]
        prefix = "/api/v1" if document["apiVersion"] == "v1" else "/apis/" + document["apiVersion"]
        meta = document["metadata"]
        if meta.get("namespace"):
            prefix += f"/namespaces/{meta['namespace']}"
        if release:
            meta.setdefault("annotations", {}).update({
                "meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": meta.get("namespace", NAMESPACE),
            })
        self.server.documents[f"{prefix}/{plural}/{meta['name']}"] = document

    def install_wal_fixture(self, vault=False):
        wal = {"profile": "kind-single-node", "ownerWorkload": "iori-proxy"}
        record_values = {"walAdmission": {**wal, "enabled": True}, "postgresql": {"enabled": False}}
        records = self.render(record_values, server=False, release="iori-wal-record")
        self.assertEqual(records["ServiceAccount", "iori-proxy"]["automountServiceAccountToken"], False)
        grant = records["Role", "iori-wal-admission-publisher"]["rules"]
        self.assertEqual(grant, [{"apiGroups": ["iori.pro-robotech.io"], "resources": ["waladmissions"],
                                  "resourceNames": ["iori-mvp"], "verbs": ["get", "update"]}])
        bound = records["RoleBinding", "iori-wal-admission-publisher"]["subjects"]
        self.assertEqual(bound, [{"kind": "ServiceAccount", "name": "iori-proxy", "namespace": NAMESPACE}])
        guard = records["ValidatingAdmissionPolicy", "iori-kind-wal-genesis"]["spec"]
        self.assertIn("system:serviceaccount:prt-iori:iori-proxy", guard["matchConditions"][0]["expression"])
        self.assertIn("oldObject.spec.generation == '0' && !oldObject.spec.active", guard["validations"][0]["expression"])
        self.assertIn("object.spec.generation == '1' && object.spec.active", guard["validations"][0]["expression"])
        policy = records["ValidatingAdmissionPolicy", "iori-kind-wal-genesis"]
        admission = records["WALAdmission", "iori-mvp"]
        admission["metadata"].update(uid=UID, resourceVersion="11", generation=1)
        for (kind, _), document in records.items():
            self.add_installed_resource(kind, document, "iori-wal-record")

        db_values = yaml.safe_load((CHART.parent / "kind-mvp/prerequisites/iori-postgres.yaml").read_text())
        db_values["walAdmission"].update(wal)
        for key, file in (("walObservationSQL", "wal-observation-functions.sql"), ("walGenesisSQL", "wal-genesis.sql")):
            db_values["postgresql"][key] = (CHART.parent / "postgresql" / file).read_text()
        if vault:
            for key, file in (("vaultProjectionJournalSQL", "20261207030000_vault_projection_journal.sql"),
                              ("vaultRouteAttemptSQL", "20261207010000_vault_route_attempts.sql")):
                db_values["postgresql"][key] = (CHART.parent / "postgresql" / file).read_text()
        bootstrap = self.render(db_values, release="iori-postgres")
        if vault:
            for name in ("iori-vault-projection-proof-connection", "iori-vault-projection-reconcile-connection",
                         "iori-vault-route-connection"):
                secret = bootstrap["Secret", name]
                secret["data"] = {key: b64encode(value.encode()).decode() for key, value in secret.pop("stringData").items()}
                self.add_installed_resource("Secret", secret, "iori-postgres")
            self.add_installed_resource("Secret", {"apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "iori-postgres-ca", "namespace": NAMESPACE},
                "data": {"ca.crt": b64encode(b"fixture-postgres-ca").decode()},
            }, None)
        intake = bootstrap["ConfigMap", "iori-wal-genesis-intake"]
        bound = json.loads(intake["data"]["intake.json"])
        self.assertEqual(bound["ownerWorkload"], "iori-proxy")
        identity = bound.pop("identity")
        self.assertEqual(identity, sha256(json.dumps(bound, separators=(",", ":"), sort_keys=True).encode()).hexdigest())
        cluster = bootstrap["Cluster", "iori-postgres"]
        self.assertEqual(cluster["metadata"]["annotations"]["iori.pro-robotech.io/wal-genesis-intake"], identity)
        peers = bootstrap["NetworkPolicy", "iori-wal-genesis-fence"]["spec"]["ingress"][0]["from"]
        self.assertEqual(peers[-1], {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
        }}})
        cluster_uid = "20000000-1234-4234-8234-000000000000"
        cluster["metadata"]["uid"] = cluster_uid
        cluster["status"] = {"readyInstances": 2, "currentPrimary": "iori-postgres-1", "targetPrimary": "iori-postgres-1"}
        self.add_installed_resource("Cluster", cluster, "iori-postgres")
        self.add_installed_resource("ConfigMap", intake, "iori-postgres")
        for index in (1, 2):
            name = f"iori-postgres-{index}"
            self.add_installed_resource("Pod", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {
                    "name": name, "namespace": NAMESPACE, "uid": f"{index + 2}0000000-1234-4234-8234-000000000000",
                    "labels": {"cnpg.io/cluster": "iori-postgres"},
                    "ownerReferences": [{"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
                                         "name": "iori-postgres", "uid": cluster_uid, "controller": True}],
                },
                "spec": {"nodeName": "iori-control-plane"},
                "status": {"phase": "Running", "podIP": f"10.244.0.{index + 1}",
                           "conditions": [{"type": "Ready", "status": "True"}]},
            }, None)
            self.add_installed_resource("PersistentVolumeClaim", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name, "namespace": NAMESPACE},
                "spec": {"volumeName": f"pvc-original-{index}"}, "status": {"phase": "Bound"},
            }, None)

        values = provider_values()
        values["routeReference"]["enabled"] = False
        values["walAdmission"].update(wal)
        values["proxy"]["image"] = IMAGE
        values["walOwner"] = {
            "enabled": True, "image": "fixture.test/iori-wal-owner@sha256:" + "d" * 64, "sourceRevision": REVISION,
            "callerUri": "spiffe://fixture.test/api/wal",
            "kubernetes": {"apiServerIP": "10.96.0.1"},
            "materialFiles": {key: f"wal {key}" for key in ("tls.crt", "tls.key", "client-ca.crt")},
        }
        return values, policy, admission, intake

    def install_vault_fixture(self):
        values, _, _, _ = self.install_wal_fixture(vault=True)
        values["api"] = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION, "database": {"kindGenesis": True}}
        values["routeReference"]["enabled"] = True
        for role, name, pin in (("vaultRoute", "iori-vault-route", "b"), ("projectionProof", "iori-vault-projection-proof", "c"),
                                ("projectionReconciler", "iori-vault-projection-reconcile", "d")):
            values["walOwner"].setdefault("allowedCallers", {})[role] = {
                "uri": f"spiffe://fixture.test/ns/{NAMESPACE}/sa/{name}", "spkiSha256": pin * 64,
            }

        def cert(name):
            return f"-----BEGIN CERTIFICATE-----\n{name}\n-----END CERTIFICATE-----\n"

        def add_source(kind, name, release, data):
            secret = kind == "Secret"
            document = {"apiVersion": "v1", "kind": kind, "immutable": True,
                "metadata": {"name": name, "namespace": "prt-openbao", "uid": UID, "resourceVersion": "1",
                             "labels": {"app.kubernetes.io/managed-by": "Helm"}},
                "data": {key: b64encode(value.encode()).decode() for key, value in data.items()} if secret else data,
            }
            if secret:
                document["type"] = "kubernetes.io/tls"
            self.add_installed_resource(kind, document, release)

        origin = "https://openbao.prt-openbao.svc.cluster.local:8200"
        jwt = {"authMount": "iori-kind", "role": "kaname", "revisionDigest": "sha256:" + "e" * 64}
        digest = "sha256:" + sha256("\0".join(("iori-openbao-profile-v1", origin, "", jwt["authMount"],
                                             jwt["role"], jwt["revisionDigest"])).encode()).hexdigest()
        verifier = "iori-projection-install-readback"
        expected = {"version": 1, "authMount": "iori-projection-cert", "installationId": "iori-mvp", "profileDigest": digest,
                    "closedBootstrap": True, "subjects": {}, "workloads": {},
                    "verifier": {"role": verifier, "policy": verifier, "commonName": verifier, "certificate": cert(verifier)}}
        add_source("ConfigMap", "openbao-ca", "openbao-materials", {"ca.crt": cert("openbao-ca")})
        add_source("Secret", "openbao-tls", "openbao-materials", {"ca.crt": cert("openbao-ca"), "tls.crt": cert("openbao")})
        add_source("Secret", "openbao-iori-projection-verifier", "openbao-d5-bootstrap",
                   {"tls.crt": cert(verifier), "tls.key": "fixture-verifier-key"})
        add_source("ConfigMap", "openbao-iori-jwt-bootstrap", "openbao-jwt-authority",
                   {"jwt-config.json": "{}", "jwt-role.json": "{}", "kaname-ca.crt": cert("kaname-ca")})
        vault = {"origin": origin, "profileDigest": digest, "openBao": jwt}
        wal = {"profile": "kind-single-node", "owner": {"origin": "https://iori-wal-owner.prt-iori.svc.cluster.local:443"}}
        authority = {"origin": "https://iori-api-projection.prt-iori.svc.cluster.local:11443"}
        config = {"version": 1, "installationId": "iori-mvp", "candidateAuthority": authority, "vault": vault, "wal": wal}
        values["vaultProjection"] = {"enabled": True, "image": "fixture.test/iori-vault-projection-owner@sha256:" + "f" * 64,
                                     "sourceRevision": REVISION, "readback": {"apiServerIP": "10.96.0.1"}}
        for mode in ("proof", "reconcile"):
            roles, files = {}, {}
            for field, purpose in (("metadata", "metadata"), ("profileRead", "profile")):
                role = f"iori-projection-{mode}-{purpose}"
                roles[field] = {"role": role, "policy": role, "commonName": role, "certificate": cert(role)}
                files[f"{purpose}.crt"] = cert(role)
                files[f"{purpose}.key"] = f"fixture-{role}-key"
            expected["workloads"][mode] = roles
            mode_config = dict(config)
            if mode == "proof":
                mode_config["proof"] = {"callers": [f"spiffe://fixture.test/ns/{NAMESPACE}/sa/iori-vault-route"]}
                files.update({"tls.crt": cert("projection-proof"), "tls.key": "fixture-proof-key", "client-ca.crt": cert("proof-ca")})
            else:
                files["catalog.json"] = '{"version":1,"subjects":[]}'
            values["vaultProjection"][mode] = {"configurationJSON": json.dumps(mode_config), "materialFiles": files}
        scripts = CHART.parent / "kind-mvp/prerequisites/helm/openbao-d5-bootstrap/files"
        add_source("ConfigMap", "openbao-iori-d5-bootstrap", "openbao-d5-bootstrap", {
            "projection-cert-auth.json": json.dumps(expected),
            "verify-projection.py": (scripts / "verify-projection.py").read_text(),
            "verify_jwt_profile.py": (scripts / "verify_jwt_profile.py").read_text(),
        })
        route_config = {"version": 1, "installationId": "iori-mvp", "vault": vault, "wal": wal, "proof": {},
            "kaname": {"iamAddress": "kaname-internal.prt-kaname.svc.cluster.local:9091", "audience": origin,
                       "introspectionUrl": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect"},
            "projection": {"owner": {"origin": "https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443"}},
        }
        values["vaultRoute"] = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION,
            "configurationJSON": json.dumps(route_config), "bodyKeyBase64": b64encode(bytes(range(32))).decode(),
            "materialFiles": {"tls.crt": cert("vault-route"), "tls.key": "fixture-route-key", "client-ca.crt": cert("route-ca")},
        }
        return values

    def enable_cli_login_fixture(self, values):
        issuer = "https://kaname.fixture.test"
        primary_audience = "https://iori.fixture.test"
        bootstrap = "https://kaname.fixture.test/bootstrap"
        route = json.loads(values["vaultRoute"]["configurationJSON"])
        vault_audience = route["kaname"]["audience"]
        route["kanameIssuer"] = issuer
        values["vaultRoute"]["configurationJSON"] = json.dumps(route)
        runtime, options = {}, {"enabled": True}
        for mode, origin, audience in (("primary", primary_audience, primary_audience),
                                       ("vault", "https://vault.fixture.test", vault_audience)):
            runtime[mode] = {"origin": origin, "allowedAcrs": ["fixture-acr"],
                             "kaname": {"issuer": issuer, "origin": issuer, "audience": audience}}
            options[mode] = {"secretName": f"fixture-{mode}-oauth", "enrollment": {
                "image": IMAGE, "clientName": f"fixture-cli-{mode}", "kanameNamespace": "prt-kaname",
                "kanameTrustDomain": "fixture.test", "bootstrapAudience": bootstrap, "kubernetes": {"apiServerIP": "10.96.0.1"},
                "materialFiles": {"kaname-ca.pem": "-----BEGIN CERTIFICATE-----\nfixture-ca\n",
                                  "mint.crt": "-----BEGIN CERTIFICATE-----\nfixture-mint\n",
                                  "edge.crt": "-----BEGIN CERTIFICATE-----\nfixture-edge\n",
                                  "mint.key": "-----BEGIN PRIVATE KEY-----\nfixture-mint\n",
                                  "edge.key": "-----BEGIN PRIVATE KEY-----\nfixture-edge\n"},
            }}
        config = {"cliLogin": runtime, "runtime": {"kanameIssuer": issuer, "publicKaname": {"audience": primary_audience}},
                  "platform": {"vault": {"authMode": "protected-oauth", "protected": {"kaname": {"audience": vault_audience}}}}}
        values["api"].update(cliLogin=options, materialFiles={"config.json": json.dumps(config)}, peers={"public": [{
            "namespace": "prt-envoy", "podLabels": {"gateway.envoyproxy.io/owning-gateway-name": "iori-public-edge",
                                                      "gateway.envoyproxy.io/owning-gateway-namespace": NAMESPACE},
        }]})
        values["portalEdge"] = {"enabled": True, "tlsSecret": "fixture-public-tls", "backendCAConfigMap": "fixture-api-ca",
                                "vault": {"tlsSecret": "fixture-vault-tls"}}
        meta = {"name": "kaname", "namespace": "prt-kaname", "labels": {"app.kubernetes.io/managed-by": "Helm"}}
        self.add_installed_resource("Deployment", {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {**meta, "generation": 1},
            "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "kaname", "env": [
                {"name": "KANAME_CONFIG_PATH", "value": "/etc/kaname/config.yaml"},
                {"name": "KANAME_INTERACTIVE_CLIENT_AUDIENCE", "value": primary_audience},
                {"name": "KANAME_BOOTSTRAP_TOKEN_AUDIENCE", "value": bootstrap},
            ], "volumeMounts": [{"name": "config", "mountPath": "/etc/kaname", "readOnly": True}]}],
                "volumes": [{"name": "config", "configMap": {"name": "kaname-config"}}],
            }}}, "status": {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1},
        }, "kaname")
        self.add_installed_resource("ConfigMap", {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {**meta, "name": "kaname-config"},
            "data": {"config.yaml": yaml.safe_dump({"authn": {"interactive-client": {"allowed-audiences": [primary_audience, vault_audience]}}})},
        }, "kaname")

    def enable_admin_and_cold_controller_fixture(self, values):
        api = values["api"]["materialFiles"]
        config = json.loads(api["config.json"])
        maintenance_mount = "/var/run/iori/api"
        config["maintenance"] = {
            "listen": {"address": "127.0.0.1:10443", "certificateFile": f"{maintenance_mount}/maintenance.crt",
                       "keyFile": f"{maintenance_mount}/maintenance.key", "clientCAFile": f"{maintenance_mount}/maintenance-ca.crt"},
            "bindings": [{"callerUri": "spiffe://fixture.test/maintenance/operator", "subjectId": "user:fixture-operator",
                          "clientId": "fixture-operator-client"}],
        }
        api.update({"config.json": json.dumps(config), "maintenance.crt": "fixture-admin-certificate",
                    "maintenance.key": "fixture-admin-key", "maintenance-ca.crt": "fixture-admin-client-ca"})
        values["admin"] = {"enabled": True, "image": "fixture.test/iori-admin@sha256:" + "2" * 64,
                           "sourceRevision": REVISION, "operatorGroup": "fixture-operators"}

        release = "iori-controller-enrollment"
        credential = "iori-controller-credential"
        image = "fixture.test/iori-controller@sha256:" + "3" * 64
        mount = "/var/run/iori/controller"
        credentials = "/var/run/iori/controller-credential"
        kubernetes = "/var/run/iori/kubernetes"
        account_id, controller_id = "acc0123456789abcdefg", "sva0123456789abcdefg"
        issuance = "https://kaname-internal.prt-kaname.svc.cluster.local:9096"
        audience = "https://iori-private.fixture.test"
        prepared = {
            "version": 1, "installationId": "iori-mvp", "accountId": account_id, "serviceAccountId": controller_id,
            "audience": audience, "issuance": {"origin": issuance}, "kubernetes": {
                "namespace": NAMESPACE, "secret": credential, "caFile": f"{kubernetes}/ca.crt", "tokenFile": f"{kubernetes}/token",
            },
        }
        self.add_installed_resource("ConfigMap", {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": release, "namespace": NAMESPACE, "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"iori.pro-robotech.io/controller-enrollment-mode": "prepare"}},
            "data": {"config.json": json.dumps(prepared), "controllerImage": image, "sourceRevision": REVISION,
                     "kubernetesTokenAudience": "fixture-kube-audience"},
        }, release)
        config = {"version": 1, "installationId": "iori-mvp", "coldStart": True, "pollInterval": "5s", "timeout": "3s",
                  "environments": [], "projectTemplates": [], "iori": {
            "accountId": account_id, "controllerId": controller_id, "privateAudience": audience,
            "connection": {"origin": "https://iori-api-private.prt-iori.svc.cluster.local:9443",
                           "peerUri": "spiffe://fixture.test/iori/api-private", "tls": {
                               "certificateFile": f"{mount}/client.crt", "keyFile": f"{mount}/client.key", "caFile": f"{mount}/api-ca.crt",
                           }},
            "enrolledCredential": {"receiptFile": f"{credentials}/profile.json", "privateKeyFile": f"{credentials}/private-key.pem",
                                   "issuance": {"origin": issuance, "caFile": f"{mount}/issuer-ca.crt", "spkiSha256": "b" * 64},
                                   "tokenKeys": [{"id": "fixture-key", "algorithm": "ES256", "pemFile": f"{mount}/issuer.pem"}],
                                   "maxTokenTtl": "1m"},
        }}
        files = {name: f"fixture-controller-{name}" for name in ("client.crt", "client.key", "api-ca.crt", "issuer-ca.crt", "issuer.pem")}
        peers = [{"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": port} for port in (9091, 9096, 9097, 9098)]
        peers.append({"namespace": "kube-system", "podLabels": {"component": "kube-apiserver"}, "port": 6443})
        values["assignmentController"] = {"enabled": True, "image": image, "sourceRevision": REVISION,
            "enrollmentRelease": release, "enrollmentSecret": credential, "materialFiles": {**files, "config.json": json.dumps(config)},
            "egressPeers": peers,
        }

    def test_proxy_render_consumes_the_exact_wal_record_and_separates_mounts(self):
        values, policy, _, intake = self.install_wal_fixture()
        release = self.render(values)
        self.assertEqual([name for kind, name in release if kind == "Deployment"], ["iori-proxy"])
        self.assertFalse({kind for kind, _ in release} & {"ServiceAccount", "Job", "Pod", "CronJob"})
        pod = release["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-proxy")
        owner, = pod["containers"]
        start, = pod["initContainers"]
        self.assertEqual(owner["image"], IMAGE)
        self.assertEqual(start["image"], values["walOwner"]["image"])
        self.assertEqual(start["args"], ["genesis", "--config", "/var/run/iori/wal-genesis/config.json"])
        self.assertEqual([mount["name"] for mount in start["volumeMounts"]], ["genesis-material"])
        self.assertNotIn("genesis-material", [mount["name"] for mount in owner["volumeMounts"]])
        self.assertEqual(pod["nodeSelector"]["kubernetes.io/hostname"], "iori-control-plane")
        volumes = {item["name"]: item for item in pod["volumes"]}
        init_sources = volumes["genesis-material"]["projected"]["sources"]
        reader_sources = volumes["postgres-wal"]["projected"]["sources"]
        self.assertIn("iori-db-wal-genesis-connection", [item["secret"]["name"] for item in init_sources if "secret" in item])
        self.assertNotIn("iori-db-wal-genesis-connection", [item["secret"]["name"] for item in reader_sources if "secret" in item])
        for sources in (init_sources, reader_sources):
            self.assertEqual([source["serviceAccountToken"] for source in sources if "serviceAccountToken" in source],
                             [{"expirationSeconds": 600, "path": "token"}])
        service = release["Service", "iori-wal-owner"]["spec"]
        self.assertEqual(service["ports"][0]["targetPort"], "postgres-wal")
        self.assertIn({"name": "postgres-wal", "containerPort": 10443, "protocol": "TCP"}, owner["ports"])
        self.assertEqual(owner["readinessProbe"]["tcpSocket"]["port"], "postgres-wal")
        self.assertEqual(release["RoleBinding", "iori-wal-owner"]["subjects"][0]["name"], "iori-proxy")
        bad = deepcopy(policy["spec"])
        policy["spec"]["validations"][0]["expression"] = "true"
        self.render(values, expected="exact Kind WAL publication admission policy")
        policy["spec"] = bad
        original = intake["data"]["intake.json"]
        intake["data"]["intake.json"] = original.replace("iori-proxy", "iori-wal-owner")
        self.render(values, expected="exact prepared Kind database")

    def test_one_iori_release_creates_closed_clients_and_orders_both_pods(self):
        values, _, admission, intake = self.install_wal_fixture()
        values["api"] = {"enabled": True, "image": IMAGE, "sourceRevision": REVISION,
                         "database": {"kindGenesis": True}}
        docs = self.render(values, release="iori")
        self.assertFalse(admission["spec"]["active"], "fixture must not publish a previous WAL receipt")
        self.assertFalse({kind for kind, _ in docs} & {"Job", "CronJob", "Pod"})
        proxy = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        api = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual([c["name"] for c in proxy["initContainers"]], ["genesis", "open-database-clients"])
        self.assertEqual([c["name"] for c in api["initContainers"]], ["wait-database-clients", "iori-migrate"])
        self.assertNotIn("--open", api["initContainers"][0]["args"])
        self.assertIn("--open", proxy["initContainers"][1]["args"])
        for pod in api, proxy:
            for container in pod["containers"]:
                self.assertNotIn("database-clients", [m["name"] for m in container["volumeMounts"]])
            sources = next(v for v in pod["volumes"] if v["name"] == "database-clients")["projected"]["sources"]
            self.assertEqual([list(source)[0] for source in sources],
                             ["configMap", "configMap", "configMap", "serviceAccountToken"])
        self.assertEqual(docs["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"], [])
        for role, verbs in (("reader", ["get"]), ("opener", ["get", "update"])):
            rule = docs["Role", f"iori-postgres-clients-{role}"]["rules"][0]
            self.assertEqual(rule, {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"],
                                    "resourceNames": ["iori-postgres-clients"], "verbs": verbs})
        binding = docs["ValidatingAdmissionPolicyBinding", "iori-kind-database-clients"]["spec"]
        self.assertEqual(binding["paramRef"], {"name": "iori-mvp", "namespace": NAMESPACE,
                                               "parameterNotFoundAction": "Deny"})
        policy = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]
        conditions = " ".join(item["expression"] for item in policy["validations"])
        self.assertIn(json.loads(intake["data"]["intake.json"])["identity"], conditions)
        self.assertIn("params.spec.generation == '1' && params.spec.active", conditions)
        self.assertIn("!has(oldObject.spec.ingress) || size(oldObject.spec.ingress) == 0", conditions)
        self.assertIn("object.spec.ingress[0].ports[0].port == 5432", conditions)

    def test_one_iori_release_serves_vault_proof_after_genesis_and_keeps_acl_separate(self):
        values = self.install_vault_fixture()
        docs = self.render(values, release="iori")
        proof = "iori-vault-projection-proof"
        reconciler = "iori-vault-projection-reconcile"
        self.assertNotIn(("Deployment", proof), docs)
        self.assertNotIn(("ServiceAccount", proof), docs)
        self.assertNotIn(("NetworkPolicy", proof), docs)
        self.assertFalse({kind for kind, _ in docs} & {"Pod", "Job", "CronJob"})
        template = docs["Deployment", "iori-proxy"]["spec"]["template"]
        pod = template["spec"]
        selector = {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                    "iori.pro-robotech.io/vault-projection-proof": "true"}
        service = docs["Service", proof]["spec"]
        self.assertEqual(service["selector"], selector)
        self.assertTrue(all(template["metadata"]["labels"][key] == value for key, value in selector.items()))
        self.assertEqual(service["type"], "ClusterIP")
        self.assertEqual(service["ports"], [{"name": "https", "port": 443, "targetPort": "vault-proof", "protocol": "TCP"}])
        self.assertEqual([container["name"] for container in pod["initContainers"]], ["genesis", "open-database-clients"])
        container, = pod["containers"]
        self.assertIn({"name": "vault-proof", "containerPort": 12443, "protocol": "TCP"}, container["ports"])
        for init in pod["initContainers"]:
            self.assertFalse({"openbao-readback", "vault-projection-proof"} & {m["name"] for m in init["volumeMounts"]})
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["openbao-readback"]["configMap"], {
            "name": "openbao-iori-projection-cert-profile", "optional": True, "defaultMode": 0o440,
            "items": [{"key": "profile.json", "path": "profile.json"}],
        })
        mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
        self.assertTrue(mounts["openbao-readback"]["readOnly"])
        self.assertEqual(mounts["openbao-readback"]["mountPath"], "/run/iori/openbao-readback")
        self.assertEqual(mounts["vault-projection-proof"]["mountPath"], "/run/iori/vault-projection-proof")
        self.assertTrue(mounts["vault-projection-proof"]["readOnly"])
        sources = volumes["vault-projection-proof"]["projected"]["sources"]
        self.assertTrue(all(list(item) == ["secret"] for item in sources))
        self.assertEqual([item["secret"]["name"] for item in sources[1:]], [proof + "-connection", "iori-postgres-ca"])
        material = docs["Secret", sources[0]["secret"]["name"]]
        self.assertTrue(material["immutable"])
        self.assertEqual(b64decode(material["data"]["tls.key"]), b"fixture-proof-key")
        config = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(config["proof"]["listen"]["address"], ":12443")
        self.assertEqual(config["vault"]["openBaoReadbackFile"], "/run/iori/openbao-readback/profile.json")
        self.assertEqual(config["vault"]["openBaoReadbackSubjects"], [])
        self.assertNotIn("catalogFile", config)
        proxy_config = docs["ConfigMap", volumes["proxy-config"]["configMap"]["name"]]["data"]["config.json"]
        listeners = {item["mode"]: item for item in json.loads(proxy_config)["listeners"]}
        self.assertEqual(list(listeners), ["registry", "route-reference", "openbao-user", "vault-projection-proof", "postgres-wal"])
        self.assertEqual(listeners["vault-projection-proof"]["configFile"], "/run/iori/vault-projection-proof/config.json")

        acl_spec = docs["Deployment", "iori-acl-controller"]["spec"]
        acl_selector = {"app.kubernetes.io/name": "iori-acl-controller", "app.kubernetes.io/instance": "iori-acl-controller",
                        "app.kubernetes.io/component": "vault-projection-reconcile"}
        self.assertEqual(acl_spec["selector"]["matchLabels"], acl_selector)
        self.assertEqual(docs["NetworkPolicy", reconciler]["spec"]["podSelector"]["matchLabels"], acl_selector)
        acl = acl_spec["template"]["spec"]
        self.assertNotIn(("ServiceAccount", "iori-acl-controller"), docs)
        self.assertEqual(acl["serviceAccountName"], reconciler)
        readback, = acl["initContainers"]
        self.assertEqual(readback["name"], "openbao-readback")
        self.assertEqual(readback["command"], ["python3", "-IB", "/etc/iori-run/publish.py"])
        self.assertIn({"name": "verifier-kubernetes", "mountPath": "/etc/iori-kube", "readOnly": True}, readback["volumeMounts"])
        self.assertIn({"name": "verifier-identity", "mountPath": "/etc/iori-verifier", "readOnly": True}, readback["volumeMounts"])
        self.assertNotIn("verifier-kubernetes", [item["name"] for item in acl["containers"][0]["volumeMounts"]])
        self.assertNotIn("verifier-identity", [item["name"] for item in acl["containers"][0]["volumeMounts"]])
        acl_material = next(item for item in acl["volumes"] if item["name"] == "material")["projected"]["sources"]
        self.assertTrue(acl_material[0]["secret"]["name"].startswith(f"{reconciler}-material-"))
        self.assertEqual(acl_material[1]["secret"]["name"], f"{reconciler}-connection")
        self.assertEqual(docs["Role", "iori-vault-projection-readback"]["rules"], [{"apiGroups": [""], "resources": ["configmaps"],
            "resourceNames": ["openbao-iori-projection-cert-profile"], "verbs": ["get", "update"],
        }])
        self.assertEqual(docs["RoleBinding", "iori-vault-projection-readback"]["subjects"], [
            {"kind": "ServiceAccount", "name": reconciler, "namespace": NAMESPACE},
        ])
        self.assertNotIn("data", docs["ConfigMap", "openbao-iori-projection-cert-profile"])
        receipt_labels = docs["ConfigMap", "openbao-iori-projection-cert-profile"]["metadata"]["labels"]
        self.assertEqual(receipt_labels["iori.pro-robotech.io/openbao-projection-ready"], "false")
        self.assertEqual(receipt_labels["app.kubernetes.io/instance"], reconciler)

        ingress = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        proof_ingress = next(rule for rule in ingress if rule["ports"] == [{"protocol": "TCP", "port": "vault-proof"}])
        route_selector = {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                          "iori.pro-robotech.io/vault-route": "true"}
        api_selector = {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}
        self.assertEqual(proof_ingress["from"], [{"podSelector": {"matchLabels": peer}} for peer in (api_selector, route_selector)])
        wal_ingress = next(rule for rule in ingress if rule["ports"] == [{"protocol": "TCP", "port": "postgres-wal"}])
        for peer in (selector, route_selector, acl_selector):
            self.assertIn({"podSelector": {"matchLabels": peer}}, wal_ingress["from"])
        route_ingress = next(rule for rule in ingress if {"protocol": "TCP", "port": "vault-route"} in rule["ports"])
        self.assertEqual(route_ingress["from"], [{"podSelector": {"matchLabels": api_selector}}])
        api_ingress = docs["NetworkPolicy", "iori-api"]["spec"]["ingress"]
        projection_ingress = next(rule for rule in api_ingress if rule["ports"] == [{"protocol": "TCP", "port": 11443}])
        self.assertEqual(projection_ingress["from"], [{"podSelector": {"matchLabels": peer}} for peer in (selector, acl_selector)])
        route_egress = docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"]
        self.assertIn({"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
                               "podSelector": {"matchLabels": selector}}],
                       "ports": [{"protocol": "TCP", "port": 12443}]}, route_egress)
        database_clients = json.loads(docs["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])["clients"]
        self.assertEqual(database_clients, [api_selector, route_selector, selector, acl_selector])
        admission = docs["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]
        for peer in (selector, route_selector, acl_selector):
            exact_selector = json.dumps(peer, separators=(",", ":"), sort_keys=True)
            self.assertTrue(any(exact_selector in item["expression"] for item in admission["validations"]))

    def test_one_iori_release_has_five_workloads_and_projects_only_cli_ids_to_proxy_main(self):
        values = self.install_vault_fixture()
        self.enable_cli_login_fixture(values)
        self.enable_admin_and_cold_controller_fixture(values)
        values["vaultRoute"].pop("bodyKeyBase64")
        docs = self.render(values, release="iori", base_values=KIND)
        route = "iori-vault-route"
        for kind in ("Deployment", "ServiceAccount", "NetworkPolicy"):
            self.assertNotIn((kind, route), docs)
        controller_kinds = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob"}
        self.assertEqual({(kind, name) for kind, name in docs if kind in controller_kinds}, {
            ("Deployment", "iori-api"), ("Deployment", "iori-controller"), ("Deployment", "iori-acl-controller"),
            ("Deployment", "iori-proxy"), ("StatefulSet", "iori-admin"),
        })
        self.assertNotIn(("PersistentVolumeClaim", "iori-controller-state"), docs)
        controller = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        self.assertEqual([item["name"] for item in controller["initContainers"]], ["enroll"])
        self.assertFalse(controller["automountServiceAccountToken"])
        self.assertEqual(controller["serviceAccountName"], "iori-controller-enrollment")
        controller_main, = controller["containers"]
        self.assertIn("installation", controller_main["readinessProbe"]["exec"]["command"])
        self.assertEqual({mount["name"] for mount in controller_main["volumeMounts"]}, {"material", "credential", "ops"})
        admin = docs["StatefulSet", "iori-admin"]["spec"]["template"]["spec"]
        self.assertEqual(admin["serviceAccountName"], "iori-admin")
        self.assertFalse(admin["automountServiceAccountToken"])
        self.assertNotIn("volumes", admin)
        admin_permissions = docs["Role", "iori-admin-exec"]["rules"]
        self.assertEqual([rule["resourceNames"] for rule in admin_permissions], [["iori-admin-0"], ["iori-admin-0"]])
        maintenance = json.loads(b64decode(docs["Secret", "iori-api-material"]["data"]["config.json"]))["maintenance"]
        self.assertEqual(maintenance["listen"]["address"], ":10443")
        self.assertTrue(maintenance["podAccess"])
        self.assertEqual(docs["Service", "iori-api-maintenance"]["spec"]["ports"][0]["port"], 10443)
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]
        service = docs["Service", route]["spec"]
        self.assertEqual(service, {"type": "ClusterIP",
            "selector": {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                         "iori.pro-robotech.io/vault-route": "true"},
            "ports": [{"name": "https", "port": 443, "targetPort": "vault-route", "protocol": "TCP"}],
        })
        self.assertTrue(all(pod["metadata"]["labels"][key] == value for key, value in service["selector"].items()))
        proxy = pod["spec"]
        self.assertEqual([item["name"] for item in proxy["initContainers"]], ["genesis", "open-database-clients"])
        for init in proxy["initContainers"]:
            self.assertNotIn("openbao-user", [mount["name"] for mount in init["volumeMounts"]])
        container, = proxy["containers"]
        self.assertIn({"name": "vault-route", "containerPort": 13443, "protocol": "TCP"}, container["ports"])
        self.assertIn({"name": "openbao-user", "mountPath": "/var/run/iori/vault-route", "readOnly": True}, container["volumeMounts"])
        volume = next(volume for volume in proxy["volumes"] if volume["name"] == "openbao-user")
        sources = [source["secret"] for source in volume["projected"]["sources"]]
        self.assertFalse(any(source.get("optional", False) for source in sources[:3]))
        self.assertEqual(sources[1:3], [
            {"name": "iori-vault-route-connection", "items": [{"key": "dsn", "path": "route.dsn"}]},
            {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": "postgres-ca.crt"}]},
        ])
        self.assertEqual(sources[3], {"name": "iori-vault-request-key", "items": [{"key": "body.key", "path": "body.key"}]})
        shared_key = docs["Secret", "iori-vault-request-key"]
        self.assertTrue(shared_key["immutable"])
        shared_bytes = b64decode(shared_key["data"]["body.key"])
        self.assertEqual(len(shared_bytes), 32)
        self.assertNotEqual(shared_bytes, bytes(32))
        for source, mode in zip(sources[4:], ("primary", "vault"), strict=True):
            self.assertEqual(source, {"name": f"fixture-{mode}-oauth", "optional": True,
                                      "items": [{"key": "client-id", "path": f"{mode}-client-id"}]})
            self.assertNotIn("data", docs["Secret", source["name"]])
        material = docs["Secret", sources[0]["name"]]
        self.assertTrue(material["immutable"])
        self.assertNotIn("body.key", material["data"])
        self.assertEqual(b64decode(material["data"]["tls.key"]), b"fixture-route-key")
        self.assertFalse({"primary-client-id", "vault-client-id", "oauth-client-secret", "route.dsn"} & set(material["data"]))
        config = json.loads(b64decode(material["data"]["config.json"]))
        self.assertEqual(config["listen"]["address"], ":13443")
        self.assertEqual(config["proof"]["bodyKeyId"], "v1")
        self.assertEqual(config["proof"]["bodyKeyFile"], "/var/run/iori/vault-route/body.key")
        self.assertEqual(config["proof"]["cliClientBindingFiles"], {
            "primaryClientIdFile": "/var/run/iori/vault-route/primary-client-id",
            "vaultClientIdFile": "/var/run/iori/vault-route/vault-client-id",
        })
        api_deployment = docs["Deployment", "iori-api"]["spec"]
        self.assertEqual(api_deployment["replicas"], 2)
        self.assertEqual(api_deployment["strategy"]["type"], "RollingUpdate")
        api_files = docs["Secret", "iori-api-material"]["data"]
        api_config = json.loads(b64decode(api_files["config.json"]))
        self.assertEqual(api_config["cliLogin"]["postgres"]["keys"], {
            "active": "v1", "files": {"v1": "/var/run/iori/api/cli-session-v1.key"},
        })
        for name in ("preconditions-v1.key", "cursors-v1.key", "vault-digests-v1.key", "cli-session-v1.key"):
            self.assertEqual(len(b64decode(api_files[name])), 32)
        api = api_deployment["template"]["spec"]
        protected = api_config["platform"]["vault"]["protected"]
        self.assertEqual(protected["bodyKeyId"], "v1")
        self.assertEqual(protected["bodyKeyFile"], "/var/run/iori/api/vault-route-body.key")
        material_sources = next(v["projected"]["sources"] for v in api["volumes"] if v["name"] == "material")
        self.assertIn({"secret": {"name": "iori-vault-request-key", "items": [
            {"key": "body.key", "path": "vault-route-body.key"},
        ]}}, material_sources)
        self.assertNotIn("vault-route-body.key", api_files)
        self.assertTrue(all(b64decode(data) != shared_bytes for data in api_files.values()))
        self.assertEqual([init["name"] for init in api["initContainers"]], [
            "wait-database-clients", "iori-migrate", "enroll-iori-api-oauth-primary", "enroll-iori-api-oauth-vault",
        ])

    def test_separate_vault_projection_retains_its_service_and_required_readback(self):
        values = self.install_vault_fixture()
        values["proxy"]["enabled"] = False
        chart = Path(self.work.name) / "vault-projection"
        chart.mkdir()
        (chart / "templates").mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: vault-projection\nversion: 0.1.0\n")
        (chart / "values.yaml").write_bytes((CHART / "values.yaml").read_bytes())
        for name in ("vault-projection.yaml", "_vault-projection.tpl", "_vault-projection-readback.tpl",
                     "vault-route.yaml", "_vault-route.tpl", "_private-adapter.tpl", "_portal-api.tpl",
                     "wal/_database-clients.tpl", "wal/_genesis.tpl"):
            (chart / "templates" / Path(name).name).write_bytes((CHART / "templates" / name).read_bytes())
        docs = self.render(values, release="iori-api", chart=chart)
        proof = "iori-vault-projection-proof"
        self.assertIn(("Deployment", "iori-vault-projection-reconcile"), docs)
        self.assertNotIn(("Deployment", "iori-acl-controller"), docs)
        pod = docs["Deployment", proof]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], proof)
        volume = next(volume for volume in pod["volumes"] if volume["name"] == "openbao-readback")
        self.assertFalse(volume["configMap"]["optional"])
        self.assertEqual(docs["Service", proof]["spec"]["ports"], [
            {"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"},
        ])
        route = docs["Deployment", "iori-vault-route"]["spec"]["template"]["spec"]
        self.assertEqual(route["serviceAccountName"], "iori-vault-route")
        self.assertEqual(route["containers"][0]["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])

    def test_vault_proxy_preserves_projection_and_route_gates(self):
        values = self.install_vault_fixture()
        duplicate = deepcopy(values)
        duplicate["vaultProjection"]["proof"]["materialFiles"]["tls.key"] = values["registryOwner"]["materialFiles"]["tls.key"]
        self.render(duplicate, release="iori", expected="proof listener requires its own TLS certificate and private key")
        duplicate = deepcopy(values)
        duplicate["vaultRoute"]["materialFiles"]["tls.key"] = values["registryOwner"]["materialFiles"]["tls.key"]
        self.render(duplicate, release="iori", expected="Vault route listener requires its own TLS certificate and private key")
        packaged = deepcopy(values)
        packaged["components"] = [{"apiVersion": "batch/v1", "kind": "Job",
                                   "metadata": {"name": "iori-vault-route", "namespace": NAMESPACE}}]
        self.render(packaged, release="iori", expected="native vaultRoute and prepackaged route resources cannot be enabled together")
        packaged["components"] = [{"apiVersion": "apps/v1", "kind": "StatefulSet",
                                   "metadata": {"name": "iori-acl-controller", "namespace": NAMESPACE}}]
        self.render(packaged, release="iori", expected="native vaultProjection and prepackaged projection resources cannot be enabled together")
        invalid = deepcopy(values)
        config = json.loads(invalid["vaultRoute"]["configurationJSON"])
        config["projection"]["owner"]["origin"] = "https://iori-proxy.prt-iori.svc.cluster.local:12443"
        invalid["vaultRoute"]["configurationJSON"] = json.dumps(config)
        self.render(invalid, release="iori", expected="must pin the installed OpenBao, internal Kaname, projection owner and Kind WAL endpoints")
        published = "/api/v1/namespaces/prt-iori/configmaps/openbao-iori-projection-cert-profile"
        self.server.documents[published] = {"apiVersion": "v1", "kind": "ConfigMap",
                                            "metadata": {"name": "openbao-iori-projection-cert-profile", "namespace": NAMESPACE}}
        self.render(values, release="iori", expected="readback destination already exists")

    def test_database_ingress_requires_published_wal_and_ready_proxy(self):
        values, _, admission, intake = self.install_wal_fixture()
        proxy = self.render(values)
        deployment = proxy["Deployment", "iori-proxy"]
        deployment["metadata"]["generation"] = 1
        deployment["status"] = {"observedGeneration": 1, "replicas": 1, "readyReplicas": 1,
                                "updatedReplicas": 1, "availableReplicas": 1}
        self.add_installed_resource("Deployment", deployment, "iori-proxy")
        self.add_installed_resource("Service", proxy["Service", "iori-wal-owner"], "iori-proxy")
        config = next(resource for (kind, name), resource in proxy.items()
                      if kind == "ConfigMap" and name.startswith("iori-proxy-config-"))
        self.add_installed_resource("ConfigMap", config, "iori-proxy")

        # Isolate the exact consumer template from the API's unrelated TLS,
        # Kaname and application startup material requirements.
        chart = Path(self.work.name) / "database-ingress"
        chart.mkdir()
        (chart / "templates").mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: database-ingress\nversion: 0.1.0\n")
        for name in ("_genesis.tpl", "_database-clients.tpl", "kind-database-ingress.yaml"):
            (chart / "templates" / name).write_text((CHART / "templates/wal" / name).read_text())
        (chart / "templates/wal-owner.yaml").write_text((CHART / "templates/wal-owner.yaml").read_text())
        values["api"] = {"enabled": True, "database": {"kindGenesis": True}}
        values["installationId"] = "iori-mvp"
        values["vaultRoute"] = {"enabled": False}
        values["postgresql"]["name"] = "iori-postgres"
        values["walAdmission"]["name"] = "iori-mvp"
        kwargs = {"release": "iori-api", "chart": chart}
        self.render(values, expected="lacks the committed generation-one WAL admission", **kwargs)
        admission["metadata"].update(generation=2, resourceVersion="12")
        admission["spec"].update(active=True, generation="1",
                                 genesisIntakeIdentity=json.loads(intake["data"]["intake.json"])["identity"])
        ready = self.render(values, **kwargs)
        self.assertIn(("NetworkPolicy", "iori-postgres-clients"), ready)
        deployment["status"]["readyReplicas"] = 0
        self.render(values, expected="wait for the iori-proxy release", **kwargs)
        deployment["status"]["readyReplicas"] = 1
        config["data"]["config.json"] = '{"version":1,"listeners":[]}'
        self.render(values, expected="immutable Helm-owned listener configuration", **kwargs)


if __name__ == "__main__":
    unittest.main()
