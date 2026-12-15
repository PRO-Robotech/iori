#!/usr/bin/env python3
"""Render the native proxy against a private, read-only Helm discovery fixture."""

from base64 import b64decode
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
        "apps/v1": [("deployments", "Deployment", True)],
        "networking.k8s.io/v1": [("networkpolicies", "NetworkPolicy", True)],
        "admissionregistration.k8s.io/v1": [
            ("validatingadmissionpolicies", "ValidatingAdmissionPolicy", False),
            ("validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", False),
        ],
        "iori.pro-robotech.io/v1alpha1": [("waladmissions", "WALAdmission", True)],
        "postgresql.cnpg.io/v1": [("clusters", "Cluster", True)],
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

    def render(self, values, expected=None, server=True, release="iori-proxy", chart=CHART):
        inputs = Path(self.work.name) / "values.json"
        inputs.write_text(json.dumps(values))
        proc = subprocess.run([
            "helm", "template", release, str(chart), "-n", NAMESPACE,
            "--kubeconfig", str(self.kubeconfig), f"--dry-run={'server' if server else 'client'}",
            "--disable-openapi-validation", "--skip-crds", "-f", str(inputs),
        ], text=True, capture_output=True, timeout=15)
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
            "Service": "services", "Deployment": "deployments",
        }[kind]
        prefix = "/api/v1" if document["apiVersion"] == "v1" else "/apis/" + document["apiVersion"]
        meta = document["metadata"]
        if meta.get("namespace"):
            prefix += f"/namespaces/{meta['namespace']}"
        if release:
            meta.setdefault("annotations", {}).update({
                "meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": NAMESPACE,
            })
        self.server.documents[f"{prefix}/{plural}/{meta['name']}"] = document

    def install_wal_fixture(self):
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
        bootstrap = self.render(db_values, release="iori-postgres")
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
