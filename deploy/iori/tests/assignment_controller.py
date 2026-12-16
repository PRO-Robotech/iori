#!/usr/bin/env python3
"""Check the installation controller's two protected status connections."""

import base64
from copy import deepcopy
from hashlib import sha256
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread
import unittest

import yaml

import controller_installation_workload as installation
import proxy as fixture
from controller_installation_workload import (
    CHART,
    CONTROLLER,
    IMAGE,
    MATERIAL,
    NAMESPACE,
    NATIVE_CLIENT_CA,
    NATIVE_MATERIAL,
    NATIVE_SERVER_CA,
    NATIVE_VALUES,
    REVISION,
)

KANAME_ISSUER = "https://kaname.prt-kaname.svc.cluster.local:9096"
KANAME_JWKS = "https://kaname-internal.prt-kaname.svc.cluster.local:9097"
SERVER_SPKI = sha256(b"Kaname server").hexdigest()
CLIENT_URI = "spiffe://iori.local/kubernetes/kube-apiserver"


def controller_peer(origin, uri, name):
    return {"origin": origin, "peerUri": uri, "tls": {
        "caFile": f"{MATERIAL}/backend-servers-ca.crt",
        "certificateFile": f"{MATERIAL}/{name}.crt",
        "keyFile": f"{MATERIAL}/{name}.key",
    }}


def bao_values(cold=False):
    values = status_values()
    controller = values["assignmentController"]
    config = json.loads(controller["materialFiles"]["config.json"])
    iori = config["iori"]
    iori["connection"] = controller_peer("https://iori-api-private.prt-iori.svc.cluster.local:9443",
                                         "spiffe://iori-kind.local/owners/iori-api-private", "controller")
    iori["privateAudience"] = iori["connection"]["origin"]
    fed = iori["federatedCredential"]
    fed["issuance"] = {"origin": KANAME_ISSUER}
    fed["jwks"] = {"origin": KANAME_JWKS}
    fed["trustExpiresAt"] = "2035-01-01T00:00:00Z"
    fed["maxTokenTtl"] = "5m"
    fed["kubernetes"]["timeout"] = "3s"
    config.update(pollInterval="5s", timeout="3s")
    controller["egressPeers"] += [{"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9097}]
    values["api"] = {"enabled": True, "baoCertificates": {"enabled": True},
                     "database": {"kindGenesis": True}}
    if cold:
        del config["accountTemplate"], config["stateDirectory"]
        del controller["nativeAdmission"]
        config["coldStart"] = True
    else:
        account = config["accountTemplate"]
        workload = account["installationWorkload"]
        workload["nativeAdmission"] = {
            "callerUri": CLIENT_URI, "listen": {
                "address": ":9444", "certificateFile": f"{MATERIAL}/native-admission.crt",
                "keyFile": f"{MATERIAL}/native-admission.key", "clientCAFile": f"{MATERIAL}/kube-apiserver-client-ca.crt",
            },
        }
        owner = account["owners"][0]["embeddedWorkload"]
        del owner["planOwner"]
        owner["render"] = {"readOnlyRootFilesystem": True}
        owner["wal"] = {"owner": controller_peer("https://iori-wal-owner.prt-iori.svc.cluster.local:443",
                                                 "spiffe://iori-kind.local/owners/iori-wal-owner", "controller-wal"),
                        "timeout": "3s"}
        owner["signer"] = {"issuer": "iori-workload-owner", "keyId": "v1"}
        config["proofs"] = {"audience": "iori-assignment", "keys": [{
            **owner["signer"], "scopes": [{"kind": "workloads", "targetId": account["owners"][0]["targetId"],
                                          "mechanism": "fenced_at_owner"}],
        }]}
        owner["localPlan"] = {"profileId": "protected", "material": {
            "clusterId": workload["clusterId"],
            "kubernetes": {"origin": fed["kubernetes"]["origin"], "caFile": fed["kubernetes"]["caFile"]},
        }, "preparation": {
            "profileDigest": "sha256:" + "a" * 64, "subjectTokenAudience": "urn:iori:workload",
            "vaultAudience": "https://openbao.prt-openbao.svc.cluster.local:8200/workload",
            "protectedOwnerCaFile": f"{MATERIAL}/backend-servers-ca.crt",
            "policyOwner": controller_peer("https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443",
                                            "spiffe://iori-kind.local/owners/iori-vault-projection-proof", "controller-plan-policy"),
        }}
        controller["nativeAdmission"] = {**NATIVE_VALUES, "caBundleFile": "native-admission-server-ca.crt",
                                         "clientCASha256": sha256(NATIVE_CLIENT_CA.encode()).hexdigest()}
        controller["workloadJournal"] = {"enabled": True}
        controller["egressPeers"] += [
            {"namespace": "prt-iori", "port": 9443,
             "podLabels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}},
            {"namespace": "prt-zot", "port": 5000,
             "podLabels": {"app.kubernetes.io/name": "zot", "app.kubernetes.io/instance": "zot"}},
        ]
        values["nativeWorkloadRuntimeClass"] = {"name": "iori-native-workload", "handler": "runc"}
        values["walOwner"] = {"enabled": True, "allowedCallers": {"assignmentController": {
            "uri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-wal",
            "spkiSha256": sha256(b"controller-wal").hexdigest(),
        }}}
    controller["materialFiles"] = {"config.json": json.dumps(config)}
    return values


def status_peer(service):
    return {
        "origin": f"https://iori-workload-{service}.{NAMESPACE}.svc.cluster.local",
        "peerUri": f"spiffe://iori/workload-{service}/server",
        "tls": {
            "caFile": f"{MATERIAL}/workload-status-ca.crt",
            "certificateFile": f"{MATERIAL}/workload-{service}-client.crt",
            "keyFile": f"{MATERIAL}/workload-{service}-client.key",
        },
    }


def status_values():
    config = installation.InstallationWorkloadTests.native_config()
    account = config["accountTemplate"]
    workload = account["installationWorkload"]
    workload["ordinaryStatus"] = {
        "observer": status_peer("observer"),
        "readback": status_peer("readback"),
    }
    files = {
        **NATIVE_MATERIAL,
        "workload-status-ca.crt": "fixture status CA",
        "workload-observer-client.crt": "fixture observer certificate",
        "workload-observer-client.key": "fixture observer key",
        "workload-readback-client.crt": "fixture readback certificate",
        "workload-readback-client.key": "fixture readback key",
    }
    return {
        "assignmentController": {
            "enabled": True,
            "image": IMAGE,
            "sourceRevision": REVISION,
            "federationAPIServer": {"cidr": "192.0.2.4/32", "port": 6443},
            "nativeAdmission": NATIVE_VALUES,
            "materialFiles": {**files, "config.json": json.dumps(config)},
            "egressPeers": [{"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9096}],
        },
        "proxy": {
            "enabled": True,
            "workloadObservation": {"enabled": True},
            "fence": {
                "enabled": True,
                "targetId": account["owners"][0]["targetId"],
                "clusterId": workload["clusterId"],
                "controllerId": config["iori"]["controllerId"],
                "systemAccountId": config["iori"]["accountId"],
            },
        },
        "postgresql": {"enabled": False},
        "walAdmission": {"enabled": False},
    }


def edit_config(values, edit):
    files = values["assignmentController"]["materialFiles"]
    config = json.loads(files["config.json"])
    edit(config, config["accountTemplate"]["installationWorkload"].get("ordinaryStatus"))
    files["config.json"] = json.dumps(config)


class AssignmentControllerStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Render the real controller template with the chart defaults. The
        # combined-install tests own the proxy's separate provider inputs.
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.chart = Path(directory.name)
        templates = cls.chart / "templates"
        templates.mkdir()
        for name in ("Chart.yaml", "values.yaml"):
            shutil.copyfile(CHART / name, cls.chart / name)
        for template in (CHART / "templates").glob("*.tpl"):
            shutil.copyfile(template, templates / template.name)
        for template in ("assignment-controller.yaml", "native-workload-runtime-class.yaml", "postgresql.yaml"):
            shutil.copyfile(CHART / "templates" / template, templates / template)
        (templates / "wal").mkdir()
        for template in (CHART / "templates" / "wal").glob("*.tpl"):
            shutil.copyfile(template, templates / "wal" / template.name)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), fixture.Fixture)
        thread = Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()

        def stop_server():
            cls.server.shutdown()
            thread.join()
            cls.server.server_close()

        cls.addClassCleanup(stop_server)
        cls.kubeconfig = cls.chart / "kubeconfig"
        cls.kubeconfig.write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{cls.server.server_port}"}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
            "users": [{"name": "fixture", "user": {}}],
        }))

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        admission_api = "admissionregistration.k8s.io/v1"
        webhooks = fixture.discovery(admission_api, [
            ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration", False),
            ("validatingwebhookconfigurations", "ValidatingWebhookConfiguration", False),
        ])
        self.server.documents[f"/apis/{admission_api}"]["resources"].extend(webhooks["resources"])
        self.server.requests = []

    def public_map(self, namespace, name, data):
        resource = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
                    "metadata": {"name": name, "namespace": namespace, "uid": fixture.UID,
                                 "labels": {"app.kubernetes.io/managed-by": "Helm"},
                                 "annotations": {"meta.helm.sh/release-name": "bao-certificates",
                                                 "meta.helm.sh/release-namespace": namespace}}}
        self.server.documents[f"/api/v1/namespaces/{namespace}/configmaps/{name}"] = resource
        return resource

    def install_bao_inputs(self):
        self.public_map("prt-kaname", "kaname-server-public", {"kaname-server.spki.sha256": SERVER_SPKI})
        self.public_map(NAMESPACE, "bao-certificates-trust", {
            authority + ".ca.crt": NATIVE_SERVER_CA for authority in (
                "backend-servers", "kaname-server", "native-admission-server", "workload-status")
        })
        self.public_map(NAMESPACE, "iori-controller-apiserver-trust", {"ca.crt": NATIVE_CLIENT_CA, "callerUri": CLIENT_URI})
        self.signers = self.public_map(NAMESPACE, "iori-certificates-public", {
            **{role + ".ed25519": base64.urlsafe_b64encode(sha256(role.encode()).digest()).decode().rstrip("=")
               for role in ("api-route-proof", "vault-projection-proof-signing", "delivery-proof", "workload-owner")},
            **{role + ".spki.sha256": sha256(role.encode()).hexdigest()
               for role in ("api-to-wal", "controller-wal", "fence-to-wal", "guard-to-wal", "proof-to-wal",
                            "reconcile-to-wal", "route-to-wal")},
        })
        self.server.documents[fixture.ZOT_CA_PATH]["data"]["ca.crt"] = NATIVE_SERVER_CA
        self.cluster = {"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
                        "metadata": {"name": "iori-postgres", "namespace": NAMESPACE}, "spec": {
                            "bootstrap": {"initdb": {"database": "iori", "owner": "iori_migrate",
                                                     "secret": {"name": "iori-cnpg-owner"}}},
                            "certificates": {"clientCASecret": "iori-postgres-ca", "serverCASecret": "iori-postgres-ca",
                                             "serverTLSSecret": "tls-iori-postgres-server",
                                             "replicationTLSSecret": "tls-iori-postgres-replication"},
                            "managed": {"roles": [
                                {"name": role, "login": True, "disablePassword": True, "inRoles": [group]}
                                for role, group in (("iori_api", "iori_runtime"),
                                                    ("iori_workload_fence", "iori_workload_fence_runtime"),
                                                    ("iori_workload_plan", "iori_workload_plan_runtime"))
                            ]},
                        }}
        self.server.documents["/apis/postgresql.cnpg.io/v1/namespaces/prt-iori/clusters/iori-postgres"] = self.cluster

    def render(self, values, error=None):
        server = values.get("api", {}).get("baoCertificates", {}).get("enabled", False)
        result = subprocess.run([
            "helm", "template", "iori", str(self.chart), "--namespace", NAMESPACE, "--values", "-",
            "--skip-crds", "--disable-openapi-validation", "--kubeconfig", str(self.kubeconfig),
            f"--dry-run={'server' if server else 'client'}",
        ], input=json.dumps(values), capture_output=True, text=True, check=False, timeout=15)
        if error is not None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(result.stdout) if doc}

    def test_status_only_extends_controller_egress_to_the_two_proxy_ports(self):
        values = status_values()
        baseline = deepcopy(values)
        edit_config(baseline, lambda config, _: config["accountTemplate"]["installationWorkload"].pop("ordinaryStatus"))
        previous = self.render(baseline)
        current = self.render(values)

        old_policy = previous["NetworkPolicy", CONTROLLER]["spec"]
        new_policy = current["NetworkPolicy", CONTROLLER]["spec"]
        status_egress = {
            "to": [{"podSelector": {"matchLabels": {
                "app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
            }}}],
            "ports": [{"protocol": "TCP", "port": 17443}, {"protocol": "TCP", "port": 18443}],
        }
        self.assertEqual(new_policy["egress"].count(status_egress), 1)
        self.assertEqual({**new_policy, "egress": [rule for rule in new_policy["egress"] if rule != status_egress]}, old_policy)
        rbac = {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"}
        self.assertEqual({k: v for k, v in current.items() if k[0] in rbac},
                         {k: v for k, v in previous.items() if k[0] in rbac})

        material, = [resource for (kind, name), resource in current.items()
                     if kind == "Secret" and name.startswith(f"{CONTROLLER}-material-")]
        profile = json.loads(base64.b64decode(material["data"]["config.json"]))["accountTemplate"]
        self.assertEqual(profile["installationWorkload"]["ordinaryStatus"], {
            "observer": status_peer("observer"), "readback": status_peer("readback"),
        })
        self.assertTrue(material["immutable"])

    def test_bao_cold_start_projects_public_configuration_and_live_federation(self):
        self.install_bao_inputs()
        docs = self.render(bao_values(cold=True))
        self.assertFalse(any(kind in {"Secret", "PersistentVolumeClaim", "ValidatingWebhookConfiguration"} for kind, _ in docs))
        pod = docs["Deployment", CONTROLLER]["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["serviceAccountName"], CONTROLLER)
        self.assertNotIn("initContainers", pod)
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(volumes["controller-kubernetes"]["projected"]["sources"], [
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}},
        ])
        sources = volumes["material"]["projected"]["sources"]
        self.assertEqual([item["secret"]["name"] for item in sources if "secret" in item], ["tls-controller"])
        material = docs["ConfigMap", sources[0]["configMap"]["name"]]
        config = json.loads(material["data"]["config.json"])
        self.assertEqual({peer["spkiSha256"] for peer in (
            config["iori"]["federatedCredential"]["issuance"], config["iori"]["federatedCredential"]["jwks"])}, {SERVER_SPKI})
        self.assertIn("installation", pod["containers"][0]["readinessProbe"]["exec"]["command"])
        self.assertFalse(any("/secrets/" in path for path in self.server.requests))

    def test_bao_native_workload_projects_dedicated_registry_and_cnpg_identities(self):
        self.install_bao_inputs()
        docs = self.render(bao_values())
        self.assertFalse(any(kind == "Secret" for kind, _ in docs))
        pod = docs["Deployment", CONTROLLER]["spec"]["template"]["spec"]
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        sources = volumes["material"]["projected"]["sources"]
        self.assertIn(fixture.ZOT_TOKEN, sources)
        self.assertIn({"secret": {"name": "tls-workload-owner",
                                  "items": [{"key": "tls.key", "path": "workload-owner.seed"}]}}, sources)
        for volume, leaf in (("workload-journal", "tls-iori-postgres-workload-fence"),
                             ("workload-plan-journal", "tls-iori-postgres-workload-plan")):
            self.assertEqual({item["secret"]["name"] for item in volumes[volume]["projected"]["sources"] if "secret" in item},
                             {leaf, "iori-postgres-ca"})
        connections = docs["ConfigMap", "iori-controller-postgres-connections"]["data"]
        self.assertIn("iori_workload_fence@iori-postgres-rw.prt-iori.svc", connections["dsn"])
        self.assertIn("sslmode=verify-full", connections["plan.dsn"])
        self.assertIn("iori_workload_plan@iori-postgres-rw.prt-iori.svc", connections["plan.dsn"])
        material = docs["ConfigMap", sources[0]["configMap"]["name"]]
        self.assertEqual(material["data"]["kube-apiserver-client-ca.crt"], NATIVE_CLIENT_CA)
        config = json.loads(material["data"]["config.json"])
        self.assertEqual(config["proofs"]["keys"][0]["publicKey"], self.signers["data"]["workload-owner.ed25519"])
        self.assertFalse(any("/secrets/" in path for path in self.server.requests))

    def test_bao_rejects_inline_material_and_unpinned_sources(self):
        self.install_bao_inputs()
        values = bao_values()
        values["assignmentController"]["materialFiles"]["other.key"] = "fixture"
        self.render(values, error="config.json only")
        values = bao_values()
        edit_config(values, lambda c, _: c["iori"]["connection"]["tls"].update(keyFile="-----BEGIN PRIVATE KEY-----"))
        self.render(values, error="inline credentials are forbidden")
        values = bao_values()
        edit_config(values, lambda c, _: c["iori"]["federatedCredential"]["jwks"].update(spkiSha256="f" * 64))
        self.render(values, error="must use the published Kaname origin, CA and SPKI")
        self.cluster["spec"]["managed"]["roles"][2]["disablePassword"] = False
        self.render(bao_values(), error="requires certificate-only role iori_workload_plan")
        del self.server.documents["/api/v1/namespaces/prt-iori/configmaps/iori-controller-apiserver-trust"]
        self.render(bao_values(), error="requires the immutable iori-controller-apiserver-trust receipt")

    def test_status_requires_an_enabled_proxy_observer_and_reader(self):
        for section in ("proxy", "workloadObservation"):
            with self.subTest(section=section):
                values = status_values()
                profile = values["proxy"] if section == "proxy" else values["proxy"][section]
                profile["enabled"] = False
                self.render(values, error="requires the installed proxy.workloadObservation listeners")

    def test_status_requires_the_current_installation_fence_pins(self):
        for field in ("targetId", "clusterId", "controllerId", "systemAccountId"):
            with self.subTest(field=field):
                values = status_values()
                values["proxy"]["fence"][field] = "other-installation"
                self.render(values, error="requires the same proxy.fence target, cluster, controller and system Account")

    def test_status_rejects_unpinned_services_and_incomplete_connections(self):
        cases = (
            ("missing reader", lambda status: status.pop("readback"), "requires one observer and one readback"),
            ("other origin", lambda status: status["observer"].update(origin="https://other.invalid"), "exact HTTPS Service origin"),
            ("direct proxy port", lambda status: status["readback"].update(origin=status["readback"]["origin"] + ":18443"),
             "exact HTTPS Service origin on port 443"),
            ("wildcard peer", lambda status: status["observer"].update(peerUri="spiffe://iori/workload-observer/*"), "canonical SPIFFE peerUri"),
            ("proxy for both roles", lambda status: status["readback"].update(peerUri=status["observer"]["peerUri"]), "distinct endpoints, SPIFFE peers"),
            ("unmounted key", lambda status: status["observer"]["tls"].update(keyFile="/var/run/foreign/key"), "read-only controller materials"),
        )
        for name, modify, error in cases:
            with self.subTest(case=name):
                values = status_values()
                edit_config(values, lambda _, status: modify(status))
                self.render(values, error=error)

    def test_status_rejects_reused_client_material_under_different_filenames(self):
        for filename, duplicate in (("workload-observer-client.crt", "wal.crt"),
                                    ("workload-readback-client.key", "workload-observer-client.key")):
            with self.subTest(filename=filename):
                values = status_values()
                files = values["assignmentController"]["materialFiles"]
                files[filename] = files[duplicate]
                self.render(values, error="distinct endpoints, SPIFFE peers and client certificates and keys")


if __name__ == "__main__":
    unittest.main()
