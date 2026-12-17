#!/usr/bin/env python3
"""Check the installation controller's two protected status connections."""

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
import controller_issued as issued
from controller_installation_workload import (
    CHART,
    CONTROLLER,
    IMAGE,
    MATERIAL,
    NAMESPACE,
    NATIVE_CLIENT_CA,
    ISSUED_NATIVE_VALUES,
    NATIVE_SERVER_CA,
    NATIVE_VALUES,
    REVISION,
)

KANAME_ISSUER = "https://kaname.prt-kaname.svc.cluster.local:9096"
KANAME_JWKS = "https://kaname-internal.prt-kaname.svc.cluster.local:9097"
SERVER_SPKI = sha256(b"Kaname server").hexdigest()
CLIENT_URI = issued.APISERVER_CALLER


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
                                         "spiffe://iori-kind.local/owners/iori-api", "controller")
    iori["privateAudience"] = iori["connection"]["origin"]
    fed = iori["federatedCredential"]
    fed["issuance"] = {"origin": KANAME_ISSUER}
    fed["jwks"] = {"origin": KANAME_JWKS}
    fed["trustExpiresAt"] = "2035-01-01T00:00:00Z"
    fed["maxTokenTtl"] = "5m"
    fed["kubernetes"]["timeout"] = "3s"
    config.update(pollInterval="5s", timeout="3s")
    values["api"] = {"enabled": True, "baoCertificates": {"enabled": True},
                     "database": {"kindGenesis": True}}
    if cold:
        del config["accountTemplate"], config["stateDirectory"], config["proofs"]
        del controller["nativeAdmission"]
        controller["workloadJournal"] = {"enabled": False}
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
                                                 "spiffe://iori-kind.local/owners/iori-proxy", "controller-wal"),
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
                                            "spiffe://iori-kind.local/owners/iori-proxy", "controller-plan-policy"),
        }}
        controller["nativeAdmission"] = {**NATIVE_VALUES, "caBundleFile": "native-admission-server-ca.crt",
                                         "clientCASha256": sha256(NATIVE_CLIENT_CA.encode()).hexdigest()}
        controller["workloadJournal"] = {"enabled": True}
        values["nativeWorkloadRuntimeClass"] = {"name": "iori-native-workload", "handler": "runc"}
        values["walOwner"] = {"enabled": True, "allowedCallers": {"assignmentController": {
            "uri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy",
            "spkiSha256": sha256(b"iori-controller-to-proxy-client").hexdigest(),
        }}}
    controller["materialFiles"] = {"config.json": json.dumps(config)}
    del controller["externalPeerTrust"]
    return values


def status_peer(service):
    return {
        "origin": f"https://iori-workload-{service}.{NAMESPACE}.svc.cluster.local",
        "peerUri": "spiffe://iori-kind.local/owners/iori-proxy",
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
    return {
        "assignmentController": {
            "enabled": True,
            "image": IMAGE,
            "sourceRevision": REVISION,
            "federationAPIServer": {"cidr": "192.0.2.4/32", "port": 6443},
            "nativeAdmission": ISSUED_NATIVE_VALUES,
            "workloadJournal": {"enabled": True},
            "externalPeerTrust": {"planOwner": {"configMap": "fixture-plan-owner-trust",
                                                "caSha256": sha256(issued.EXTERNAL_CA.encode()).hexdigest()}},
            "materialFiles": {"config.json": json.dumps(config)},
            "egressPeers": [*issued.ISSUED_EGRESS, *issued.WORKLOAD_EGRESS],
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
        "api": {"database": {"kindGenesis": True}},
        "walOwner": {"enabled": True, "allowedCallers": {"assignmentController": issued.WAL_CALLER}},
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
        self.install_bao_inputs()

    def install_bao_inputs(self):
        self.signers, self.cluster = issued.install_public_inputs(self.server.documents)
        issued.external_trust(self.server.documents, "planOwner")

    def render(self, values, error=None):
        result = subprocess.run([
            "helm", "template", "iori", str(self.chart), "--namespace", NAMESPACE, "--values", "-",
            "--skip-crds", "--disable-openapi-validation", "--kubeconfig", str(self.kubeconfig),
            "--dry-run=server",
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
                     if kind == "ConfigMap" and name.startswith(f"{CONTROLLER}-material-")]
        profile = json.loads(material["data"]["config.json"])["accountTemplate"]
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
        self.assertEqual([item["secret"]["name"] for item in sources if "secret" in item], ["tls-iori-controller-to-api-client"])
        material = docs["ConfigMap", sources[0]["configMap"]["name"]]
        config = json.loads(material["data"]["config.json"])
        self.assertEqual({peer["spkiSha256"] for peer in (
            config["iori"]["federatedCredential"]["issuance"], config["iori"]["federatedCredential"]["jwks"])}, {SERVER_SPKI})
        self.assertIn("installation", pod["containers"][0]["readinessProbe"]["exec"]["command"])
        self.assertFalse(any("/secrets/" in path for path in self.server.requests))

    def test_kind_native_workload_projects_dedicated_registry_and_cnpg_identities(self):
        self.install_bao_inputs()
        values = bao_values()
        values["kindApplication"] = {"enabled": True}
        configmaps = f"/api/v1/namespaces/{NAMESPACE}/configmaps"
        receipt = self.server.documents[f"{configmaps}/iori-controller-apiserver-trust"]
        receipt["metadata"]["resourceVersion"] = "1"
        trust = self.server.documents[f"{configmaps}/bao-certificates-trust"]["data"]
        trust["native-admission-client.ca.crt"] = NATIVE_CLIENT_CA
        docs = self.render(values)
        self.assertFalse(any(kind == "Secret" for kind, _ in docs))
        pod = docs["Deployment", CONTROLLER]["spec"]["template"]["spec"]
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        sources = volumes["material"]["projected"]["sources"]
        self.assertIn(fixture.ZOT_TOKEN, sources)
        self.assertEqual(pod["serviceAccountName"], CONTROLLER)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(volumes["controller-kubernetes"]["projected"]["sources"][1:], [
            {"serviceAccountToken": {"path": path, "expirationSeconds": 600, "audience": installation.API_AUDIENCE}}
            for path in ("token", "identity-token", "deployment-token", "effect-token")
        ])
        self.assertEqual({item["secret"]["name"] for item in sources if "secret" in item}, {
            "tls-iori-controller-to-api-client", "tls-iori-controller-to-proxy-client", "tls-iori-controller-admission-server", "tls-iori-controller-workload-signer",
        })
        shared = [item["secret"] for item in sources
                  if item.get("secret", {}).get("name") == "tls-iori-controller-to-proxy-client"]
        self.assertEqual({(item["key"], item["path"]) for source in shared for item in source["items"]}, {
            (f"tls.{ext}", f"{alias}.{ext}") for ext in ("crt", "key")
            for alias in ("controller-wal", "controller-plan-policy", "workload-observer-client", "workload-readback-client")
        })
        self.assertIn({"secret": {"name": "tls-iori-controller-workload-signer",
                                  "items": [{"key": "tls.key", "path": "workload-owner.seed"}]}}, sources)
        for volume in ("workload-journal", "workload-plan-journal"):
            self.assertEqual({item["secret"]["name"] for item in volumes[volume]["projected"]["sources"] if "secret" in item},
                             {fixture.CONTROLLER_POSTGRES_CERTIFICATE, "iori-postgres-ca"})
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
        values = bao_values()
        values["walOwner"]["allowedCallers"]["assignmentController"]["spkiSha256"] = "f" * 64
        self.render(values, error="requires the installed WAL owner and issued controller-to-proxy caller pin")
        values = bao_values()
        edit_config(values, lambda c, _: c["proofs"]["keys"][0].update(publicKey="F" * 42 + "A"))
        self.render(values, error="verification key must match the issued signing key")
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
            ("other origin", lambda status: status["observer"].update(origin="https://other.invalid"), "requires its exact installed endpoint"),
            ("direct proxy port", lambda status: status["readback"].update(origin=status["readback"]["origin"] + ":18443"),
             "requires its exact installed endpoint"),
            ("wildcard peer", lambda status: status["observer"].update(peerUri="spiffe://iori/workload-observer/*"), "requires its exact installed endpoint"),
            ("foreign API identity", lambda status: status["readback"].update(peerUri="spiffe://iori-kind.local/owners/iori-api"), "requires its exact installed endpoint"),
            ("unmounted key", lambda status: status["observer"]["tls"].update(keyFile="/var/run/foreign/key"), "requires its exact installed endpoint"),
        )
        for name, modify, error in cases:
            with self.subTest(case=name):
                values = status_values()
                edit_config(values, lambda _, status: modify(status))
                self.render(values, error=error)

    def test_status_rejects_reused_or_inline_client_material(self):
        for field, reused in (("certificateFile", "controller-wal.crt"), ("keyFile", "workload-observer-client.key")):
            with self.subTest(field=field):
                values = status_values()
                edit_config(values, lambda _, status: status["readback"]["tls"].update({field: f"{MATERIAL}/{reused}"}))
                self.render(values, error="requires its exact installed endpoint")
        values = status_values()
        values["assignmentController"]["materialFiles"]["workload-observer-client.key"] = "fixture"
        self.render(values, error="config.json only")


if __name__ == "__main__":
    unittest.main()
