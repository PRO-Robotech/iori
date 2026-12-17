#!/usr/bin/env python3
"""Render the initializer against a read-only Kubernetes ConfigMap fixture."""

from copy import deepcopy
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit
import subprocess
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "iori" / "tests"))
from proxy import Fixture, discovery


CHART = Path(__file__).resolve().parents[1]
NAME = "bao-agent-keys"
STATE = f"{NAME}-state"
CA_PATH = "/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"
PEM = "-----BEGIN CERTIFICATE-----\nY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n"
IMAGE = "fixture.test/iori-adapter@sha256:" + "a" * 64
ENVOY_IMAGE = "fixture.test/iori-envoy-gateway:v1.10.1@sha256:" + "e" * 64
STOCK_ENVOY_IMAGE = "docker.io/envoyproxy/gateway:v1.10.1@sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd"
PROFILES = {
    "prt-iori": ("iori-initializer", "iori-api"),
    "prt-kaname": ("kaname-initializer", "kaname"),
    "prt-envoy": ("envoy-initializer", "envoy-gateway"),
}


def configmap(namespace, name, release, data):
    return {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data, "metadata": {
        "name": name, "namespace": namespace, "labels": {"app.kubernetes.io/managed-by": "Helm"},
        "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace},
    }}


class ConfigMapFixture(Fixture):
    def do_GET(self):
        self.server.requested_paths.append(urlsplit(self.path).path)
        super().do_GET()


class BaoAgentKeysRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = TemporaryDirectory(prefix="iori-bao-agent-keys.")
        cls.addClassCleanup(work.cleanup)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ConfigMapFixture)
        thread = Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()

        def stop_server():
            cls.server.shutdown()
            thread.join()
            cls.server.server_close()

        cls.addClassCleanup(stop_server)
        cls.kubeconfig = Path(work.name) / "kubeconfig"
        cls.kubeconfig.write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{cls.server.server_port}"}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
            "users": [{"name": "fixture", "user": {}}],
        }))

    def setUp(self):
        self.server.requested_paths = []
        groups = []
        self.server.documents = {
            "/api": {"kind": "APIVersions", "versions": ["v1"]},
            "/api/v1": discovery("v1", [("configmaps", "ConfigMap", True), ("serviceaccounts", "ServiceAccount", True)]),
            "/apis": {"kind": "APIGroupList", "apiVersion": "v1", "groups": groups},
            "/version": {"major": "1", "minor": "36", "gitVersion": "v1.36.1"},
            CA_PATH: configmap("prt-openbao", "openbao-ca", "openbao-materials", {"ca.crt": PEM}),
        }
        for group, resources in {
            "admissionregistration.k8s.io": [
                ("validatingadmissionpolicies", "ValidatingAdmissionPolicy", False),
                ("validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", False),
            ],
            "batch": [("jobs", "Job", True)],
            "rbac.authorization.k8s.io": [("roles", "Role", True), ("rolebindings", "RoleBinding", True)],
        }.items():
            version = {"groupVersion": f"{group}/v1", "version": "v1"}
            groups.append({"name": group, "versions": [version], "preferredVersion": version})
            self.server.documents[f"/apis/{group}/v1"] = discovery(f"{group}/v1", resources)

    def render(self, namespace="prt-iori", release=NAME, image=IMAGE, upgrade=False, error=None, envoy_image=ENVOY_IMAGE):
        args = ["helm", "template", release, str(CHART), "-n", namespace, "--kubeconfig", str(self.kubeconfig),
                "--dry-run=server", "--disable-openapi-validation", "--set-string", f"adapterImage={image}"]
        if namespace == "prt-envoy":
            args.extend(["--set-string", f"envoyGatewayImage={envoy_image}"])
        if upgrade:
            args.append("--is-upgrade")
        self.server.requested_paths.clear()
        result = subprocess.run(args, text=True, capture_output=True, timeout=15)
        self.assertFalse(any("/secrets" in path for path in self.server.requested_paths))
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        objects = [item for item in yaml.safe_load_all(result.stdout) if item]
        keyed = {(item["kind"], item["metadata"]["name"]): item for item in objects}
        self.assertEqual(len(keyed), len(objects))
        return keyed

    def test_install_profiles_and_runtime_isolation(self):
        base = yaml.safe_load((CHART.parents[1] / "openbao.yaml").read_text())["server"]["image"]
        kind = yaml.safe_load((CHART.parents[1] / "openbao-kind.yaml").read_text())["server"]["image"]
        expected_agent = "{registry}/{repository}:{tag}".format(**(base | kind))
        for namespace, (role, deployment) in PROFILES.items():
            with self.subTest(namespace=namespace):
                account = f"{deployment}-initializer"
                docs = self.render(namespace)
                expected = {("ConfigMap", STATE), ("ConfigMap", f"{NAME}-config"),
                            ("ServiceAccount", account), ("Role", NAME), ("RoleBinding", NAME), ("Job", NAME)}
                if namespace == "prt-envoy":
                    expected |= {("ConfigMap", f"{NAME}-envoy-reader"),
                                 ("ValidatingAdmissionPolicy", "iori-envoy-hmac-image"),
                                 ("ValidatingAdmissionPolicyBinding", "iori-envoy-hmac-image")}
                self.assertEqual(set(docs), expected)
                self.assertEqual({d["metadata"]["namespace"] for d in docs.values()
                                  if d["kind"] not in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")}, {namespace})
                state = docs["ConfigMap", STATE]
                self.assertNotIn("data", state)
                self.assertNotIn("immutable", state)
                self.assertEqual(state["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
                self.assertFalse(docs["ServiceAccount", account]["automountServiceAccountToken"])
                self.assertEqual(docs["Role", NAME]["rules"], [
                    {"apiGroups": [""], "resources": ["configmaps"],
                     "resourceNames": [STATE], "verbs": ["get", "patch"]},
                    {"apiGroups": ["apps"], "resources": ["deployments"],
                     "resourceNames": [deployment], "verbs": ["get"]},
                ])
                self.assertEqual(docs["RoleBinding", NAME]["subjects"], [
                    {"kind": "ServiceAccount", "name": account, "namespace": namespace},
                ])
                config = docs["ConfigMap", f"{NAME}-config"]
                self.assertTrue(config["immutable"])
                expected_config = {"ca.crt", "agent.hcl"}
                if namespace == "prt-envoy":
                    expected_config.add("envoy-image")
                    self.assertEqual(config["data"]["envoy-image"], ENVOY_IMAGE)
                self.assertEqual(set(config["data"]), expected_config)
                self.assertEqual(config["data"]["ca.crt"], PEM)
                hcl = config["data"]["agent.hcl"]
                self.assertIn(f'role = "{role}"', hcl)
                self.assertIn('mount_path = "auth/k8s-kind"', hcl)
                self.assertIn('address = "https://openbao.prt-openbao.svc.cluster.local:8200"', hcl)
                self.assertIn('ca_cert = "/etc/iori/bao-agent/ca.crt"', hcl)
                self.assertIn('use_auto_auth_token = "force"', hcl)
                self.assertIn('address = "/var/run/iori/bao-agent/initializer.sock"', hcl)
                self.assertIn('token_path = "/var/run/iori/bao-agent-auth/token"', hcl)
                self.assertIn('require_request_header = true', hcl)
                self.assertEqual(hcl.count("listener "), 1)
                self.assertIn('listener "unix"', hcl)
                self.assertNotRegex(hcl, r"\b(sink|template|exec|cache|tls_skip_verify)\s*[^\n]*[={]")
                job = docs["Job", NAME]
                annotations = job["metadata"].get("annotations", {})
                self.assertNotIn("helm.sh/hook", annotations)
                self.assertEqual((job["spec"]["completions"], job["spec"]["parallelism"]), (2, 1))
                pod = job["spec"]["template"]
                self.assertEqual(pod["metadata"]["labels"], {"app.kubernetes.io/name": NAME})
                spec = pod["spec"]
                self.assertEqual(spec["serviceAccountName"], account)
                self.assertFalse(spec["automountServiceAccountToken"])
                self.assertTrue(spec["securityContext"]["runAsNonRoot"])
                wait, agent = spec["initContainers"]
                adapter, = spec["containers"]
                self.assertEqual(wait["name"], "wait-for-consumer")
                self.assertEqual(wait["image"], IMAGE)
                self.assertEqual(wait["args"], ["wait-platform-key-consumer", namespace])
                kube_api_mount = {
                    "name": "kube-api", "mountPath": "/var/run/iori/kind-identity/kubernetes", "readOnly": True,
                }
                self.assertEqual(wait["volumeMounts"], [kube_api_mount])
                self.assertEqual(agent["restartPolicy"], "Always")
                self.assertEqual(agent["image"], expected_agent)
                self.assertEqual(agent["command"], ["/usr/bin/bao"])
                self.assertEqual(agent["args"], ["agent", "-config=/etc/iori/bao-agent/agent.hcl"])
                self.assertEqual(adapter["image"], IMAGE)
                self.assertEqual(adapter["args"], ["initialize-platform-keys", namespace])
                self.assertEqual({m["name"] for m in agent["volumeMounts"]}, {"agent-config", "agent-auth", "agent-socket"})
                self.assertEqual(adapter["volumeMounts"], [
                    {"name": "agent-socket", "mountPath": "/var/run/iori/bao-agent", "readOnly": True},
                    kube_api_mount,
                ])
                volumes = {v["name"]: v for v in spec["volumes"]}
                self.assertEqual(volumes["agent-socket"]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
                self.assertEqual(volumes["agent-auth"]["projected"]["sources"], [
                    {"serviceAccountToken": {"path": "token", "expirationSeconds": 600, "audience": f"iori://kind/{role}"}},
                ])
                kube_sources = [
                    {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}},
                    {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                ]
                if namespace == "prt-envoy":
                    kube_sources.append({"configMap": {"name": f"{NAME}-config", "items": [
                        {"key": "envoy-image", "path": "envoy-image"},
                    ]}})
                self.assertEqual(volumes["kube-api"]["projected"]["sources"], kube_sources)
                self.assertIn(f"/api/v1/namespaces/{namespace}/configmaps/{STATE}", self.server.requested_paths)
                foreign_requests = {path for path in self.server.requested_paths
                                    if "/namespaces/" in path and f"/namespaces/{namespace}/" not in path}
                self.assertEqual(foreign_requests, {CA_PATH})

    def test_preserves_owned_ready_state_on_install_and_upgrade(self):
        ready = {"phase": "ready", "format": "1"}
        for namespace in PROFILES:
            path = f"/api/v1/namespaces/{namespace}/configmaps/{STATE}"
            self.server.documents[path] = configmap(namespace, STATE, NAME, ready)
            for upgrade in (False, True):
                with self.subTest(namespace=namespace, upgrade=upgrade):
                    docs = self.render(namespace=namespace, upgrade=upgrade)
                    self.assertTrue(docs["ConfigMap", STATE]["immutable"])
                    self.assertEqual(docs["ConfigMap", STATE]["data"], ready)
                    self.assertEqual(("Job", NAME) in docs, not upgrade)

    def test_rejects_missing_upgrade_state_and_other_existing_states(self):
        self.render(upgrade=True, error="is required on upgrade")
        path = f"/api/v1/namespaces/prt-iori/configmaps/{STATE}"
        ready = configmap("prt-iori", STATE, NAME, {"phase": "ready", "format": "1"})
        foreign = deepcopy(ready)
        foreign["metadata"]["annotations"]["meta.helm.sh/release-name"] = "other"
        for state in ({**ready, "immutable": False}, {**ready, "data": {}},
                      {**ready, "data": {"phase": "ready", "format": 1}},
                      {**ready, "data": {**ready["data"], "extra": "data"}},
                      {**ready, "binaryData": {"value": "YQ=="}}, foreign):
            with self.subTest(state=state):
                self.server.documents[path] = state
                self.render(error="must be an immutable ready state owned by Helm release")

    def test_requires_valid_owned_public_trust(self):
        ca = self.server.documents.pop(CA_PATH)
        self.render(error="must be immutable and owned by Helm release openbao-materials")
        self.server.documents[CA_PATH] = {**ca, "immutable": False}
        self.render(error="must be immutable and owned by Helm release openbao-materials")
        self.server.documents[CA_PATH] = {**ca, "data": {"ca.crt": "wrong"}}
        self.render(error="must contain only public PEM ca.crt")
        self.server.documents[CA_PATH] = {**ca, "data": {"ca.crt": PEM, "extra": "wrong"}}
        self.render(error="must contain only public PEM ca.crt")

    def test_envoy_requires_the_hmac_image_and_only_a_public_reader_template(self):
        self.render(namespace="prt-envoy", envoy_image="", error="envoyGatewayImage must be a registry-qualified image pinned")
        self.render(namespace="prt-envoy", envoy_image="fixture.test/gateway:latest",
                    error="envoyGatewayImage must be a registry-qualified image pinned")
        self.render(namespace="prt-envoy", envoy_image=STOCK_ENVOY_IMAGE,
                    error="envoyGatewayImage must support the Envoy HMAC file")
        docs = self.render(namespace="prt-envoy")
        reader = docs["ConfigMap", f"{NAME}-envoy-reader"]
        self.assertTrue(reader["immutable"])
        self.assertEqual(set(reader["data"]), {"ca.crt", "agent.hcl"})
        self.assertEqual(reader["data"]["ca.crt"], PEM)
        hcl = reader["data"]["agent.hcl"]
        self.assertIn('role = "envoy-reader"', hcl)
        self.assertIn('exit_after_auth = true', hcl)
        self.assertIn('destination = "/run/iori/envoy-hmac/hmac-secret"', hcl)
        self.assertIn('platform-secrets/data/prt-envoy/envoy-oidc/v1', hcl)
        self.assertIn('base64Decode $value', hcl)
        self.assertIn('ne (len $raw) 32', hcl)
        self.assertIn('ne (base64Encode $raw) $value', hcl)
        self.assertIn('perms = "0400"', hcl)
        self.assertIn('backup = false', hcl)
        self.assertNotRegex(hcl, r"\b(listener|sink|exec|cache|tls_skip_verify)\s*[^\n]*[={]")
        policy = docs["ValidatingAdmissionPolicy", "iori-envoy-hmac-image"]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertIn(ENVOY_IMAGE, policy["validations"][0]["expression"])
        self.assertIn("volume.emptyDir.medium == 'Memory'", policy["validations"][1]["expression"])
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", "iori-envoy-hmac-image"]["spec"], {
            "policyName": "iori-envoy-hmac-image", "validationActions": ["Deny"],
        })

    def test_rejects_wrong_release_namespace_and_unpinned_image(self):
        self.render(release="other", error="requires release bao-agent-keys")
        self.render(namespace="default", error="requires release bao-agent-keys")
        self.render(image="fixture.test/iori-adapter:latest", error="must be pinned by sha256 digest")


if __name__ == "__main__":
    unittest.main()
