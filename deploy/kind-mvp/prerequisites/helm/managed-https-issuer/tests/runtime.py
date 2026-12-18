#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
VALUES = CHART.parents[1] / "managed-https-issuer.yaml"
TEMPLATE = Path("templates/runtime.yaml")
NAMESPACE = "prt-openbao"
RELEASE = "managed-https-issuer"
OWNER = "iori-managed-https-issuer-owner"
OWNER_LABELS = {"app.kubernetes.io/name": OWNER, "app.kubernetes.io/instance": OWNER}
OPENBAO = "https://openbao.prt-openbao.svc.cluster.local:8200"
ADAPTER = "registry.example/iori/adapter@sha256:" + "a" * 64
CONTROLLER = "registry.example/iori/controller@sha256:" + "b" * 64
KUBE_IP = "172.18.0.2"
CLASS_UID = "11111111-1111-4111-8111-111111111111"
REQUESTER_UID = "22222222-2222-4222-8222-222222222222"
CLASS_LOOKUP = 'lookup "gateway.networking.k8s.io/v1" "GatewayClass" "" $className'
SA_LOOKUP = 'lookup "v1" "ServiceAccount" $saNamespace $saName'
SLICE_LOOKUP = 'lookup "discovery.k8s.io/v1" "EndpointSlice" "default" "kubernetes"'
FIXTURES = {
    CLASS_LOOKUP: {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "GatewayClass",
        "metadata": {"name": "envoy", "uid": CLASS_UID, "generation": 3},
        "spec": {"controllerName": "gateway.envoyproxy.io/prt-envoy"},
        "status": {"conditions": [{"type": "Accepted", "status": "True", "observedGeneration": 3}]},
    },
    SA_LOOKUP: {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "cert-manager", "namespace": "prt-cert-manager", "uid": REQUESTER_UID},
    },
    SLICE_LOOKUP: {
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "addressType": "IPv4",
        "metadata": {"name": "kubernetes", "namespace": "default", "labels": {"kubernetes.io/service-name": "kubernetes"}},
        "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
        "endpoints": [{"addresses": [KUBE_IP], "conditions": {"ready": True}}],
    },
}


def render(*args, fixtures=FIXTURES, adapter=ADAPTER, namespace=NAMESPACE):
    with TemporaryDirectory() as directory:
        chart = Path(directory) / RELEASE
        shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("tests", "__pycache__"))
        template = chart / TEMPLATE
        source = template.read_text()
        for lookup, fixture in fixtures.items():
            if source.count(lookup) != 1:
                raise AssertionError(f"Missing runtime lookup {lookup!r}")
            source = source.replace(lookup, f"mustFromJson {json.dumps(json.dumps(fixture))}")
        template.write_text(source)
        values = ["--set-string", f"runtime.controllerImage={CONTROLLER}"]
        if adapter:
            values.extend(("--set-string", f"runtime.image={adapter}"))
        return subprocess.run(
            ["helm", "template", RELEASE, str(chart), "--kubeconfig", "/dev/null",
             "-n", namespace, "--kube-version", "1.37.0", "-f", str(VALUES), *values, *args],
            check=False, capture_output=True, text=True, timeout=15,
        )


class ManagedHTTPSIssuerRuntimeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = render()
        if result.returncode:
            raise AssertionError(result.stderr)
        cls.objects = {
            (resource["kind"], resource["metadata"]["name"]): resource
            for resource in yaml.safe_load_all(result.stdout)
            if resource and resource["metadata"]["name"].startswith(OWNER)
        }
        cls.data = cls.objects["ConfigMap", OWNER]["data"]
        cls.config = json.loads(cls.data["config.json"])
        cls.deployment = cls.objects["Deployment", OWNER]["spec"]
        cls.template = cls.deployment["template"]
        cls.pod = cls.template["spec"]
        cls.volumes = {volume["name"]: volume for volume in cls.pod["volumes"]}
        cls.owner, = cls.pod["containers"]
        cls.prepare, cls.reader, cls.writer = cls.pod["initContainers"]

    def test_config_binds_the_installed_platform_and_controller_tls(self):
        self.assertEqual(self.config["profile"], {
            "installationId": "iori-mvp", "clusterId": "iori-kind", "clusterDomain": "cluster.local",
            "envoyNamespace": "prt-envoy", "controllerName": "gateway.envoyproxy.io/prt-envoy",
            "certificateRequester": {"name": "cert-manager", "namespace": "prt-cert-manager", "uid": REQUESTER_UID},
            "gatewayClass": {"name": "envoy", "uid": CLASS_UID},
            "vaultOrigin": OPENBAO, "vaultPkiMount": "pki-managed-https", "vaultAuthMount": "/v1/auth/k8s-managed-https",
        })
        self.assertEqual(self.config["version"], 1)
        self.assertEqual(self.config["timeout"], "45s")
        self.assertEqual(self.config["controllerUri"], "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller")
        self.assertEqual(self.config["listen"]["address"], ":8443")
        self.assertEqual(self.config["listen"]["clientCAFile"], "/etc/iori/openbao-pki/controller-client.ca.crt")
        self.assertEqual(self.config["signingRootFile"], "/etc/iori/openbao-pki/root.crt")
        self.assertEqual(self.config["kubernetes"], {
            "origin": f"https://{KUBE_IP}:6443",
            "caFile": "/var/run/iori/kubernetes/ca.crt",
            "tokenFile": "/var/run/iori/kubernetes/token",
        })
        self.assertEqual(self.volumes["issuer-tls"]["secret"], {
            "secretName": "tls-iori-managed-https-issuer-server", "defaultMode": 0o440,
            "items": [{"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"}],
        })
        self.assertEqual(self.volumes["openbao-pki"]["configMap"], {
            "name": "openbao-pki",
            "items": [{"key": "root.crt", "path": "root.crt"},
                      {"key": "controller-client.ca.crt", "path": "controller-client.ca.crt"}],
        })
        config_bytes = json.dumps(self.data, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(self.template["metadata"]["annotations"]["checksum/config"], sha256(config_bytes).hexdigest())

    def test_kubernetes_jwt_and_persistent_state_are_scoped_to_the_owner(self):
        self.assertFalse(self.pod["automountServiceAccountToken"])
        self.assertFalse(self.pod["enableServiceLinks"])
        self.assertEqual(self.pod["serviceAccountName"], OWNER)
        self.assertEqual(self.deployment["replicas"], 1)
        self.assertEqual(self.deployment["strategy"], {"type": "Recreate"})
        self.assertEqual(self.pod["securityContext"], {
            "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
            "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"},
        })
        for container in (self.owner, self.prepare, self.reader, self.writer):
            with self.subTest(container=container["name"]):
                self.assertRegex(container["image"], r"@sha256:[a-f0-9]{64}$")
                self.assertEqual(container["securityContext"], {
                    "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
                })
        self.assertEqual(self.objects["PersistentVolumeClaim", f"{OWNER}-state"]["metadata"]["annotations"],
                         {"helm.sh/resource-policy": "keep"})
        self.assertEqual(self.volumes["state"]["persistentVolumeClaim"], {"claimName": f"{OWNER}-state"})
        self.assertEqual(self.prepare["image"], CONTROLLER)
        self.assertEqual(self.prepare["command"], ["/iori-controller"])
        self.assertEqual(self.prepare["args"], ["prepare-state", "--volume", "/var/lib/iori-controller-bootstrap"])
        self.assertEqual(self.prepare["volumeMounts"], [{"name": "state", "mountPath": "/var/lib/iori-controller-bootstrap"}])
        self.assertEqual(self.owner["image"], ADAPTER)
        self.assertEqual(self.owner["command"], ["/iori-adapter"])
        self.assertEqual(self.owner["args"], ["managed-https-issuer", "--config", "/etc/iori/managed-https/config.json"])
        self.assertCountEqual([mount["name"] for mount in self.owner["volumeMounts"]], [
            "issuer-config", "issuer-tls", "kubernetes-api", "openbao-trust", "openbao-pki",
            "state", "openbao-reader-socket", "openbao-writer-socket",
        ])
        self.assertIn(
            {"name": "state", "mountPath": self.config["stateDirectory"], "subPath": "journal"},
            self.owner["volumeMounts"],
        )
        self.assertEqual(self.volumes["kubernetes-api"]["projected"], {
            "defaultMode": 0o440,
            "sources": [
                {"serviceAccountToken": {"expirationSeconds": 600, "path": "token"}},
                {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            ],
        })

    def test_each_bao_agent_has_a_distinct_private_login_and_local_socket(self):
        self.assertCountEqual(self.data, ["config.json", "openbao-reader.hcl", "openbao-writer.hcl"])
        for agent, role, config_key in (
            (self.reader, "iori-managed-https-issuer-reader", "vaultReaderSocket"),
            (self.writer, OWNER, "vaultWriterSocket"),
        ):
            name = agent["name"]
            with self.subTest(agent=name):
                self.assertEqual(agent["restartPolicy"], "Always")
                self.assertEqual(agent["command"], ["/usr/bin/bao"])
                self.assertEqual(agent["args"], ["agent", f"-config=/etc/iori/managed-https/{name}.hcl"])
                mounts = {mount["name"]: mount for mount in agent["volumeMounts"]}
                self.assertCountEqual(mounts, [f"{name}-config", f"{name}-auth", f"{name}-socket", "openbao-trust"])
                self.assertEqual(self.config[config_key], f'{mounts[f"{name}-socket"]["mountPath"]}/agent.sock')
                self.assertEqual(self.volumes[f"{name}-socket"]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
                self.assertEqual(self.volumes[f"{name}-auth"]["projected"], {
                    "defaultMode": 0o440,
                    "sources": [{"serviceAccountToken": {
                        "audience": f"iori://kind/{role}", "expirationSeconds": 600, "path": "token",
                    }}],
                })
                hcl = self.data[f"{name}.hcl"]
                for line in (
                    'method "kubernetes" {', 'namespace = "iori-managed-https"',
                    'mount_path = "auth/k8s-managed-https"', f'role = "{role}"',
                    'token_path = "/var/run/iori/agent-auth/token"',
                    f'address = "{OPENBAO}"', 'ca_cert = "/etc/iori/openbao/ca.crt"',
                    'use_auto_auth_token = "force"', 'listener "unix" {',
                    f'address = "{self.config[config_key]}"', 'socket_mode = "0600"',
                    'socket_user = "65532"', 'socket_group = "65532"', 'require_request_header = true',
                ):
                    self.assertIn(line, [item.strip() for item in hcl.splitlines()])
                self.assertEqual(hcl.count("listener "), 1)
                self.assertNotRegex(hcl, r"\b(sink|cache|tls_skip_verify)\b")

    def test_only_the_controller_can_reach_the_cluster_ip_service(self):
        service = self.objects["Service", OWNER]["spec"]
        self.assertEqual(service, {
            "type": "ClusterIP", "selector": OWNER_LABELS,
            "ports": [{"name": "https", "port": 443, "targetPort": "https", "protocol": "TCP"}],
        })
        self.assertEqual(self.template["metadata"]["labels"], OWNER_LABELS)
        self.assertEqual(self.owner["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        for probe in ("startupProbe", "readinessProbe"):
            self.assertEqual(self.owner[probe]["tcpSocket"], {"port": "https"})
        policy = self.objects["NetworkPolicy", OWNER]["spec"]
        self.assertEqual(policy["podSelector"], {"matchLabels": OWNER_LABELS})
        self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["ingress"], [{
            "from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-controller",
                                                 "app.kubernetes.io/instance": "iori-controller"}},
            }],
            "ports": [{"port": 8443, "protocol": "TCP"}],
        }])
        openbao_labels = {"app.kubernetes.io/name": "openbao", "app.kubernetes.io/instance": "openbao", "component": "server"}
        self.assertEqual(policy["egress"], [
            {"to": [{"ipBlock": {"cidr": f"{KUBE_IP}/32"}}], "ports": [{"port": 6443, "protocol": "TCP"}]},
            {"to": [{"podSelector": {"matchLabels": openbao_labels}}], "ports": [{"port": 8200, "protocol": "TCP"}]},
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]},
        ])
        reciprocal = self.objects["NetworkPolicy", f"{OWNER}-to-openbao"]["spec"]
        self.assertEqual(reciprocal, {
            "podSelector": {"matchLabels": openbao_labels}, "policyTypes": ["Ingress"],
            "ingress": [{"from": [{"podSelector": {"matchLabels": OWNER_LABELS}}],
                         "ports": [{"port": 8200, "protocol": "TCP"}]}],
        })

    def test_rejects_missing_or_unaccepted_gateway_class(self):
        self.expect_refusal(render(fixtures={}), "requires the Accepted envoy GatewayClass")
        for field, value in (("status", "False"), ("observedGeneration", 2)):
            with self.subTest(field=field):
                fixtures = deepcopy(FIXTURES)
                fixtures[CLASS_LOOKUP]["status"]["conditions"][0][field] = value
                self.expect_refusal(render(fixtures=fixtures), "requires the Accepted envoy GatewayClass")

    def test_rejects_invalid_requester_lifetime_and_api_backend(self):
        fixtures = deepcopy(FIXTURES)
        fixtures[SA_LOOKUP]["metadata"]["deletionTimestamp"] = "2026-12-18T00:00:00Z"
        self.expect_refusal(render(fixtures=fixtures), "requires the installed prt-cert-manager/cert-manager ServiceAccount")
        for addresses in ([], [KUBE_IP, "172.18.0.3"], ["127.0.0.1"], ["10.96.0.1"], ["307.18.0.2"]):
            with self.subTest(addresses=addresses):
                fixtures = deepcopy(FIXTURES)
                fixtures[SLICE_LOOKUP]["endpoints"][0]["addresses"] = addresses
                self.expect_refusal(render(fixtures=fixtures), "requires exactly one Ready IPv4 backend")

    def test_requires_all_images_to_be_pinned(self):
        self.expect_refusal(render(adapter=""), "runtime.image must pin an image by sha256 digest")
        self.expect_refusal(render("--set-string", "runtime.agentImage=openbao:latest"),
                            "runtime.agentImage must pin an image by sha256 digest")
        self.expect_refusal(render("--set-string", "runtime.controllerImage=iori-controller:latest"),
                            "runtime.controllerImage must pin an image by sha256 digest")

    def expect_refusal(self, result, reason):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)
        self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()
