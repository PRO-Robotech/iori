#!/usr/bin/env python3
"""Render and check the shared platform HTTPS listeners."""

import base64
import copy
import json
from pathlib import Path
import subprocess
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
HOSTS = {
    "ioriApi": ("iori-api", "prt-iori", "iori.fixture.test", 443),
    "ioriVaultLogin": ("iori-vault-login", "prt-iori", "vault-login.fixture.test", 443),
    "ioriRegistrationLogin": ("iori-registration-login", "prt-iori", "registration-login.fixture.test", 8443),
    "kanameAuth": ("kaname-auth", "prt-kaname", "kaname.fixture.test", 9096),
}
VALUES = {
    "listeners": {
        key: {"hostname": host, "port": port, "tlsSecret": f"{section}-tls"}
        for key, (section, _, host, port) in HOSTS.items()
    },
}
CERTIFICATE_BLOCK = "-----BEGIN CERTIFICATE-----\r\nTUE=\r\n-----END CERTIFICATE-----\r\n"
INLINE_TLS = {
    "certificate": CERTIFICATE_BLOCK * 2,
    "privateKey": "-----BEGIN EC PRIVATE KEY-----\nTUI=\n-----END EC PRIVATE KEY-----\n",
}


class PublicGatewayTests(unittest.TestCase):
    def render(self, values, namespace="prt-envoy", error=None):
        result = subprocess.run([
            "helm", "template", "instance-name", str(CHART), "--namespace", namespace, "--values", "-",
        ], input=json.dumps(values), capture_output=True, text=True, check=False, timeout=15)
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return [doc for doc in yaml.safe_load_all(result.stdout) if doc]

    def test_kind_materials_requires_a_ready_certificate(self):
        self.render({"kindMaterials": True}, error="requires the Ready Helm-owned public Gateway Certificate")
        self.render({**VALUES, "kindMaterials": True}, error="kindMaterials supplies listeners.")

    def test_one_gateway_with_exact_platform_listener_boundaries(self):
        proxy, gateway = self.render(VALUES)
        self.assertEqual(proxy["kind"], "EnvoyProxy")
        self.assertEqual(gateway["kind"], "Gateway")
        for resource in proxy, gateway:
            self.assertEqual(resource["metadata"], {"name": "public-gw", "namespace": "prt-envoy"})
        self.assertEqual(proxy["spec"]["provider"]["kubernetes"]["envoyService"], {
            "name": "public-gw-envoy", "type": "ClusterIP",
        })
        self.assertEqual(gateway["spec"]["gatewayClassName"], "envoy")
        self.assertEqual(gateway["spec"]["infrastructure"]["parametersRef"], {
            "group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": "public-gw",
        })
        listeners = {entry["name"]: entry for entry in gateway["spec"]["listeners"]}
        self.assertEqual(set(listeners), {section for section, _, _, _ in HOSTS.values()})
        for section, namespace, host, port in HOSTS.values():
            with self.subTest(section=section):
                self.assertEqual(listeners[section], {
                    "name": section, "hostname": host, "protocol": "HTTPS", "port": port,
                    "tls": {"mode": "Terminate", "certificateRefs": [
                        {"group": "", "kind": "Secret", "name": f"{section}-tls"},
                    ]},
                    "allowedRoutes": {
                        "kinds": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute"}],
                        "namespaces": {"from": "Selector", "selector": {
                            "matchLabels": {"kubernetes.io/metadata.name": namespace},
                        }},
                    },
                })

    def test_minimal_public_origins_and_default_port(self):
        settings = {key: copy.deepcopy(VALUES["listeners"][key]) for key in ("ioriApi", "kanameAuth")}
        del settings["ioriApi"]["port"]
        proxy, gateway = self.render({"listeners": settings, "serviceType": "LoadBalancer"})
        listeners = {entry["name"]: entry["port"] for entry in gateway["spec"]["listeners"]}
        self.assertEqual(listeners, {"iori-api": 443, "kaname-auth": 9096})
        self.assertEqual(proxy["spec"]["provider"]["kubernetes"]["envoyService"]["type"], "LoadBalancer")

    def test_inline_tls_creates_one_private_release_secret_per_name(self):
        values = copy.deepcopy(VALUES)
        public_api = values["listeners"]["ioriApi"]
        public_api["tls"] = INLINE_TLS
        values["listeners"]["ioriVaultLogin"]["tlsSecret"] = public_api["tlsSecret"]
        values["listeners"]["kanameAuth"]["tls"] = {
            "certificate": CERTIFICATE_BLOCK,
            "privateKey": "-----BEGIN PRIVATE KEY-----\nTUM=\n-----END PRIVATE KEY-----\n",
        }
        rendered = self.render(values)
        secrets = {doc["metadata"]["name"]: doc for doc in rendered if doc["kind"] == "Secret"}
        self.assertEqual(set(secrets), {"iori-api-tls", "kaname-auth-tls"})
        for reference in ("ioriApi", "kanameAuth"):
            listener = values["listeners"][reference]
            secret = secrets[listener["tlsSecret"]]
            self.assertEqual(secret["metadata"]["namespace"], "prt-envoy")
            self.assertEqual(secret["type"], "kubernetes.io/tls")
            self.assertTrue(secret["immutable"])
            self.assertEqual(set(secret["data"]), {"tls.crt", "tls.key"})
            for field, value in (("tls.crt", "certificate"), ("tls.key", "privateKey")):
                self.assertTrue(base64.b64decode(secret["data"][field]) == listener["tls"][value].encode(),
                                "inline TLS material was changed in the rendered Secret")
        gateway, = [doc for doc in rendered if doc["kind"] == "Gateway"]
        references = {item["name"]: item["tls"]["certificateRefs"][0]["name"] for item in gateway["spec"]["listeners"]}
        self.assertEqual(references, {
            "iori-api": "iori-api-tls", "iori-vault-login": "iori-api-tls",
            "iori-registration-login": "iori-registration-login-tls", "kaname-auth": "kaname-auth-tls",
        })

    def test_duplicate_inline_secret_names_are_rejected(self):
        for same_material in (True, False):
            with self.subTest(same_material=same_material):
                values = copy.deepcopy(VALUES)
                reference = values["listeners"]["ioriApi"]
                reference["tls"] = INLINE_TLS
                other = values["listeners"]["ioriVaultLogin"]
                other["tlsSecret"] = reference["tlsSecret"]
                other["tls"] = INLINE_TLS if same_material else {**INLINE_TLS, "certificate": CERTIFICATE_BLOCK}
                self.render(values, error="repeats an inline TLS Secret name")

    def test_rejects_incomplete_and_invalid_inline_pem(self):
        for label, tls, error in (
            ("missing private key", {"certificate": CERTIFICATE_BLOCK}, "requires a PEM certificate and privateKey"),
            ("invalid shape", False, "requires a PEM certificate and privateKey"),
            ("invalid certificate footer", {**INLINE_TLS, "certificate": CERTIFICATE_BLOCK.replace("END", "DONE")},
             "requires a PEM certificate chain"),
            ("noncanonical base64", {**INLINE_TLS, "certificate": CERTIFICATE_BLOCK.replace("TUE=", "TUR=")},
             "requires valid base64 in PEM blocks"),
            ("mismatched key footer", {**INLINE_TLS, "privateKey": INLINE_TLS["privateKey"].replace("END EC", "END RSA")},
             "requires a PEM certificate chain"),
            ("extra key block", {**INLINE_TLS, "privateKey": INLINE_TLS["privateKey"] * 2},
             "requires a PEM certificate chain"),
        ):
            with self.subTest(label=label):
                values = copy.deepcopy(VALUES)
                values["listeners"]["ioriApi"]["tls"] = tls
                self.render(values, error=error)

    def test_rejects_namespace_mismatch_and_unknown_listener(self):
        self.render(VALUES, namespace="prt-iori", error="must be installed in prt-envoy")
        values = copy.deepcopy(VALUES)
        values["listeners"]["portal"] = values["listeners"]["ioriApi"]
        self.render(values, error="listeners.portal is not a platform listener")

    def test_rejects_missing_or_ambiguous_public_identity(self):
        for key, value, error in (
            ("hostname", "", "must be an exact DNS name"),
            ("hostname", "*.fixture.test", "must be an exact DNS name"),
            ("hostname", "192.0.2.42", "must be an exact DNS name"),
            ("hostname", "kaname.fixture.test", "must be distinct"),
            ("tlsSecret", "prt-iori/foreign-tls", "must name a TLS Secret in prt-envoy"),
            ("port", 65536, "must be an HTTPS port from 1 to 65535"),
        ):
            with self.subTest(key=key, value=value):
                values = copy.deepcopy(VALUES)
                values["listeners"]["ioriApi"][key] = value
                self.render(values, error=error)


if __name__ == "__main__":
    unittest.main()
