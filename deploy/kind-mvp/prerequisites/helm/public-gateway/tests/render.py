#!/usr/bin/env python3
"""Render and check the shared platform HTTPS listeners."""

import copy
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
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


class PublicGatewayTests(unittest.TestCase):
    def render(self, values, namespace="prt-envoy", error=None, *, chart=CHART):
        result = subprocess.run([
            "helm", "template", "instance-name", str(chart), "--namespace", namespace, "--values", "-",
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

    def test_kind_materials_looks_up_the_named_certificate_and_references_its_secret(self):
        certificate_name = "tls-public-gateway-server"
        secret_name = "tls-public-gateway"
        certificate = {
            "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
            "metadata": {"name": certificate_name, "namespace": "prt-envoy",
                         "uid": "38589337-d752-4f83-b9d0-56e082f98ad6", "generation": 1,
                         "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"meta.helm.sh/release-name": "bao-certificates",
                                         "meta.helm.sh/release-namespace": "prt-envoy"}},
            "spec": {"secretName": secret_name, "issuerRef": {"kind": "Issuer", "group": "cert-manager.io",
                                                            "name": "bao-public-gateway"},
                     "dnsNames": ["iori-api.prt-iori.svc.cluster.local", "iori-vault-portal.prt-iori.svc.cluster.local",
                                  "iori-registration-login.prt-iori.svc.cluster.local", "kaname.prt-kaname.svc.cluster.local"]},
            "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]},
        }
        with TemporaryDirectory() as temporary:
            chart = Path(temporary) / "chart"
            shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("tests"))
            source = chart / "templates/gateway.yaml"
            lookup = 'lookup "cert-manager.io/v1" "Certificate" "prt-envoy" $certificateName'
            template = source.read_text()
            self.assertIn(lookup, template)
            source.write_text(template.replace(lookup, 'get (.Files.Get "certificates.json" | fromJson) $certificateName'))
            (chart / "certificates.json").write_text(json.dumps({certificate_name: certificate}))
            _, gateway = self.render({"kindMaterials": True}, chart=chart)
            for listener in gateway["spec"]["listeners"]:
                self.assertEqual(listener["tls"]["certificateRefs"], [{"group": "", "kind": "Secret", "name": secret_name}])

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

    def test_rejects_inline_material_for_every_listener(self):
        for name in VALUES["listeners"]:
            for value in ({}, {"certificate": "public", "privateKey": "forbidden"}, False):
                with self.subTest(listener=name, material=type(value).__name__):
                    values = copy.deepcopy(VALUES)
                    values["listeners"][name]["tls"] = value
                    self.render(values, error=f"listeners.{name}.tls is unsupported")

    def test_chart_only_consumes_public_certificate_metadata(self):
        template = (CHART / "templates/gateway.yaml").read_text()
        self.assertNotIn('lookup "v1" "Secret"', template)
        self.assertNotIn("buildCustomCert", template)
        self.assertNotIn("\nkind: Secret", template)
        self.assertIn('lookup "cert-manager.io/v1" "Certificate"', template)
        self.assertIn('"bao-public-gateway"', template)
        self.assertEqual([doc["kind"] for doc in self.render(VALUES)], ["EnvoyProxy", "Gateway"])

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
