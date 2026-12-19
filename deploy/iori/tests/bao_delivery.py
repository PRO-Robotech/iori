#!/usr/bin/env python3
"""Verify the OpenBao workload delivery material contract in the proxy."""

from base64 import urlsafe_b64encode
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from shutil import copy2
import unittest

import yaml

import proxy as fixture
from bao_materials import SIGNING_PIN_ROLES, WAL_PIN_ROLES
from cold_install_values import OPENBAO_CA


MOUNT = "/var/run/iori/workload-delivery-owner"
ISSUER = "https://kaname.prt-kaname.svc.cluster.local:9096"
AUDIENCE = "https://openbao.prt-openbao.svc.cluster.local:8200/workload"
GUARD_AUDIENCE = "https://iori-vault-workload-route.prt-iori.svc.cluster.local:443"
CALLER = fixture.PROXY_INTERNAL_URI
PUBLIC_KEY = urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
INVENTORY = fixture.CHART.parent / "kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml"


class BaoDelivery(fixture.ProxyRenderTests):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Exercise the actual delivery and shared adapter helpers without
        # configuring unrelated listeners in the proxy Pod.
        cls.chart = Path(cls.work.name) / "delivery"
        templates = cls.chart / "templates"
        templates.mkdir(parents=True)
        (cls.chart / "Chart.yaml").write_text("apiVersion: v2\nname: delivery\nversion: 0.1.0\n")
        for helper in (fixture.CHART / "templates").glob("_*.tpl"):
            copy2(helper, templates / helper.name)
        copy2(fixture.CHART / "templates/wal/_genesis.tpl", templates / "_genesis.tpl")
        (templates / "delivery.yaml").write_text('''
{{- $profile := include "iori.workloadDeliveryProfile" (dict "root" . "guard" (dict "config" .Values.fixtureGuard)) | fromJson -}}
{{- $material := include "iori.privateAdapterMaterial" $profile | fromJson -}}
{{- $sources := include "iori.privateAdapterSources" (dict "profile" $profile "material" $material) | fromJsonArray -}}
{{- $leaf := include "iori.baoProxyListenerLeaf" (dict "profile" $profile "listen" $profile.config.listen) -}}
{{ include "iori.privateAdapterMaterialResource" (dict "material" $material "namespace" .Release.Namespace) }}
---
apiVersion: v1
kind: Pod
metadata:
  name: delivery-fixture
  annotations:
    iori.pro-robotech.io/test-listener-leaf: {{ $leaf | quote }}
spec:
  volumes:
    - name: workload-delivery
      projected:
        sources: {{ $sources | toYaml | nindent 10 }}
''')

    def setUp(self):
        super().setUp()
        self.install_public_map("prt-iori", "iori-certificates-public", "bao-certificates", {
            "delivery-proof.ed25519": PUBLIC_KEY,
            **{role + ".ed25519": urlsafe_b64encode(sha256(role.encode()).digest()).decode().rstrip("=")
               for role in SIGNING_PIN_ROLES if role != "delivery-proof"},
            **{role + ".spki.sha256": sha256(role.encode()).hexdigest() for role in WAL_PIN_ROLES},
        })
        self.install_public_map("prt-iori", "bao-certificates-trust", "bao-certificates", {
            role + ".ca.crt": OPENBAO_CA for role in (
                "kaname-server", "public-gateway", "backend-servers", "candidate-client", "controller-client",
                "operator-client",
            )
        })
        self.jwt = self.install_public_map("prt-openbao", "openbao-iori-jwt-bootstrap", "openbao", {
            "jwt-config.json": json.dumps({"bound_issuer": ISSUER, "jwks_ca_pem": OPENBAO_CA}),
            "kaname-ca.crt": OPENBAO_CA,
        })

    def install_public_map(self, namespace, name, release, data):
        resource = {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": name, "namespace": namespace, "uid": fixture.UID, "resourceVersion": "1",
                         "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"meta.helm.sh/release-name": release,
                                         "meta.helm.sh/release-namespace": namespace}},
            "data": data,
        }
        self.server.documents[f"/api/v1/namespaces/{namespace}/configmaps/{name}"] = resource
        return resource

    def values(self):
        kaname = {
            "audience": AUDIENCE, "iamAddress": "kaname-internal.prt-kaname.svc.cluster.local:9091",
            "introspectionUrl": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect",
            "timeout": "3s",
        }
        config = {
            "version": 1, "installationId": "iori-v1", "timeout": "3s", "kanameIssuer": ISSUER,
            "kaname": kaname, "tokenReview": {"issuer": "https://kubernetes.default.svc.cluster.local"},
        }
        guard = {
            "installationId": config["installationId"], "kanameIssuer": ISSUER, "kaname": kaname,
            "callerUri": CALLER,
            "proof": {"clusterId": "kind-iori", "profileId": "protected", "profileDigest": "sha256:" + "a" * 64,
                      "audience": GUARD_AUDIENCE,
                      "key": {"issuer": "delivery", "keyId": "delivery-v1", "publicKey": PUBLIC_KEY}},
            "vault": {"origin": "https://openbao.prt-openbao.svc.cluster.local:8200", "namespace": "", "kvMount": "iori"},
            "nativeObservation": {"deliveryCaFile": "/var/run/iori/vault-workload-route/delivery-ca.crt"},
        }
        return {
            "api": {"baoCertificates": {"enabled": True}}, "walOwner": {"sourceRevision": fixture.REVISION},
            "assignmentController": {"materialFiles": {}}, "fixtureGuard": guard,
            "proxy": {"image": fixture.IMAGE, "workloadDelivery": {
                "enabled": True, "configurationJSON": json.dumps(config), "materialFiles": {}, "materialBinaryFiles": {},
            }},
        }

    def render_delivery(self, values, expected=None):
        return self.render(values, release="iori", chart=self.chart, expected=expected)

    def test_projects_only_inventoried_identities_and_public_config(self):
        values = self.values()
        docs = self.render_delivery(values)
        self.assertFalse(any(kind == "Secret" for kind, _ in docs))
        self.assertFalse(any("/secrets" in request for request in self.server.requests))
        pod = docs["Pod", "delivery-fixture"]
        self.assertEqual(pod["metadata"]["annotations"]["iori.pro-robotech.io/test-listener-leaf"], "tls-iori-proxy-server")
        volume, = pod["spec"]["volumes"]
        public, *sources = volume["projected"]["sources"]
        config_map = docs["ConfigMap", public["configMap"]["name"]]
        self.assertTrue(config_map["immutable"])
        self.assertEqual(set(config_map["data"]), {"config.json"})
        self.assertEqual(public["configMap"]["items"], [{"key": "config.json", "path": "config.json"}])
        files = self.projected_files(sources)
        self.assertEqual({path for path, (kind, _, _) in files.items() if kind == "secret"}, {
            "tls.crt", "tls.key", "proxy-to-kaname.crt", "proxy-to-kaname.key", "guard.crt", "guard.key", "proof.seed",
        })
        self.assert_tls_aliases(files, "tls-iori-proxy-server", "tls")
        self.assert_tls_aliases(files, "tls-iori-proxy-to-kaname-client", "proxy-to-kaname")
        self.assert_tls_aliases(files, "tls-iori-proxy-internal-client", "guard")
        self.assertEqual(files["proof.seed"], ("secret", "tls-iori-proxy-delivery-signer", "tls.key"))
        self.assertEqual([source["configMap"] for source in sources if "configMap" in source], [
            {"name": "trust-backend-servers", "items": [{"key": "ca.crt", "path": "guard-ca.crt"}]},
            {"name": "trust-kaname-server", "items": [{"key": "ca.crt", "path": "kaname-ca.crt"}]},
        ])
        config = json.loads(config_map["data"]["config.json"])
        self.assertEqual(config["listen"], {"certificateFile": f"{MOUNT}/tls.crt", "keyFile": f"{MOUNT}/tls.key"})
        self.assertEqual(config["kaname"]["tls"], {
            "certificateFile": f"{MOUNT}/proxy-to-kaname.crt", "keyFile": f"{MOUNT}/proxy-to-kaname.key", "caFile": f"{MOUNT}/kaname-ca.crt",
        })
        self.assertEqual(config["kanameTokenCaFile"], f"{MOUNT}/kaname-ca.crt")
        self.assertEqual(config["nativeObservation"], values["fixtureGuard"]["nativeObservation"])
        route, = config["routes"]
        self.assertEqual(route, {
            "kvMount": "iori", "proofAudience": GUARD_AUDIENCE,
            "guard": {"origin": GUARD_AUDIENCE.removesuffix(":443"),
                      "peerUri": fixture.PROXY_SERVER_URI, "tls": {
                          "certificateFile": f"{MOUNT}/guard.crt", "keyFile": f"{MOUNT}/guard.key",
                          "caFile": f"{MOUNT}/guard-ca.crt",
                      }},
            "signer": {"issuer": "delivery", "keyId": "delivery-v1", "seedFile": f"{MOUNT}/proof.seed"},
        })
        certs = yaml.safe_load(INVENTORY.read_text())[fixture.NAMESPACE]["certificates"]
        self.assertEqual(certs["delivery-proof"], {
            "certificateName": "tls-iori-proxy-delivery-signer",
            "algorithm": "Ed25519", "persistent": True, "authority": "iori-signing", "commonName": "delivery-proof",
        })
        self.assertEqual(certs["iori-proxy-internal-client"]["uris"], [CALLER])
        self.assertEqual(certs["iori-proxy-server"]["uris"], [route["guard"]["peerUri"]])

    def test_rejects_inline_material_and_transport_overrides(self):
        values = self.values()
        for field in ("materialFiles", "materialBinaryFiles"):
            with self.subTest(field=field):
                bad = deepcopy(values)
                bad["proxy"]["workloadDelivery"][field] = {"key.fixture": "unexpected"}
                self.render_delivery(bad, expected="empty materialFiles and materialBinaryFiles")
        for field, expected in (
            ("signer", "accepts only public installation, Kaname and TokenReview settings"),
            ("kaname", "mounts the Proxy Kaname identity from the certificate inventory"),
        ):
            with self.subTest(field=field):
                bad = deepcopy(values)
                delivery = bad["proxy"]["workloadDelivery"]
                config = json.loads(delivery["configurationJSON"])
                if field == "kaname":
                    config[field]["tls"] = {"keyFile": "/var/run/iori/unexpected/key"}
                else:
                    config[field] = {"seedFile": "/var/run/iori/unexpected/seed"}
                delivery["configurationJSON"] = json.dumps(config)
                self.render_delivery(bad, expected=expected)

    def test_rejects_a_different_public_proof_key_or_issuer_ca(self):
        values = self.values()
        bad = deepcopy(values)
        bad["fixtureGuard"]["proof"]["key"]["publicKey"] = "A" * 43
        self.render_delivery(bad, expected="must match the guard's pinned delivery-proof certificate key")

        bad = deepcopy(values)
        for caller in (CALLER.replace("iori-kind.local", "other.test"),
                       CALLER.replace("iori-proxy-internal", "iori-workload-delivery-owner")):
            with self.subTest(caller=caller):
                bad["fixtureGuard"]["callerUri"] = caller
                self.render_delivery(bad, expected="requires the inventoried guard caller")

        self.jwt["data"]["kaname-ca.crt"] = "other issuer certificate"
        self.render_delivery(values, expected="issuer and CA must match the installed JWT authority")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoDelivery(name) for name in loader.getTestCaseNames(BaoDelivery)
                              if name in BaoDelivery.__dict__)


if __name__ == "__main__":
    unittest.main()
