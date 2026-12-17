#!/usr/bin/env python3
"""Public API config and TLS projections for the OpenBao Kind profile."""
import json
import unittest

import api_postgres
import proxy as fixture
from cold_install_values import OPENBAO_CA, install_openbao_ca

TRUST = "/api/v1/namespaces/prt-iori/configmaps/bao-certificates-trust"
PUBLIC_PINS = "/api/v1/namespaces/prt-iori/configmaps/iori-certificates-public"
WAL_PIN_ROLES = (
    "iori-api-to-proxy-client", "iori-controller-to-proxy-client",
    "iori-acl-controller-to-proxy-client", "iori-proxy-internal-client",
)
SIGNING_PIN_ROLES = ("api-route-proof", "vault-projection-proof-signing", "delivery-proof", "workload-owner")


def install_bao_adapter_materials(test, values):
    install_openbao_ca(test)
    values["registryOwner"].update(callerUri=fixture.API_TO_PROXY_URI, materialFiles={})
    values["walOwner"].update(callerUri=fixture.API_TO_PROXY_URI, materialFiles={})
    test.server.documents[fixture.ZOT_CA_PATH]["data"]["ca.crt"] = OPENBAO_CA
    test.add_installed_resource("ConfigMap", {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": "bao-certificates-trust", "namespace": fixture.NAMESPACE,
                     "labels": {"app.kubernetes.io/managed-by": "Helm"}},
        "data": {name + ".crt": OPENBAO_CA for name in (
            "kaname-server.ca", "public-gateway.ca", "backend-servers.ca", "candidate-client.ca",
            "controller-client.ca", "operator-client.ca", "proxy-client.ca", "iori-postgres.anchor",
        )},
    }, "bao-certificates")
    pins = {
        **{f"{role}.spki.sha256": str(index) * 64 for index, role in enumerate(WAL_PIN_ROLES, start=1)},
        **{f"{role}.ed25519": (letter * 42) + "A" for role, letter in zip(SIGNING_PIN_ROLES, "BCDE")},
    }
    test.add_installed_resource("ConfigMap", {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": "iori-certificates-public", "namespace": fixture.NAMESPACE,
                     "labels": {"app.kubernetes.io/managed-by": "Helm"}, "uid": fixture.UID},
        "data": pins,
    }, "bao-certificates")
    return pins


class BaoMaterialTests(api_postgres.APIPostgresRenderTests):
    def public_profile(self, workload_contracts=False):
        data = self.kind_values(workload_contracts=workload_contracts, combined=True)
        data["api"].update(baoCertificates={"enabled": True}, generateRuntimeKeys=True,
                           materialFiles={"config.json": '{"version":1}', "controller-profiles.json": "[]"})
        return data

    def test_public_profile_keeps_issuer_private_keys_out_of_helm(self):
        docs = self.render(self.public_profile(), release="iori")
        self.assertNotIn(("Secret", "iori-api-material"), docs)
        self.assertFalse([path for path in self.server.requests if "/secrets/tls-" in path])
        public = docs["ConfigMap", "iori-api-config"]
        self.assertTrue(public["immutable"])
        self.assertEqual(set(public["data"]), {"config.json", "controller-profiles.json"})
        self.assertIn("preconditionKeys", json.loads(public["data"]["config.json"]))
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        volume = next(v for v in pod["volumes"] if v["name"] == "material")["projected"]
        self.assertEqual(volume["defaultMode"], 0o440)
        files = self.projected_files(volume["sources"])
        self.assertEqual(files["api-route-proof.seed"], ("secret", "tls-iori-api-route-signer", "tls.key"))
        self.assert_tls_aliases(files, "tls-iori-api-server", "api", "api-private", "api-projection", "api-maintenance")
        self.assert_tls_aliases(files, "tls-iori-api-to-proxy-client", "api-to-fence", "api-to-proof",
                                "api-to-registry", "api-to-route", "api-to-wal", "workload-readback-client")
        self.assert_tls_aliases(files, "tls-iori-api-to-kaname-client", "api-to-kaname")
        self.assertEqual(files["maintenance-client-ca.crt"], ("configMap", "bao-certificates-trust", "operator-client.ca.crt"))
        self.assertEqual(files["postgres-client.key"], ("secret", "tls-iori-api-to-postgres-client", "tls.key"))
        self.assertEqual({name for kind, name, _ in files.values() if kind == "secret"}, {
            "tls-iori-api-server", "tls-iori-api-to-proxy-client", "tls-iori-api-to-kaname-client",
            "tls-iori-registration-to-kaname-client", "tls-iori-api-route-signer", "tls-iori-api-to-postgres-client", "iori-postgres-ca",
        })
        self.assertNotIn("tls-iori-migrator-to-postgres-client", str(files))
        self.assertNotIn("tls-iori-oauth-bootstrap-to-kaname-client", str(files))

    def test_d5_api_client_uses_the_dedicated_issued_pair(self):
        values = self.public_profile()
        owner = {"origin": "https://iori-database-reference-owner.prt-iori.svc.cluster.local:443",
                 "peerUri": "spiffe://iori-kind.local/owners/iori-database-reference-owner",
                 "tls": {"certificateFile": "/var/run/iori/api/d5-reference-api-client.crt",
                         "keyFile": "/var/run/iori/api/d5-reference-api-client.key",
                         "caFile": "/var/run/iori/api/backend-servers-ca.crt"}}
        config = {"version": 1, "platform": {"references": {"databases": {"owner": owner}}}}
        values["api"]["materialFiles"]["config.json"] = json.dumps(config)
        docs = self.render(values, release="iori")
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        sources = next(v for v in pod["volumes"] if v["name"] == "material")["projected"]["sources"]
        self.assertIn({"secret": {"name": "tls-iori-api-to-database-reference-client", "items": [
            {"key": "tls.crt", "path": "d5-reference-api-client.crt"},
            {"key": "tls.key", "path": "d5-reference-api-client.key"},
        ]}}, sources)
        owner["tls"]["keyFile"] = "/var/run/iori/api/api-to-wal.key"
        values["api"]["materialFiles"]["config.json"] = json.dumps(config)
        self.render(values, release="iori", expected="the API D5 owner requires the exact SPIFFE URI")

    def test_public_profile_rejects_mixed_sources_and_untrusted_ca(self):
        data = self.public_profile()
        inline = {"apiVersion": "v1", "kind": "Secret",
                  "metadata": {"name": "inline", "namespace": fixture.NAMESPACE}}
        for component in (inline, *({"apiVersion": "v1", "kind": kind, "metadata": inline["metadata"], "items": [inline]}
                                    for kind in ("List", "SecretList"))):
            with self.subTest(kind=component["kind"]):
                self.render(dict(data, components=[component]), release="iori",
                            expected="components cannot deliver Secrets or resource lists")
        data["api"]["materialFiles"]["api.key"] = "fixture"
        self.render(data, release="iori", expected="accepts only config.json")
        del data["api"]["materialFiles"]["api.key"]
        data["api"]["materialFiles"]["config.json"] = '{"nested":{"clientSecret":"fixture"}}'
        self.render(data, release="iori", expected="inline credentials are forbidden")
        data["api"]["materialFiles"]["config.json"] = '{"version":1}'
        self.server.documents[TRUST]["immutable"] = False
        self.render(data, release="iori", expected="requires immutable prt-iori/bao-certificates-trust")


if __name__ == "__main__":
    unittest.main(argv=["bao_materials.py", "BaoMaterialTests.test_public_profile_keeps_issuer_private_keys_out_of_helm",
                        "BaoMaterialTests.test_d5_api_client_uses_the_dedicated_issued_pair",
                        "BaoMaterialTests.test_public_profile_rejects_mixed_sources_and_untrusted_ca"])
