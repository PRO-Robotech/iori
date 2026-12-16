#!/usr/bin/env python3
"""Public API config and TLS projections for the OpenBao Kind profile."""
from copy import deepcopy
import json
import unittest

import api_postgres
import proxy as fixture
from api_postgres import CERTIFICATES, CLUSTER_PATH
from cold_install_values import OPENBAO_CA, install_openbao_ca

TRUST = "/api/v1/namespaces/prt-iori/configmaps/bao-certificates-trust"
PUBLIC_PINS = "/api/v1/namespaces/prt-iori/configmaps/iori-certificates-public"
WAL_PIN_ROLES = (
    "api-to-wal", "controller-wal", "fence-to-wal", "guard-to-wal",
    "proof-to-wal", "reconcile-to-wal", "route-to-wal",
)
SIGNING_PIN_ROLES = ("api-route-proof", "vault-projection-proof-signing", "delivery-proof", "workload-owner")


def install_bao_adapter_materials(test, values):
    install_openbao_ca(test)
    values["registryOwner"].update(callerUri="spiffe://iori-kind.local/api/registry", materialFiles={})
    values["walOwner"].update(callerUri="spiffe://iori-kind.local/api/wal", materialFiles={})
    test.server.documents[fixture.ZOT_CA_PATH]["data"]["ca.crt"] = OPENBAO_CA
    spec = test.server.documents[CLUSTER_PATH]["spec"]
    spec["certificates"] = deepcopy(CERTIFICATES)
    spec["bootstrap"]["initdb"]["secret"] = {"name": "iori-cnpg-owner"}
    role = next(role for role in spec["managed"]["roles"] if role["name"] == "iori_api")
    role.pop("passwordSecret", None)
    role["disablePassword"] = True
    test.add_installed_resource("ConfigMap", {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": "bao-certificates-trust", "namespace": fixture.NAMESPACE,
                     "labels": {"app.kubernetes.io/managed-by": "Helm"}},
        "data": {name + ".crt": OPENBAO_CA for name in (
            "kaname-server.ca", "public-gateway.ca", "backend-servers.ca", "candidate-client.ca",
            "controller-client.ca", "operator-client.ca", "workload-status.ca", "registry-client.ca",
            "wal-client.ca", "route-client.ca", "iori-postgres.anchor",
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
    def public_profile(self):
        data = self.kind_values()
        data["api"].update(baoCertificates={"enabled": True}, generateRuntimeKeys=True,
                           materialFiles={"config.json": '{"version":1}', "controller-profiles.json": "[]"})
        install_bao_adapter_materials(self, data)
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
        files = {}
        for projection in volume["sources"]:
            (kind, source), = projection.items()
            for entry in source["items"]:
                self.assertNotIn(entry["path"], files)
                files[entry["path"]] = kind, source["name"], entry["key"]
        self.assertEqual(files["api-route-proof.seed"], ("secret", "tls-api-route-proof", "tls.key"))
        self.assertEqual(files["api-private.key"], ("secret", "tls-api-private", "tls.key"))
        self.assertEqual(files["api.key"], ("secret", "tls-api", "tls.key"))
        self.assertEqual(files["workload-readback-client.crt"], ("secret", "tls-api-workload-readback-client", "tls.crt"))
        self.assertEqual(files["maintenance-client-ca.crt"], ("configMap", "bao-certificates-trust", "operator-client.ca.crt"))
        self.assertEqual(files["postgres-client.key"], ("secret", "tls-iori-postgres-api", "tls.key"))
        self.assertNotIn("tls-iori-postgres-migrate", str(files))
        self.assertNotIn("tls-iori-oauth-mint", str(files))

    def test_public_profile_rejects_mixed_sources_and_untrusted_ca(self):
        data = self.public_profile()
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
                        "BaoMaterialTests.test_public_profile_rejects_mixed_sources_and_untrusted_ca"])
