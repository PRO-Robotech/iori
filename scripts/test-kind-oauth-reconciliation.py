# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify the shipped OAuth publication authority against the Helm API fixture."""

from importlib.util import module_from_spec, spec_from_file_location
from hashlib import sha256
import json
from pathlib import Path
import unittest


spec = spec_from_file_location("certificate_chart_tests", Path(__file__).with_name("test-kind-certificate-publication.py"))
certificate_tests = module_from_spec(spec)
spec.loader.exec_module(certificate_tests)
fixture = certificate_tests.fixture

CONTROLLER = "openbao-platform-controller"
SUBJECT = {"kind": "ServiceAccount", "name": CONTROLLER, "namespace": "prt-openbao"}
PURPOSES = ("primary", "registration", "vault")
RECEIPTS = [f"iori-api-oauth-{purpose}-receipt" for purpose in PURPOSES]
CERTIFICATES = {
    "iori-oauth-mint": ("tls-iori-oauth-bootstrap-to-kaname-client", "kacho-bootstrap-seeder", "prt-kaname"),
    "kaname-internal": ("tls-iori-bootstrap-to-kaname-client", "kacho-api-gateway", "prt-iori"),
}


class KindOAuthReconciliationTests(certificate_tests.KindCertificatePublicationTests):
    def test_oauth_uses_existing_controller_and_a_read_only_gateway(self):
        iori = self.render("iori", values=self.iori_inputs())
        bao = self.render_openbao()
        for resources in (iori, bao):
            self.assertNotIn(("Job", "openbao-authorization-controller"), resources)
            self.assertNotIn(("ServiceAccount", "openbao-authorization-controller"), resources)

        gateway = iori["StatefulSet", "iori-gateway"]["spec"]["template"]["spec"]
        self.assertNotIn("initContainers", gateway)
        self.assertFalse(gateway["automountServiceAccountToken"])
        main, = gateway["containers"]
        self.assertEqual(main["args"], ["public-gateway"])
        self.assertCountEqual(main["volumeMounts"], [
            {"name": "gateway", "mountPath": "/var/run/iori/gateway", "readOnly": True},
            {"name": "metrics-registry", "mountPath": "/etc/iori/observations", "readOnly": True},
        ])
        self.assertCountEqual([v["name"] for v in gateway["volumes"]], ["gateway", "metrics-registry"])
        volumes = {v["name"]: v for v in gateway["volumes"]}
        self.assertEqual(volumes["metrics-registry"], {
            "name": "metrics-registry",
            "configMap": {"name": "iori-metrics-registry", "defaultMode": 0o440,
                          "items": [{"key": "registry.json", "path": "registry.json"}]},
        })
        sources = volumes["gateway"]["projected"]["sources"]
        self.assertTrue(all("serviceAccountToken" not in source for source in sources))
        self.assertCountEqual([source["configMap"] for source in sources
                               if source.get("configMap", {}).get("name") in RECEIPTS], [
            {"name": RECEIPTS[0], "items": [{"key": "client-id", "path": "primary.id"}]},
            {"name": RECEIPTS[1], "items": [{"key": "client-id", "path": "registration.id"}]},
        ])
        gateway_egress = iori["NetworkPolicy", "iori-gateway"]["spec"]["egress"]
        self.assertNotIn("ipBlock", json.dumps(gateway_egress))
        self.assertNotIn("prt-openbao", json.dumps(gateway_egress))
        self.assertNotIn("iori-gateway", json.dumps(bao["NetworkPolicy", "openbao-iori-ingress"]["spec"]["ingress"]))
        self.assertNotIn(("Role", "kacho-iori-gateway"), iori)
        self.assertNotIn(("RoleBinding", "kacho-iori-gateway"), iori)

        oauth = iori["Role", "openbao-platform-oauth"]["rules"]
        rule, = oauth
        self.assertEqual(rule["resources"], ["configmaps"])
        self.assertCountEqual(rule["resourceNames"], RECEIPTS)
        self.assertEqual(rule["verbs"], ["get", "update"])
        self.assertEqual(iori["RoleBinding", "openbao-platform-oauth"]["subjects"], [SUBJECT])
        self.assertEqual(iori["RoleBinding", "openbao-platform-authorization"]["subjects"], [SUBJECT])

        platform = bao["Deployment", CONTROLLER]["spec"]["template"]["spec"]
        agents = platform.get("initContainers", [])
        self.assertLessEqual(len(platform["containers"] + agents), 3)
        self.assertEqual(platform["serviceAccountName"], CONTROLLER)
        main, = platform["containers"]
        self.assertIn("portal-auth", {m["name"] for m in main["volumeMounts"]})
        self.assertIn("portal-enrollment", {m["name"] for m in main["volumeMounts"]})
        for agent in agents:
            self.assertTrue({"portal-auth", "portal-enrollment"}.isdisjoint(m["name"] for m in agent["volumeMounts"]))

        volumes = {v["name"]: v for v in platform["volumes"]}
        sources = volumes["portal-auth"]["projected"]["sources"]
        self.assertEqual([s["serviceAccountToken"]["audience"] for s in sources],
                         ["iori://kind/openbao-platform-authorization", "iori://kind/openbao-platform-oauth"])
        for role, (name, account, identity_namespace) in CERTIFICATES.items():
            self.assertNotIn(("Certificate", name), iori)
            certificate = bao["Certificate", name]["spec"]
            self.assertEqual(certificate["secretName"], name)
            self.assertEqual(certificate["uris"], [f"spiffe://kaname.local/ns/{identity_namespace}/sa/{account}"])
            self.assertEqual(certificate["privateKey"]["rotationPolicy"], "Always")
            self.assertEqual(bao["Issuer", f"bao-{role}"]["spec"]["vault"]["path"], f"pki-kaname-internal/sign/{role}")
            secret, = [s["secret"] for s in volumes["portal-enrollment"]["projected"]["sources"]
                       if s["secret"]["name"] == name]
            self.assertTrue(secret["optional"])
            self.assertCountEqual([item["key"] for item in secret["items"]], ["tls.crt", "tls.key"])

        kaname_peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
                       "podSelector": {"matchLabels": {"app": "kaname"}}}
        egress = bao["NetworkPolicy", CONTROLLER]["spec"]["egress"]
        self.assertIn({"to": [kaname_peer], "ports": [{"protocol": "TCP", "port": p} for p in (9091, 9097, 9098)]}, egress)

    def test_helm_preserves_a_staged_receipt_without_publishing_a_client_id(self):
        values = self.iori_inputs()
        first = self.render("iori", values=values)
        name = RECEIPTS[0]
        receipt = first["ConfigMap", name]
        meta = receipt["metadata"]
        meta.update({"uid": fixture.fixture.UID, "resourceVersion": "41"})
        annotations = meta["annotations"]
        scope = ["iori.portal-oauth.v2", "iori-mvp", "prt-iori", "iori", name, meta["uid"]]
        scope += [annotations[f"iori.pro-robotech.io/{k}"] for k in (
            "portal-enrollment-purpose", "portal-client-name", "kaname-issuer", "kaname-audience", "portal-oauth-callback")]
        binding = sha256(json.dumps(scope, separators=(",", ":")).encode()).hexdigest()
        staged = {"attempt": "1" * 32, "pending-binding": binding, "pending-resource-id": "ic-0123456789abcdefg",
                  "pending-client-id": "oic-0123456789abcdefg"}
        receipt["data"] = staged
        self.server.documents[f"/api/v1/namespaces/prt-iori/configmaps/{name}"] = receipt
        current = self.render("iori", values=values)["ConfigMap", name]
        self.assertFalse(current.get("immutable", False))
        self.assertEqual(current["data"], staged)

        receipt["data"] = staged | {"pending-binding": "0" * 64}
        self.render("iori", values=values, error=f"ConfigMap {name} has an invalid portal OAuth enrollment attempt")


if __name__ == "__main__":
    unittest.main(defaultTest=[
        "KindOAuthReconciliationTests.test_oauth_uses_existing_controller_and_a_read_only_gateway",
        "KindOAuthReconciliationTests.test_helm_preserves_a_staged_receipt_without_publishing_a_client_id",
    ])
