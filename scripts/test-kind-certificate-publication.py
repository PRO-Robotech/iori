# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check cert-manager publication RBAC on the installed namespace charts."""

from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest


spec = spec_from_file_location("namespace_chart_tests", Path(__file__).with_name("test-namespace-charts.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)

PROFILE = "bao-certificate-publication"
PUBLISHER = {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}


class KindCertificatePublicationTests(fixture.NamespaceChartTests):
    def assert_publication(self, resources, namespace):
        self.assertNotIn(("Job", "bao-certificates-verify"), resources)
        self.assertNotIn(("ServiceAccount", "bao-certificates-verify"), resources)
        authority = resources["ConfigMap", PROFILE]
        self.assertTrue(authority["immutable"])
        profile = json.loads(authority["data"]["certificates.json"])
        self.assertEqual(profile["version"], 1)
        self.assertGreater(len(profile["certificates"]), 0)
        for role, item in profile["certificates"].items():
            spec = resources["Certificate", item["name"]]["spec"]
            self.assertEqual(spec["secretName"], item["secretName"])
            self.assertEqual(spec["issuerRef"], {"name": f"bao-{role}", "kind": "Issuer", "group": "cert-manager.io"})

        rbac = resources["Role", PROFILE]
        self.assertEqual(rbac["metadata"]["namespace"], namespace)
        rules = rbac["rules"]
        certs = [r for r in rules if r["resources"] == ["certificates"]]
        requests = [r for r in rules if r["resources"] == ["certificaterequests"]]
        grant, = certs
        self.assertCountEqual(grant["resourceNames"], [p["name"] for p in profile["certificates"].values()])
        self.assertEqual({key: value for key, value in grant.items() if key != "resourceNames"},
                         {"apiGroups": ["cert-manager.io"], "resources": ["certificates"], "verbs": ["get"]})
        self.assertEqual(requests, [{"apiGroups": ["cert-manager.io"], "resources": ["certificaterequests"], "verbs": ["get"]}])
        self.assertTrue(all(r["resources"] in (["certificates"], ["certificaterequests"], ["configmaps"]) for r in rules))
        self.assertEqual(resources["RoleBinding", PROFILE]["subjects"], [PUBLISHER])

    def test_four_publications_use_the_existing_openbao_controller(self):
        iori_values = self.iori_inputs()
        iori = self.render("iori", values=iori_values)
        self.assert_publication(iori, "prt-iori")
        retired = {"iori-acl-controller-to-api-client", "iori-acl-controller-to-proxy-client",
                   "iori-postgres-vault-projection-reconcile",
                   *(f"iori-projection-{mode}-{purpose}" for mode in ("proof", "reconcile")
                     for purpose in ("metadata", "profile"))}
        certificate_map = json.loads(iori["ConfigMap", PROFILE]["data"]["certificates.json"])["certificates"]
        self.assertTrue(retired.isdisjoint(certificate_map))
        self.assertTrue(all(("Issuer", f"bao-{role}") not in iori for role in retired))
        self.assertNotIn(("ConfigMap", "iori-projection-public"), iori)
        self.assertNotIn(("Certificate", "tls-iori-acl-controller-to-postgres-client"), iori)
        kaname = self.render("kaname", values={"kaname": {"image": fixture.applications.KANAME_IMAGE}})
        self.assert_publication(kaname, "prt-kaname")
        publisher = self.render("oci-publish", values={
            "source": {"registry": fixture.IMPORT_REGISTRY, "caPEM": fixture.pem("import-only CA")}})
        self.assert_publication(publisher, "prt-oci-publish")
        openbao = self.render_openbao()
        self.assert_publication(openbao, "prt-openbao")
        openbao = self.render_openbao("iori-database", openbao={
            "ioriAdapterImage": fixture.IMAGE,
            "server": {"extraEnvironmentVars": {"IORI_CERTIFICATE_PROFILE": "iori-database", "IORI_NATIVE_JOBS": "true"}},
        })
        self.assert_publication(openbao, "prt-openbao")
        self.assertEqual(openbao["RoleBinding", "openbao-database-v2-endpoints"]["subjects"], [PUBLISHER])
        self.assertEqual(openbao["RoleBinding", "openbao-native-audit-client"]["subjects"], [PUBLISHER])
        issuer = openbao["Role", "openbao-certificate-publication-issuer-readback"]
        self.assertEqual(issuer["metadata"]["namespace"], "prt-cert-manager")
        self.assertEqual(issuer["rules"], [{"apiGroups": [""], "resources": ["serviceaccounts"],
                                          "resourceNames": ["cert-manager"], "verbs": ["get"]}])


if __name__ == "__main__":
    unittest.main(defaultTest=["KindCertificatePublicationTests.test_four_publications_use_the_existing_openbao_controller"])
