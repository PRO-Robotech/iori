# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check the native publisher's Helm entry point with the existing Kind discovery fixture."""

import json
from pathlib import Path
import runpy
import sys
import unittest


SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
FIXTURE = runpy.run_path(str(SCRIPTS / "test-namespace-charts.py"))


class NativePublisherChartTest(FIXTURE["NamespaceChartTests"]):
    def test_native_publisher_entrypoint(self):
        docs = self.server.documents
        docs["/api/v1/namespaces/prt-zot/services/zot"] = FIXTURE["service"](
            "prt-zot", "zot", "10.96.0.50", 5000, "zot", "zot")
        docs["/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config"] = FIXTURE["publication"](
            "prt-kaname", "kaname", "iori-kind-identity-config", {"config.json": json.dumps({
                "version": 1, "apiServiceIp": "10.96.0.1", "apiEndpointIp": "172.19.0.2", "apiEndpointPort": 6443})})
        docs["/api/v1/namespaces/prt-zot/configmaps/iori-launch-publisher-config"] = FIXTURE["publication"](
            "prt-zot", "zot", "iori-launch-publisher-config", {"carrier-digest": FIXTURE["applications"].CARRIER_DIGEST})
        rendered = self.render("oci-publish", values={
            "source": {"registry": FIXTURE["REGISTRY"], "caPEM": FIXTURE["pem"]("registry")},
        })
        self.render("oci-publish", values={
            "source": {"registry": FIXTURE["REGISTRY"], "caPEM": FIXTURE["pem"]("registry")},
            "toolingImage": "fixture.test/oci-tools@sha256:" + "a" * 64,
        }, error="remove toolingImage")
        pod = rendered[("Deployment", "application-publisher")]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "application-publisher")
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertEqual(len(pod["containers"]), 1)
        self.assertNotIn("initContainers", pod)
        publisher = pod["containers"][0]
        self.assertEqual(publisher["image"], FIXTURE["IMAGE"])
        self.assertEqual(publisher["command"], ["/iori-adapter"])
        self.assertEqual(publisher["args"], ["application-publisher"])
        self.assertIs(publisher["securityContext"]["readOnlyRootFilesystem"], True)
        self.assertTrue(all(volume["readOnly"] for volume in publisher["volumeMounts"]))
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertTrue(all("emptyDir" not in spec for spec in volumes.values()))
        self.assertEqual(volumes["carrier-signer"]["secret"]["secretName"], "tls-launch-publisher")
        self.assertEqual(
            volumes["zot-identity"]["projected"]["sources"][0]["serviceAccountToken"],
            {"audience": "https://zot.prt-zot.svc.cluster.local:5000/platform-publisher",
             "expirationSeconds": 600, "path": "token"},
        )
        config = json.loads(rendered[("ConfigMap", "application-publisher-config")]["data"]["server.json"])
        self.assertEqual(config["adapterImage"], publisher["image"])
        self.assertNotIn("toolingImage", config)

    def test_iori_consumes_the_native_publisher_profile(self):
        values = self.iori_inputs()
        rendered = self.render("iori", values=values)
        self.assertIn(("StatefulSet", "iori-admin"), rendered)
        installed = self.server.documents[FIXTURE["IMPORT_CONFIG"]]["data"]
        config = json.loads(installed["server.json"])
        for change in ({"installationId": "foreign"}, {"toolingImage": "fixture.test/oci-tools@sha256:" + "a" * 64}):
            with self.subTest(change=tuple(change)):
                installed["server.json"] = json.dumps(config | change)
                self.render("iori", values=values, error="does not match the native publisher profile and carrier digest")


def load_tests(_loader, _tests, _pattern):
    return unittest.TestSuite([
        NativePublisherChartTest("test_native_publisher_entrypoint"),
        NativePublisherChartTest("test_iori_consumes_the_native_publisher_profile"),
    ])


if __name__ == "__main__":
    unittest.main()
