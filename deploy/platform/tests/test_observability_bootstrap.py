# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the observability installation against the shared offline Helm fixture."""

from base64 import b64decode
from copy import deepcopy
from pathlib import Path
import runpy
import sys
import unittest


SOURCE = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(SOURCE / "scripts"))
FIXTURE = runpy.run_path(str(SOURCE / "scripts/test-namespace-charts.py"))
RENDER = FIXTURE["NamespaceChartTests"]
NAMESPACE = "prt-observability"
RELEASE = "iori-observability"
BACKENDS = (
    ("VLSingle", "operator.victoriametrics.com/v1", "vlsingles"),
    ("VMSingle", "operator.victoriametrics.com/v1beta1", "vmsingles"),
)


def backend_path(api, resource):
    return f"/apis/{api}/namespaces/{NAMESPACE}/{resource}/{RELEASE}"


class ObservabilityBootstrapTests(unittest.TestCase):
    setUpClass = classmethod(RENDER.setUpClass.__func__)
    setUp = RENDER.setUp
    render = RENDER.render
    assert_trust_target_writer = RENDER.assert_trust_target_writer
    assert_rbac_binding = RENDER.assert_rbac_binding
    assert_system_webhook_certificate = RENDER.assert_system_webhook_certificate

    def test_cold_install_creates_backends_after_operator_readiness(self):
        docs = self.render("observability")
        operator = docs["Deployment", "iori-victoria-operator"]
        container, = operator["spec"]["template"]["spec"]["containers"]
        self.assertEqual(container["startupProbe"]["tcpSocket"], {"port": "webhook"})
        self.assertIn("readinessProbe", container)
        port = next(p["containerPort"] for p in container["ports"] if p["name"] == "webhook")
        service = docs["Service", "iori-victoria-operator"]
        self.assertIn({"name": "webhook", "port": port, "targetPort": "webhook"}, service["spec"]["ports"])
        self.assert_system_webhook_certificate(
            docs, NAMESPACE, "victoria-webhook", "tls-victoria-operator-webhook-server", "iori-victoria-operator-validation",
            ["iori-victoria-operator", "iori-victoria-operator.prt-observability",
             "iori-victoria-operator.prt-observability.svc", "iori-victoria-operator.prt-observability.svc.cluster.local"],
            algorithm="RSA",
        )
        config = docs["ValidatingWebhookConfiguration", "iori-victoria-operator-admission"]
        self.assertEqual(config["metadata"]["annotations"]["cert-manager.io/inject-ca-from"],
                         f"{NAMESPACE}/tls-victoria-operator-webhook-server")
        self.assertEqual(len(config["webhooks"]), 27)
        for webhook in config["webhooks"]:
            self.assertEqual(webhook["failurePolicy"], "Fail")
            client = webhook["clientConfig"]
            self.assertEqual(client["service"]["port"], port)
            self.assertEqual(b64decode(client["caBundle"]).decode(), self.pki["data"]["root.crt"])
        resources = {resource for hook in config["webhooks"] for rule in hook["rules"] for resource in rule["resources"]}
        for kind, _, resource in BACKENDS:
            self.assertIn(resource, resources)
            annotations = docs[kind, RELEASE]["metadata"]["annotations"]
            self.assertEqual(annotations["helm.sh/hook"], "post-install")
            self.assertEqual(annotations["helm.sh/hook-delete-policy"], "hook-failed")
            self.assertEqual(annotations["helm.sh/resource-policy"], "keep")
        policy = docs["NetworkPolicy", f"{RELEASE}-retained-backends"]
        self.assertEqual(policy["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
        self.assertEqual(policy["spec"]["ingress"], [])
        self.assertEqual(policy["spec"]["policyTypes"], ["Ingress"])
        self.assertEqual(policy["spec"]["podSelector"]["matchExpressions"], [
            {"key": "app.kubernetes.io/name", "operator": "In", "values": ["vlsingle", "vmsingle"]},
        ])
        for component in ("logs", "metrics"):
            selector = docs["NetworkPolicy", f"{RELEASE}-{component}"]["spec"]["podSelector"]["matchLabels"].copy()
            self.assertIn(selector.pop("app.kubernetes.io/name"), {"vlsingle", "vmsingle"})
            self.assertEqual(policy["spec"]["podSelector"]["matchLabels"], selector)

    def test_no_backend_lookup_before_crd_discovery(self):
        documents = self.server.documents
        group = "operator.victoriametrics.com"
        documents["/apis"]["groups"] = [g for g in documents["/apis"]["groups"] if g["name"] != group]
        for _, api, _ in BACKENDS:
            documents.pop(f"/apis/{api}")
        docs = self.render("observability")
        for kind, api, resource in BACKENDS:
            self.assertNotIn(backend_path(api, resource), self.server.requests)
            self.assertEqual(docs[kind, RELEASE]["metadata"]["annotations"]["helm.sh/hook"], "post-install")

    def retained(self):
        docs = self.render("observability")
        name = "iori-observation-registry"
        registry = docs["ConfigMap", name]
        # Helm and the API server supply this metadata after the cold install.
        metadata = registry["metadata"]
        metadata.update(uid=FIXTURE["fixture"].UID, resourceVersion="4")
        metadata.setdefault("labels", {})["app.kubernetes.io/managed-by"] = "Helm"
        metadata["annotations"].update({
            "meta.helm.sh/release-name": RELEASE,
            "meta.helm.sh/release-namespace": NAMESPACE,
        })
        self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/{name}"] = registry
        for kind, api, resource in BACKENDS:
            backend = docs[kind, RELEASE]
            backend["metadata"].update(uid=FIXTURE["fixture"].UID, resourceVersion="3")
            backend["status"] = {"updateStatus": "operational"}
            self.server.documents[backend_path(api, resource)] = backend

    def test_existing_helm_backends_are_reused_without_hooks(self):
        self.retained()
        kind, api, resource = BACKENDS[0]
        docs = self.render("observability")
        for retained_kind, _, _ in BACKENDS:
            self.assertNotIn((retained_kind, RELEASE), docs)
        self.assertNotIn(("ConfigMap", "iori-observation-registry"), docs)
        self.server.documents.pop(backend_path(api, resource))
        docs = self.render("observability")
        self.assertIn((kind, RELEASE), docs)
        self.assertNotIn((BACKENDS[1][0], RELEASE), docs)

    def test_existing_untrusted_or_changed_backend_fails_closed(self):
        self.retained()
        kind, api, resource = BACKENDS[0]
        path = backend_path(api, resource)
        retained = self.server.documents[path]
        for field, change in (
            ("owner", lambda b: b["metadata"]["annotations"].update({"meta.helm.sh/release-name": "foreign"})),
            ("retention", lambda b: b["metadata"]["annotations"].pop("helm.sh/resource-policy")),
            ("deletion", lambda b: b["metadata"].update(deletionTimestamp="2026-01-01T00:00:00Z")),
            ("storage", lambda b: b["spec"]["resources"]["requests"].update(storage="5Gi")),
        ):
            with self.subTest(field=field):
                backend = deepcopy(retained)
                change(backend)
                self.server.documents[path] = backend
                self.render("observability", error=f"cannot reuse retained {kind} {NAMESPACE}/{RELEASE}")


del RENDER

if __name__ == "__main__":
    unittest.main()
