# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render each opted-in release in order and check the actual receiver paths."""

from collections import Counter
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch


def load_fixture(name, filename):
    spec = spec_from_file_location(name, Path(__file__).with_name(filename))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cnpg = load_fixture("cnpg_kind_fixture", "test-cnpg-kind-audit.py")
native = load_fixture("native_db_fixture", "test-kind-native-database-render.py")
fixture = cnpg.fixture
API_SLICE = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes"
CNPG_MAPS = "/api/v1/namespaces/prt-cnpg/configmaps/"
CNPG_ACCOUNTS = "/api/v1/namespaces/prt-cnpg/serviceaccounts/"
CAPTURE = "iori-cnpg-qualification-capture"
PLATFORM = "openbao-platform-controller"
ACTOR_UID = "781e605e-29ae-4e16-bd8d-b3cadbedde83"
PROFILE_UID = "8b3ed855-d8be-4858-a989-68b56cc9c38a"
ITEM_READER_UID = "67280e3d-9ee4-4bdc-a067-d79289346a5c"


def labels(deployment):
    return deployment["spec"]["template"]["metadata"]["labels"]


def selects(selector, pod_labels):
    if selector.get("matchExpressions"):
        return False
    return all(pod_labels.get(key) == value for key, value in selector.get("matchLabels", {}).items())


def permits_pod(policy, direction, policy_namespace, peer_namespace, peer_labels, port, named_port=None):
    """Match the exact namespace and Pod selectors used by these routes."""
    peer_field = {"ingress": "from", "egress": "to"}[direction]
    ports = {port, named_port} if named_port is not None else {port}
    for rule in policy["spec"].get(direction, []):
        if not any(p.get("protocol", "TCP") == "TCP" and p.get("port") in ports for p in rule.get("ports", [])):
            continue
        for peer in rule.get(peer_field, []):
            if "ipBlock" in peer or "podSelector" not in peer:
                continue
            namespace = peer.get("namespaceSelector")
            pods = peer["podSelector"]
            if namespace is None and policy_namespace != peer_namespace:
                continue
            if namespace is not None and not selects(namespace, {"kubernetes.io/metadata.name": peer_namespace}):
                continue
            if selects(pods, peer_labels):
                return True
    return False


class KindDatabaseInstallNetworkTests(cnpg.KindCNPGChartTests):
    publish = native.KindNativeDatabaseRenderTests.publish
    install_public_openbao = native.KindNativeDatabaseRenderTests.install_openbao

    def rename_control_plane(self, name, address):
        self.install_kind_control_plane()
        self.node["metadata"]["name"] = name
        self.node["metadata"]["labels"]["kubernetes.io/hostname"] = name
        self.node["status"]["addresses"][0]["address"] = address
        mirror_name = f"kube-apiserver-{name}"
        self.mirror["metadata"]["name"] = mirror_name
        self.mirror["spec"]["nodeName"] = name
        self.mirror["status"]["hostIP"] = address
        self.server.documents.pop(cnpg.MIRROR_PATH)
        self.server.documents[f"/api/v1/namespaces/kube-system/pods/{mirror_name}"] = self.mirror
        self.server.documents[API_SLICE]["endpoints"][0]["addresses"] = [address]

    def render_stages(self, node, address, *, override_iori_node=True):
        self.rename_control_plane(node, address)
        openbao = self.render_openbao("iori-database")
        for (kind, name), doc in openbao.items():
            ns = "prt-openbao"
            if name == "openbao-certificate-publication-issuer-readback":
                self.assertIn(kind, {"Role", "RoleBinding"})
                ns = "prt-cert-manager"
            self.assertEqual(doc["metadata"].get("namespace", "prt-openbao"), ns)
        self.assertNotIn(("ConfigMap", "openbao-cnpg-writer-fence"), openbao)

        pki = fixture.install_pki(self.server.documents, self.database_inventory)
        pki["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        cnpg_docs = self.render_kind_mode()
        self.assertTrue(all(ns in {"prt-openbao", "prt-cnpg", "kube-system"} for _, ns, _ in cnpg_docs))
        authority = json.loads(cnpg_docs["ConfigMap", "prt-cnpg", "iori-cnpg-kind-audit-config"]["data"]["authority.json"])
        self.assertEqual(authority["kind"], {"node": node, "nodeUid": cnpg.NODE_UID, "address": address, "podUid": cnpg.MIRROR_UID})

        documents = self.server.documents
        documents[fixture.CNPG_NAMESPACE_PATH]["metadata"]["labels"] = {"kubernetes.io/metadata.name": "prt-cnpg"}
        for kind, path, name, uid in (
            ("ConfigMap", CNPG_MAPS, "iori-cnpg-qualification-profile", PROFILE_UID),
            ("ServiceAccount", CNPG_ACCOUNTS, CAPTURE, ACTOR_UID),
            ("ServiceAccount", CNPG_ACCOUNTS, "iori-cnpg-item-reader", ITEM_READER_UID),
        ):
            resource = deepcopy(cnpg_docs[kind, "prt-cnpg", name])
            resource["metadata"].update(uid=uid, resourceVersion="900")
            documents[path + name] = resource
        epoch_name = "iori-cnpg-native-audit-epoch"
        public_name = "iori-cnpg-qualification-public"
        clients_name = "iori-cnpg-qualification-clients"
        for name, uid in ((epoch_name, fixture.fixture.UID), (public_name, "d4262515-4053-4edb-a07f-94d60d68fba8"),
                          (clients_name, "c8f18ee7-babd-4dde-ace6-14e128425d56")):
            reservation = deepcopy(cnpg_docs["ConfigMap", "prt-cnpg", name])
            reservation["metadata"].update(uid=uid, resourceVersion="901")
            documents[CNPG_MAPS + name] = reservation

        native.KindNativeDatabaseRenderTests.install_server_ca(
            self, {(kind, name): doc for (kind, ns, name), doc in cnpg_docs.items() if ns == "prt-cnpg"}, pki)
        self.pki = pki
        with patch.object(fixture.applications, "API_BACKEND", address):
            iori_values = self.iori_inputs()
        if override_iori_node:
            iori_values["kindApplication"]["nodeName"] = node
        iori_values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True}
        openbao_public = self.install_public_openbao()
        self.render_database_qualification(iori_values, error="requires the immutable enrollment ConfigMap prt-cnpg/iori-cnpg-native-audit-epoch")

        epoch = {"version": 1, "configurationSha256": native.pin("audit-policy"), "createWebhookName": "cnpg-create.iori.pro-robotech.io",
                 "apiServer": {"origin": f"https://{address}:6443", "uid": cnpg.MIRROR_UID, "spkiSha256": native.pin("api-server")},
                 "node": {"name": node, "uid": cnpg.NODE_UID}, "namespace": {"name": "prt-cnpg", "uid": fixture.CNPG_NAMESPACE_UID,
                                                                            "installationId": "iori-mvp", "clusterId": "iori-kind"}}
        documents[CNPG_MAPS + epoch_name].update(immutable=True, data={"authority.json": json.dumps(epoch), "source.sha256": native.pin("audit-source")})
        documents[CNPG_MAPS + public_name].update(immutable=True, data={
            "approval.ed25519": openbao_public["approval.ed25519"], "audit.ed25519": native.proof_key("audit"),
            "lease.ed25519": native.proof_key("lease"), "capture.ed25519": native.proof_key("capture"),
            "reader-server.spki.sha256": native.pin("capture-reader"), "wal-client.spki.sha256": native.pin("capture-wal"),
            "target-client.spki.sha256": native.pin("capture-target"),
        })
        iori = self.render_database_qualification(iori_values)
        api = json.loads(iori["ConfigMap", "iori-api-config"]["data"]["config.json"])
        fence_profile = dict(api["cnpgKindWriterFence"])
        enrollment = fence_profile.pop("qualification")
        self.assertEqual(set(enrollment), {"kubernetes"} | ({"migration"} if enrollment.get("migration") else set()))
        profiles = [json.loads(doc["data"]["cnpg.json"]) for (kind, _), doc in iori.items()
                  if kind == "ConfigMap" and "cnpg.json" in doc.get("data", {})]
        self.assertTrue(profiles)
        for settings in profiles:
            expected = {key: val for key, val in settings["kubernetes"].items() if key not in ("caFile", "readTokenFile")}
            self.assertEqual(enrollment["kubernetes"], expected)
            self.assertEqual(enrollment.get("migration"), settings.get("migration"))
        self.assertEqual(fence_profile, {
            "apiServer": epoch["apiServer"], "controlPlaneNode": node,
            "auditEpochUid": documents[CNPG_MAPS + epoch_name]["metadata"]["uid"],
            "qualificationPublicUid": documents[CNPG_MAPS + public_name]["metadata"]["uid"],
            "qualificationClientsUid": documents[CNPG_MAPS + clients_name]["metadata"]["uid"],
            "leasePublicKey": native.proof_key("lease"),
            "auditPublicKey": native.proof_key("audit"),
            "capturePublicKey": native.proof_key("capture"), "qualifierUid": ACTOR_UID,
        })
        guards = {"openbao-consumer-cas": openbao,
                  **{"iori-cnpg-tenant-" + r: iori for r in ("certificates", "certificaterequests", "secrets")}}
        role = "iori-cnpg-tenant-tls-reader"
        rule, = iori["ClusterRole", role]["rules"]
        self.assertEqual(rule, {"apiGroups": ["admissionregistration.k8s.io"], "verbs": ["get"],
                                "resources": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"],
                                "resourceNames": list(guards)})
        self.assertEqual(iori["ClusterRoleBinding", role]["subjects"],
                         [{"kind": "ServiceAccount", "namespace": "prt-cnpg", "name": CAPTURE}])
        if directory := os.getenv("IORI_TEST_RENDERED_DB_CONFIG_DIR"):
            objects = [source[kind, name] for name, source in guards.items()
                       for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")]
            (Path(directory) / "tenant-guards.json").write_text(json.dumps(objects))
        proxy = iori["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        self.assertEqual(proxy["nodeSelector"]["kubernetes.io/hostname"], node)
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in iori.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        self.assertEqual(controller["databaseOrderAudit"]["itemReader"]["kindNode"]["name"], node)
        return openbao, cnpg_docs, iori

    def assert_database_pki(self, openbao, cnpg_docs, iori):
        # Use the actual three managed charts and the original packaged inventory
        # for the other namespaces. The tenant Issuer is ready before any order.
        script = fixture.SOURCE / "deploy/iori/tests"
        with patch.object(sys, "path", [str(script), *sys.path]):
            import test_accept_openbao_kind as profiles
        admission = deepcopy(iori["ValidatingWebhookConfiguration", "iori-controller-cnpg-create"])
        hook, = admission["webhooks"]
        hook["objectSelector"] = {}
        hook["clientConfig"]["caBundle"] = "cm9vdA=="
        objects = {
            ("namespace", "prt-cnpg"): {"metadata": {"uid": fixture.CNPG_NAMESPACE_UID}},
            ("serviceaccount", CAPTURE, "-n", "prt-cnpg"): {"metadata": {"uid": ACTOR_UID},
                                                            "automountServiceAccountToken": False},
            ("validatingwebhookconfigurations.admissionregistration.k8s.io", "iori-controller-cnpg-create"): admission,
        }
        def read(*args):
            return objects[args]

        profiles.acceptance.verify_cnpg_admission(read, "root")
        for field, value in (("failurePolicy", "Ignore"), ("namespaceSelector", {}),
                             ("matchConditions", [hook["matchConditions"][0] | {"expression": "true"}]),
                             ("clientConfig", hook["clientConfig"] | {"caBundle": "b3RoZXI="})):
            with self.subTest(hook=field), patch.dict(hook, {field: value}), self.assertRaises(profiles.acceptance.AcceptanceFailure):
                profiles.acceptance.verify_cnpg_admission(read, "root")

        verify = profiles.acceptance.verify_installed_certificates
        base = profiles.installed_profile()
        changed = {"prt-openbao", "prt-cnpg", "prt-iori"}
        items = [item for item in base if item["metadata"]["namespace"] not in changed]
        for resources in (openbao, cnpg_docs, iori):
            for (kind, *_), original in resources.items():
                if kind in ("Certificate", "Issuer"):
                    doc = deepcopy(original)
                    doc["metadata"]["generation"] = 1
                    doc["status"] = {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]}
                    items.append(doc)
        system = verify(items, database=True, native_jobs=False)
        signer = "tls-iori-cnpg-operator-fence-signer"
        fence, = [item for item in system if item["kind"] == "Certificate" and item["metadata"]["name"] == signer]
        self.assertEqual(fence["metadata"]["namespace"], "prt-iori")
        self.assertEqual(fence["spec"]["secretName"], signer)
        self.assertEqual(fence["spec"]["issuerRef"]["name"], "bao-iori-cnpg-operator-fence-signing")
        self.assertEqual(fence["spec"]["usages"], ["digital signature"])
        with patch.dict(fence["metadata"], namespace="prt-openbao"), self.assertRaises(profiles.acceptance.AcceptanceFailure):
            verify(items, database=True, native_jobs=False)
        # A withdrawal needs two independent signatures. A second key in
        # either namespace cannot stand in for the other authority.
        counts = Counter(x["metadata"]["namespace"] for x in system if x["kind"] == "Certificate")
        self.assertEqual(counts, {
            "prt-iori": 45, "prt-kaname": 10, "prt-openbao": 9, "prt-cnpg": 9,
            "prt-envoy": 4, "prt-kyverno": 2, "prt-observability": 3, "prt-oci-publish": 3, "prt-zot": 1,
        })
        identity = "tls-iori-database-reference-to-kaname-client"
        migration_iam, = [item["spec"] for item in system
                          if item["kind"] == "Certificate" and item["metadata"]["name"] == identity]
        self.assertEqual(migration_iam["secretName"], identity)
        self.assertEqual(migration_iam["issuerRef"]["name"], "bao-d5-reference-kaname")
        self.assertEqual(migration_iam["uris"], ["spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-database-reference"])
        # Compare the actual rendered names to the independent live X.509
        # verifier. It derives each role from key usage on the signed leaf.
        verifier = spec_from_file_location("verify_kind_pki", Path(__file__).with_name("verify-kind-pki.py"))
        pki = module_from_spec(verifier)
        verifier.loader.exec_module(pki)
        roles = Counter(x["metadata"]["name"].rsplit("-", 1)[-1] for x in system if x["kind"] == "Certificate")
        self.assertEqual(roles, pki.DATABASE_CERTIFICATE_ROLES)
        plan = fixture.trust_bundle_plan(self.database_inventory, cnpg_audit=True)
        self.assertEqual({name: (source, sorted(destinations))
                          for name, (source, _, destinations) in pki.openbao_bundle_plan().items()}, plan)
        referenced = {(x["metadata"]["namespace"], x["spec"]["issuerRef"]["name"])
                      for x in system if x["kind"] == "Certificate"}
        issued = {(x["metadata"]["namespace"], x["metadata"]["name"]): x["spec"]["vault"]["path"]
                  for x in system if x["kind"] == "Issuer" and "vault" in x["spec"] and
                  (x["metadata"]["namespace"], x["metadata"]["name"]) in referenced}
        self.assertEqual({address: path for address, path in issued.items() if path.startswith("pki-root/")}, {
            ("prt-cnpg", "bao-cnpg-webhook"): "pki-root/sign/cnpg-webhook",
            ("prt-observability", "bao-victoria-webhook"): "pki-root/sign/victoria-webhook",
            ("prt-kyverno", "bao-kyverno-admission"): "pki-root/sign/kyverno-admission",
            ("prt-kyverno", "bao-kyverno-cleanup"): "pki-root/sign/kyverno-cleanup",
        })
        intermediates = {path.split("/", 1)[0] for path in issued.values()} - {"pki-root"}
        self.assertNotIn("pki-application-publisher-server", intermediates)
        self.assertIn("pki-application-publisher-client", intermediates)
        self.assertNotIn("pki-projection-client", intermediates)
        self.assertEqual(len(intermediates), 19)
        for ns, signer in (("prt-iori", "iori-environment-withdrawal-permit"),
                           ("prt-kaname", "kaname-environment-withdrawal-receipt")):
            leaf, = [x for x in system if x["kind"] == "Certificate" and x["spec"].get("commonName") == signer]
            self.assertEqual(leaf["metadata"]["namespace"], ns)
            self.assertEqual(leaf["spec"]["secretName"], "tls-" + signer + "-signer")
            self.assertEqual(leaf["spec"]["usages"], ["digital signature"])
        issuer, = [x for x in system if x["metadata"]["name"] == "bao-iori-cnpg-tenant-server"]
        for wrong in (base, [item for item in items if item is not issuer], [*items, issuer]):
            with self.assertRaises(profiles.acceptance.AcceptanceFailure):
                verify(wrong, database=True)
        issuer["spec"]["vault"]["auth"]["kubernetes"]["role"] = "bao-cnpg-webhook"
        with self.assertRaises(profiles.acceptance.AcceptanceFailure):
            verify(items, database=True, native_jobs=False)

    def assert_path(self, sender_namespace, sender_pod, sender_policy, recipient_namespace, recipient_pod, recipient_policy,
                    service, service_port):
        for pod, policy in ((sender_pod, sender_policy), (recipient_pod, recipient_policy)):
            if policy is not None:
                self.assertTrue(selects(policy["spec"]["podSelector"], labels(pod)))
        self.assertTrue(all(labels(recipient_pod).get(k) == v for k, v in service["spec"]["selector"].items()))
        listener, = [p for p in service["spec"]["ports"] if p["port"] == service_port]
        target = listener["targetPort"]
        port = target
        if isinstance(target, str):
            pod = recipient_pod["spec"]["template"]["spec"]
            serving = pod["containers"] + [c for c in pod.get("initContainers", []) if c.get("restartPolicy") == "Always"]
            port, = [p["containerPort"] for c in serving for p in c.get("ports", []) if p.get("name") == target]
        if sender_policy is not None:
            self.assertTrue(permits_pod(sender_policy, "egress", sender_namespace, recipient_namespace, labels(recipient_pod), port, target),
                            f"missing egress from {sender_pod['metadata']['name']} to {service['metadata']['name']} TCP {port}")
        self.assertTrue(permits_pod(recipient_policy, "ingress", recipient_namespace, sender_namespace, labels(sender_pod), port, target),
                        f"missing ingress from {sender_pod['metadata']['name']} to {service['metadata']['name']} TCP {port}")

    def test_nondefault_kind_install_order_and_network(self):
        node, address = "audit-lab-control-plane", "172.26.0.5"
        openbao, cnpg_docs, iori = self.render_stages(node, address)
        self.assert_database_pki(openbao, cnpg_docs, iori)
        capture = cnpg_docs["Deployment", "prt-cnpg", CAPTURE]
        capture_policy = cnpg_docs["NetworkPolicy", "prt-cnpg", CAPTURE]
        platform = openbao["Deployment", PLATFORM]
        platform_policy = openbao["NetworkPolicy", PLATFORM]
        api = iori["Deployment", "iori-api"]
        api_policy = iori["NetworkPolicy", "iori-api"]
        proxy = iori["Deployment", "iori-proxy"]
        proxy_policy = iori["NetworkPolicy", "iori-proxy"]
        controller = iori["Deployment", "iori-controller"]
        controller_policy = iori["NetworkPolicy", "iori-controller"]
        acl = iori["Deployment", "iori-acl-controller"]
        acl_policy = iori["NetworkPolicy", "iori-vault-projection-reconcile"]
        self.assert_path("prt-iori", acl, acl_policy, "prt-iori", api, api_policy,
                         iori["Service", "iori-api-projection"], 11444)
        self.assertFalse(permits_pod(api_policy, "ingress", "prt-iori", "prt-iori", labels(acl), 11443, "projection"))
        for other in (controller, proxy, api):
            self.assertFalse(permits_pod(api_policy, "ingress", "prt-iori", "prt-iori", labels(other), 11444, "acl-projection"))
        for target, port in ((labels(api), 11443), (labels(proxy), 10443), (labels(proxy), 14443),
                             ({"cnpg.io/cluster": "iori-postgres", "cnpg.io/instanceRole": "primary"}, 5432)):
            self.assertFalse(permits_pod(acl_policy, "egress", "prt-iori", "prt-iori", target, port))
        for policy in (v for (kind, _), v in iori.items() if kind == "NetworkPolicy"):
            if selects(policy["spec"]["podSelector"], labels(acl)):
                for rule in policy["spec"].get("egress", []):
                    self.assertTrue(rule.get("ports"))
                    self.assertFalse({p["port"] for p in rule["ports"]} & {5432, 10443, 11443, 14443})
        capture_service = cnpg_docs["Service", "prt-cnpg", CAPTURE]
        self.assert_path("prt-iori", controller, controller_policy, "prt-cnpg", capture, capture_policy, capture_service, 18447)
        self.assertFalse(permits_pod(proxy_policy, "egress", "prt-iori", "prt-cnpg", labels(capture), 18447))
        self.assert_path("prt-iori", proxy, proxy_policy, "prt-iori", api, api_policy, iori["Service", "iori-api-projection"], 11443)
        self.assertFalse(permits_pod(capture_policy, "egress", "prt-cnpg", "prt-openbao", labels(platform), 20447))
        self.assertFalse(permits_pod(platform_policy, "ingress", "prt-openbao", "prt-cnpg", labels(capture), 20447))
        self.assert_path("prt-cnpg", capture, capture_policy, "prt-iori", api, api_policy, iori["Service", "iori-api-projection"], 11443)
        self.assert_path("prt-iori", controller, iori["NetworkPolicy", "iori-controller"],
                         "prt-iori", api, api_policy, iori["Service", "iori-api-projection"], 11443)
        self.assert_path("prt-cnpg", capture, capture_policy, "prt-iori", proxy, proxy_policy, iori["Service", "iori-wal-owner"], 443)
        wal = iori["Service", "iori-wal-owner"]
        self.assertTrue(wal["spec"]["publishNotReadyAddresses"])
        self.assert_path("prt-iori", controller, controller_policy, "prt-iori", proxy, proxy_policy, wal, 443)
        directory = iori["Service", "iori-controller-native-create"]
        # The API render enforces ingress and does not isolate its egress.
        self.assertFalse(any(kind == "NetworkPolicy" and doc["metadata"].get("namespace", "prt-iori") == "prt-iori"
                             and "Egress" in doc["spec"].get("policyTypes", []) and selects(doc["spec"]["podSelector"], labels(api))
                             for (kind, _), doc in iori.items()))
        for sender, policy in ((proxy, proxy_policy), (api, None)):
            self.assert_path("prt-iori", sender, policy, "prt-iori", controller, controller_policy, directory, 20443)
        self.assertFalse(permits_pod(platform_policy, "egress", "prt-openbao", "prt-iori", labels(controller), 20443))
        self.assertFalse(permits_pod(controller_policy, "ingress", "prt-iori", "prt-openbao", labels(platform), 20443))
        self.assert_path("prt-openbao", platform, platform_policy, "prt-iori", api, api_policy,
                         iori["Service", "iori-api-projection"], 11443)
        self.assert_path("prt-iori", controller, controller_policy, "prt-iori", proxy, proxy_policy,
                         iori["Service", "iori-vault-workload-route"], 19443)
        self.assertFalse(permits_pod(platform_policy, "ingress", "prt-openbao", "prt-iori", labels(controller), 20447))
        openbao_server = openbao["StatefulSet", "openbao"]
        openbao_service = openbao["Service", "openbao"]
        native_audit_policy = openbao["NetworkPolicy", "openbao-native-audit"]
        self.assert_path("prt-iori", controller, controller_policy, "prt-openbao", openbao_server, native_audit_policy,
                         openbao["Service", "openbao-native-audit"], 22443)
        self.assertNotIn(("Service", PLATFORM), openbao)
        self.assertFalse(permits_pod(controller_policy, "egress", "prt-iori", "prt-openbao", labels(platform), 21443))
        self.assertFalse(permits_pod(platform_policy, "ingress", "prt-openbao", "prt-iori", labels(controller), 21443))
        self.assertFalse([name for kind, name in iori if name.startswith("iori-d5-lease-key-initializer")])
        self.assertEqual(iori["RoleBinding", "openbao-platform-d5-lease-key"]["subjects"], [
            {"kind": "ServiceAccount", "name": PLATFORM, "namespace": "prt-openbao"}])
        lease = "iori-openbao-binding-lease"
        sender = iori["Deployment", lease]
        self.assert_path("prt-iori", sender, iori["NetworkPolicy", lease], "prt-openbao", openbao_server,
                         native_audit_policy, openbao_service, 8200)
        self.assertFalse(permits_pod(native_audit_policy, "ingress", "prt-openbao", "prt-iori", labels(sender), 22443))
        self.assertFalse(permits_pod(native_audit_policy, "ingress", "prt-openbao", "other", labels(sender), 8200))
        cert_manager_labels = {"app.kubernetes.io/name": "cert-manager", "app.kubernetes.io/instance": "cert-manager"}
        self.assertTrue(permits_pod(openbao["NetworkPolicy", "openbao-iori-ingress"], "ingress", "prt-openbao",
                                    "prt-cert-manager", cert_manager_labels, 8200))

        discovery = "iori-cnpg-metrics-discovery"
        self.assertEqual(cnpg_docs["Role", "prt-cnpg", discovery]["rules"], [
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]}])
        self.assertEqual(cnpg_docs["RoleBinding", "prt-cnpg", discovery]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-observability-vmagent", "namespace": "prt-observability"}])
        instances = cnpg_docs["NetworkPolicy", "prt-cnpg", "iori-cnpg-instances"]
        sql = cnpg_docs["NetworkPolicy", "prt-cnpg", "iori-cnpg-verify-primary"]
        operator = cnpg_docs["Deployment", "prt-cnpg", "cnpg"]
        primary = {"cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}
        replica = primary | {"cnpg.io/instanceRole": "replica"}
        for policy in (instances, sql):
            self.assertEqual(policy["spec"]["policyTypes"], ["Ingress"])
            self.assertTrue(selects(policy["spec"]["podSelector"], primary))
        self.assertTrue(selects(instances["spec"]["podSelector"], replica))
        self.assertFalse(selects(sql["spec"]["podSelector"], replica))
        self.assertTrue(permits_pod(instances, "ingress", "prt-cnpg", "prt-cnpg", labels(operator), 8000))
        self.assertFalse(permits_pod(instances, "ingress", "prt-cnpg", "prt-cnpg", labels(operator), 5432))
        self.assertTrue(permits_pod(sql, "ingress", "prt-cnpg", "prt-iori", labels(controller), 5432))
        self.assertTrue(permits_pod(controller_policy, "egress", "prt-iori", "prt-cnpg", primary, 5432))
        for ns, pod in (("other", labels(controller)), ("prt-iori", labels(proxy)), ("prt-cnpg", labels(capture))):
            self.assertFalse(permits_pod(sql, "ingress", "prt-cnpg", ns, pod, 5432))
        for ns, pod in (("other", primary), ("prt-cnpg", replica), ("prt-cnpg", labels(operator))):
            self.assertFalse(permits_pod(controller_policy, "egress", "prt-iori", ns, pod, 5432))

        postgres_labels = {"cnpg.io/cluster": "iori-postgres"}
        for policy, namespace in ((capture_policy, "prt-cnpg"), (proxy_policy, "prt-iori"), (controller_policy, "prt-iori")):
            self.assertTrue(permits_pod(policy, "egress", namespace, "prt-iori", postgres_labels, 5432))
        self.assertEqual(iori["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"], [])
        client_admission = iori["ValidatingAdmissionPolicy", "iori-kind-database-clients"]["spec"]["validations"]
        self.assertTrue(any('"kubernetes.io/metadata.name":"prt-cnpg"' in check["expression"] and CAPTURE in check["expression"]
                            for check in client_admission))
        client_config = json.loads(iori["ConfigMap", "iori-postgres-clients"]["data"]["config.json"])
        self.assertTrue(client_config["qualificationCapture"])
        # NetworkPolicy ingress is additive. Even a different policy allowing
        # a single client makes the initial WAL inventory invalid.
        for role in ("primary", "replica"):
            member = postgres_labels | {"cnpg.io/podRole": "instance", "cnpg.io/instanceRole": role}
            opening = {name for (kind, name), policy in iori.items()
                       if kind == "NetworkPolicy" and policy["spec"].get("ingress")
                       and "Ingress" in policy["spec"].get("policyTypes", ["Ingress"])
                       and selects(policy["spec"]["podSelector"], member)}
            self.assertEqual(opening, {"iori-wal-genesis-fence"})
        signer = {"app.kubernetes.io/name": lease, "app.kubernetes.io/instance": "iori"}
        self.assertTrue(selects({"matchLabels": signer}, labels(iori["Deployment", lease])))
        self.assertFalse(permits_pod(iori["NetworkPolicy", "iori-wal-genesis-fence"], "ingress",
                                    "prt-iori", "prt-iori", signer, 5432))
        fence = iori["NetworkPolicy", "iori-wal-genesis-fence"]
        reader = {"app.kubernetes.io/name": "vmagent", "app.kubernetes.io/instance": "iori-observability",
                  "app.kubernetes.io/part-of": "iori-observability", "app.kubernetes.io/component": "monitoring",
                  "managed-by": "vm-operator"}
        self.assertTrue(permits_pod(instances, "ingress", "prt-cnpg", "prt-observability", reader, 9187))
        for ns, pod, port in (("prt-observability", reader, 5432), ("prt-observability", reader, 8000),
                              ("prt-cnpg", reader, 9187), ("prt-observability", {}, 9187)):
            for guarded in (instances, sql):
                self.assertFalse(permits_pod(guarded, "ingress", "prt-cnpg", ns, pod, port))
        self.assertTrue(permits_pod(fence, "ingress", "prt-iori", "prt-observability", reader, 9187))
        for ns, peer, port in (("prt-observability", reader, 5432), ("prt-observability", reader, 8000),
                               ("prt-iori", reader, 9187), ("prt-observability", {}, 9187)):
            self.assertFalse(permits_pod(fence, "ingress", "prt-iori", ns, peer, port))
        self.assertTrue(permits_pod(fence, "ingress", "prt-iori", "prt-iori", labels(controller), 5432))
        self.assertFalse(permits_pod(fence, "ingress", "prt-iori", "prt-iori", labels(iori["Deployment", "iori-proxy"]), 5432))
        self.assertFalse(permits_pod(fence, "ingress", "prt-iori", "prt-iori", labels(iori["Deployment", "iori-api"]), 5432))
        self.assertEqual(client_config["clients"][-1], signer)
        self.assertEqual(client_config["clients"].count(signer), 1)
        self.assertTrue(any(json.dumps(signer, sort_keys=True, separators=(",", ":")) in check["expression"]
                            for check in client_admission))
        self.assertTrue(permits_pod(iori["NetworkPolicy", lease], "egress", "prt-iori", "prt-iori", postgres_labels, 5432))

        for policy in (capture_policy, platform_policy, proxy_policy, controller_policy):
            self.assertTrue(any({"ipBlock": {"cidr": f"{address}/32"}} in rule.get("to", []) and
                                {"port": 6443, "protocol": "TCP"} in rule.get("ports", []) for rule in policy["spec"]["egress"]))
            self.assertTrue(any({"port": 53, "protocol": "UDP"} in rule.get("ports", []) and
                                {"port": 53, "protocol": "TCP"} in rule.get("ports", []) for rule in policy["spec"]["egress"]))
        self.assertEqual(iori["Role", "iori-managed-cnpg-qualification-reader-writer"]["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts"], "resourceNames": ["iori-controller"], "verbs": ["get"]},
        ])
        self.assertIn({"kind": "ServiceAccount", "name": CAPTURE, "namespace": "prt-cnpg"},
                      iori["RoleBinding", "iori-managed-cnpg-qualification-reader-writer"]["subjects"])

    def test_default_kind_install_uses_live_node_and_endpoint(self):
        openbao, cnpg_docs, iori = self.render_stages(cnpg.NODE, cnpg.ADDRESS, override_iori_node=False)
        capture = cnpg_docs["Deployment", "prt-cnpg", CAPTURE]
        policy = cnpg_docs["NetworkPolicy", "prt-cnpg", CAPTURE]
        self.assert_path("prt-cnpg", capture, policy, "prt-iori", iori["Deployment", "iori-api"],
                         iori["NetworkPolicy", "iori-api"], iori["Service", "iori-api-projection"], 11443)
        for peer in ("iori-controller", "iori-proxy"):
            self.assert_path("prt-iori", iori["Deployment", peer], iori["NetworkPolicy", peer],
                             "prt-iori", iori["Deployment", "iori-api"], iori["NetworkPolicy", "iori-api"],
                             iori["Service", "iori-api-projection"], 11443)
        self.assertFalse(permits_pod(policy, "egress", "prt-cnpg", "prt-openbao", labels(openbao["Deployment", PLATFORM]), 20447))
        self.assertFalse(permits_pod(openbao["NetworkPolicy", PLATFORM], "ingress", "prt-openbao", "prt-cnpg", labels(capture), 20447))


if __name__ == "__main__":
    unittest.main(defaultTest=["KindDatabaseInstallNetworkTests.test_nondefault_kind_install_order_and_network",
                               "KindDatabaseInstallNetworkTests.test_default_kind_install_uses_live_node_and_endpoint"])
