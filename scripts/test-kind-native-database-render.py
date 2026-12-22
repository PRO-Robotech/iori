# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the opt-in Kind database order against the installed public authorities."""

import base64
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import subprocess
from tempfile import NamedTemporaryFile
import unittest
from urllib.parse import parse_qs, urlsplit


spec = spec_from_file_location("audit_chart_tests", Path(__file__).with_name("test-cnpg-kind-audit.py"))
audit = module_from_spec(spec)
spec.loader.exec_module(audit)
fixture = audit.fixture
CENTRAL_PROJECTION_PIN = "target-server.spki.sha256"
CENTRAL_PROJECTION_PIN_MOUNT = "/var/run/iori/cnpg-projection-pin"
CENTRAL_PROJECTION_PIN_FILE = f"{CENTRAL_PROJECTION_PIN_MOUNT}/{CENTRAL_PROJECTION_PIN}"


def pin(purpose):
    return sha256(purpose.encode()).hexdigest()


def proof_key(purpose):
    return base64.urlsafe_b64encode(sha256(purpose.encode()).digest()).decode().rstrip("=")


class KindNativeDatabaseRenderTests(audit.KindCNPGChartTests):
    def publish(self, namespace, release, name, data):
        record = fixture.publication(namespace, release, name, data)
        self.server.documents[f"/api/v1/namespaces/{namespace}/configmaps/{name}"] = record
        return record

    def install_cnpg(self):
        self.install_kind_control_plane()
        public = fixture.install_pki(self.server.documents, self.database_inventory)
        public["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        cnpg = {(kind, name): doc for (kind, ns, name), doc in self.render_kind_mode().items()
                if ns == "prt-cnpg"}
        documents = self.server.documents
        self.install_server_ca(cnpg, public)
        documents[fixture.CNPG_NAMESPACE_PATH]["metadata"]["labels"] = {"kubernetes.io/metadata.name": "prt-cnpg"}
        base = "/api/v1/namespaces/prt-cnpg/"
        actor = "iori-cnpg-qualification-capture"
        profile = "iori-cnpg-qualification-profile"
        actor_uid = "781e605e-29ae-4e16-bd8d-b3cadbedde83"
        profile_uid = "8b3ed855-d8be-4858-a989-68b56cc9c38a"
        clients_name = "iori-cnpg-qualification-clients"
        clients_uid = "c8f18ee7-babd-4dde-ace6-14e128425d56"
        for kind, resource, name, uid in (("ServiceAccount", "serviceaccounts", actor, actor_uid),
                                            ("ConfigMap", "configmaps", profile, profile_uid),
                                            ("ConfigMap", "configmaps", clients_name, clients_uid)):
            installed = deepcopy(cnpg[kind, name])
            installed["metadata"].update(uid=uid, resourceVersion="900")
            documents[base + resource + "/" + name] = installed
        self.assertEqual(cnpg["Role", "iori-cnpg-item-reader"]["rules"], [
            {"apiGroups": ["postgresql.cnpg.io"], "resources": ["clusters", "databases", "databaseroles"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]},
        ])
        item_reader = deepcopy(documents[base + "serviceaccounts/" + actor])
        item_reader["metadata"].update(name="iori-cnpg-item-reader", uid="67280e3d-9ee4-4bdc-a067-d79289346a5c")
        documents[base + "serviceaccounts/iori-cnpg-item-reader"] = item_reader
        node = {"name": "iori-rollout-control-plane", "uid": "6e10d381-be99-4300-9e7b-2bd7acda5232"}
        api = {"origin": f"https://{fixture.applications.API_BACKEND}:6443", "uid": "9357e202-59a3-4fbc-be29-c1fa293cbea9",
               "spkiSha256": pin("kube-api")}
        epoch = {"version": 1, "apiServer": api, "createWebhookName": "cnpg-create.iori.pro-robotech.io",
                 "configurationSha256": pin("cnpg-native-audit"), "node": node,
                 "namespace": {"name": "prt-cnpg", "uid": fixture.CNPG_NAMESPACE_UID, "installationId": "iori-mvp", "clusterId": "iori-kind"}}
        authority = self.publish("prt-cnpg", "cnpg", "iori-cnpg-native-audit-epoch", {"authority.json": json.dumps(epoch)})
        verification = {"capture.ed25519": proof_key("capture"), "approval.ed25519": proof_key("approval"),
                        "reader-server.spki.sha256": pin("capture-server"),
                        "audit.ed25519": proof_key("control-plane-audit"), "lease.ed25519": proof_key("writer-guard-lease"),
                        "wal-client.spki.sha256": pin("capture-wal"), "target-client.spki.sha256": pin("capture-target")}
        pins = self.publish("prt-cnpg", "cnpg", "iori-cnpg-qualification-public", verification)
        pins["metadata"]["uid"] = "d4262515-4053-4edb-a07f-94d60d68fba8"
        return authority, verification, actor_uid, profile_uid, cnpg["ConfigMap", "iori-cnpg-qualification-sql"]["data"]

    def install_server_ca(self, cnpg, public):
        documents = self.server.documents
        operator = deepcopy(cnpg["ServiceAccount", "cnpg"])
        operator["metadata"].update(uid="d6350823-2e73-49cc-a82b-f2dc2bac5026", namespace="prt-cnpg", resourceVersion="123",
                                    annotations={"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"})
        documents["/api/v1/namespaces/prt-cnpg/serviceaccounts/cnpg"] = operator
        name = "bao-iori-cnpg-tenant-server"
        signer = deepcopy(cnpg["Issuer", name])
        signer["metadata"].update(uid="2a83e409-b66c-4928-8e9e-eb88b2c03f16", resourceVersion="112", generation=1,
                                  annotations={"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"})
        signer["status"] = {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]}
        self.signer = signer
        documents["/apis/cert-manager.io/v1/namespaces/prt-cnpg/issuers/" + name] = signer
        self.assertIn(name, cnpg["Role", "bao-certificates-tokenrequest"]["rules"][0]["resourceNames"])
        self.assertFalse(any(kind == "Certificate" and doc["spec"]["issuerRef"]["name"] == name
                             for (kind, _), doc in cnpg.items()))
        self.assertEqual(cnpg["Role", "openbao-consumer-cas"]["rules"], [{
            "apiGroups": [""], "resources": ["secrets"], "resourceNames": ["iori-cnpg-server-ca"],
            "verbs": ["get", "patch", "create"]}])
        self.assertEqual(cnpg["RoleBinding", "openbao-consumer-cas"]["subjects"], [
            {"kind": "ServiceAccount", "name": "openbao-platform-controller", "namespace": "prt-openbao"}])
        root = public["data"]["root.crt"]
        self.ca = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": True,
                   "metadata": {"name": "iori-cnpg-server-ca", "namespace": "prt-cnpg", "resourceVersion": "113",
                                "labels": {"app.kubernetes.io/managed-by": "openbao-platform-controller"},
                                "uid": "f488617a-1bdf-4d5f-abdc-c719cd650e61"},
                   "data": {"ca.crt": base64.b64encode(root.encode()).decode()}}
        documents["/api/v1/namespaces/prt-cnpg/secrets/iori-cnpg-server-ca"] = self.ca
        self.server_ca = {"secretName": "iori-cnpg-server-ca", "secretUid": self.ca["metadata"]["uid"],
                          "issuerName": name, "issuerUid": signer["metadata"]["uid"],
                          "rootDerSha256": "sha256:" + sha256(base64.b64decode("".join(root.splitlines()[1:-1]))).hexdigest()}
        for ns, writer, uid, field in (
            ("prt-cert-manager", "cert-manager", fixture.applications.CERT_MANAGER_UID, "tlsSecretWriter"),
            ("prt-openbao", "openbao-platform-controller", "75499171-a099-4d3a-be59-62f5a8bf305f", "caSecretWriter"),
        ):
            documents[f"/api/v1/namespaces/{ns}/serviceaccounts/{writer}"] = {
                "apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": writer, "namespace": ns, "uid": uid, "resourceVersion": "114"}}
            self.server_ca[field] = {"username": f"system:serviceaccount:{ns}:{writer}", "uid": uid}

    def install_openbao(self):
        endpoints = {f"{role}.spki.sha256": pin(role) for role in (
            "openbao-server", "openbao-platform-database-client", "openbao-platform-database-server", "openbao-native-audit-server",
        )}
        self.publish("prt-openbao", "openbao", "openbao-database-v2-endpoints", endpoints)
        public = {f"{role}.ed25519": proof_key(role) for role in (
            "issuance", "grant", "enrollment-lease", "permit", "outcome", "resources", "publication", "admission", "approval", "close",
        )}
        self.publish("prt-openbao", "openbao", "openbao-database-v2-public", {
            **public, "auditEpoch": "2b304cd8-53f6-46c2-97c5-d03e711151b7", "auditEpochHmac": "hmac-sha256:" + pin("openbao-epoch"),
        })
        return public

    def test_cnpg_writer_fence_runs_on_the_existing_api_projection(self):
        values = self.iori_inputs()
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True}
        epoch, _, qualifier_uid, *_ = self.install_cnpg()
        self.install_openbao()
        inactive = self.render_database_qualification(values)
        values["databaseOrder"]["kindWriterFence"] = True
        active = self.render_database_qualification(values)
        self.assertEqual({key for key in active if key[0] in ("Deployment", "Job", "Pod", "Service")},
                         {key for key in inactive if key[0] in ("Deployment", "Job", "Pod", "Service")})
        deployment = active["Deployment", "iori-api"]["spec"]
        self.assertEqual(deployment["replicas"], 2)
        pod = deployment["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-api")
        reader = "iori-managed-cnpg-qualification-reader"
        for kind, name in (("RoleBinding", reader), ("RoleBinding", reader + "-writer"),
                           ("ClusterRoleBinding", reader), ("RoleBinding", reader + "-tls")):
            writers = {("prt-iori", "iori-controller"), ("prt-cnpg", "iori-cnpg-qualification-capture")}
            if not name.endswith("-tls"):
                writers.add(("prt-iori", "iori-api"))
            subjects = active[kind, name]["subjects"]
            self.assertEqual({(s["namespace"], s["name"]) for s in subjects}, writers)
            self.assertTrue(all(s["kind"] == "ServiceAccount" for s in subjects))
        api, control = pod["containers"]
        self.assertEqual(api["name"], "iori-api")
        self.assertEqual(control["name"], "iori-infrastructure-controller")
        self.assertEqual(control["volumeMounts"], [
            {"name": "infrastructure-control", "mountPath": "/run/iori/control", "readOnly": True},
            {"name": "infrastructure-control-input", "mountPath": "/var/run/iori/control-input", "readOnly": True},
            {"name": "vault-projection-proof", "mountPath": "/run/iori/vault-projection-proof", "readOnly": True},
            {"name": "openbao-readback", "mountPath": "/run/iori/openbao-readback", "readOnly": True},
            {"name": "cnpg-writer-fence", "mountPath": "/var/run/iori/cnpg-writer-fence", "readOnly": True},
        ])
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertIn({"name": "infrastructure-control", "mountPath": "/run/iori/control"}, api["volumeMounts"])
        for container in pod["initContainers"] + [api]:
            mount_names = {m["name"] for m in container["volumeMounts"]}
            self.assertTrue({"cnpg-writer-fence", "observations", "infrastructure-control-input",
                             "vault-projection-proof", "openbao-readback"}.isdisjoint(mount_names))
            self.assertEqual("openbao-identity" in mount_names, container["name"] == "openbao-agent")
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertNotIn("observations", volumes)
        self.assertEqual({name for name, volume in volumes.items()
                          if any("serviceAccountToken" in s for s in volume.get("projected", {}).get("sources", []))},
                         {"cnpg-writer-fence", "infrastructure-control-input", "openbao-identity", "vault-projection-proof"})
        proof_sources = volumes["vault-projection-proof"]["projected"]["sources"]
        self.assertCountEqual([source["serviceAccountToken"] for source in proof_sources if "serviceAccountToken" in source], [
            {"audience": f"vault://prt-iori/iori-projection-proof-{purpose}", "expirationSeconds": 600, "path": f"{purpose}.jwt"}
            for purpose in ("metadata", "profile")
        ])
        self.assertEqual(volumes["cnpg-writer-fence"]["projected"]["sources"], [
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "kube-ca.crt"}]}},
            {"configMap": {"name": "trust-native-admission-server", "items": [{"key": "ca.crt", "path": "webhook-ca.crt"}]}},
            {"configMap": {"name": "iori-certificates-public", "items": [
                {"key": "iori-cnpg-operator-fence-signing.ed25519", "path": "operator-fence.ed25519"}]}},
            {"secret": {"name": "tls-iori-cnpg-operator-fence-signer",
                        "items": [{"key": "tls.key", "path": "operator-fence.key"}]}},
            {"serviceAccountToken": {"expirationSeconds": 600, "path": "token"}},
        ])
        self.assertIn("apiServer", json.loads(epoch["data"]["authority.json"]))
        config = json.loads(active["ConfigMap", "iori-api-config"]["data"]["config.json"])
        listener = config["vaultProjectionAuthority"]["listen"]
        self.assertEqual(listener["address"], ":11443")
        acl_federation = config["vaultProjectionAuthority"]["aclFederation"]
        self.assertEqual(acl_federation["audience"], "https://iori-api-projection.prt-iori.svc.cluster.local:11444")
        self.assertEqual(acl_federation["serviceAccountId"], "svad3c477f1b3ffbb975")
        self.assertEqual(config["vaultProjectionAuthority"]["nativeWorkloads"]["callerUri"],
                         "spiffe://iori-kind.local/ns/prt-iori/sa/iori-vault-projection-reconcile")
        service = active["Service", "iori-api-projection"]["spec"]
        self.assertEqual(service["ports"], [
            {"name": "projection", "port": 11443, "targetPort": "projection", "protocol": "TCP"},
            {"name": "acl-projection", "port": 11444, "targetPort": "acl-projection", "protocol": "TCP"},
        ])
        acl_labels = active["Deployment", "iori-acl-controller"]["spec"]["selector"]["matchLabels"]
        acl_peer = {"podSelector": {"matchLabels": acl_labels}}
        ingress = active["NetworkPolicy", "iori-api"]["spec"]["ingress"]
        self.assertEqual([rule["ports"] for rule in ingress if acl_peer in rule["from"]], [
            [{"port": 11444, "protocol": "TCP"}],
        ])
        self.assertEqual([rule["from"] for rule in ingress if {"port": 11444, "protocol": "TCP"} in rule["ports"]], [[acl_peer]])
        acl_egress = active["NetworkPolicy", "iori-vault-projection-reconcile"]["spec"]["egress"]
        self.assertTrue({5432, 10443, 11443, 14443}.isdisjoint(
            port["port"] for rule in acl_egress for port in rule["ports"]
        ))
        postgres = active["Cluster", "iori-postgres"]["spec"]["postgresql"]
        self.assertEqual([rule for rule in postgres["pg_hba"] if "iori_vault_projection_reconcile" in rule], [
            "hostssl iori iori_vault_projection_reconcile ${podselector:iori-api} cert map=iori_projection_api",
        ])
        self.assertIn("iori_projection_api iori_api iori_vault_projection_reconcile", postgres["pg_ident"])
        server_cert = Path(listener["certificateFile"]).name
        server_tls, = [s["secret"]["name"] for s in volumes["material"]["projected"]["sources"]
                       if {"key": "tls.crt", "path": server_cert} in s.get("secret", {}).get("items", [])]
        self.assertEqual(volumes["infrastructure-control-input"]["projected"], {
            "defaultMode": 0o440,
            "sources": [
                {"configMap": {"name": "iori-api-config", "items": [{"key": "config.json", "path": "config.json"}]}},
                {"secret": {"name": server_tls, "items": [{"key": "tls.crt", "path": "server.crt"}]}},
                {"configMap": {"name": "trust-d5-binding-client", "items": [{"key": "ca.crt", "path": "openbao-data-client-ca.crt"}]}},
                {"configMap": {"name": "trust-openbao-root", "items": [{"key": "ca.crt", "path": "openbao-root.crt"}]}},
                {"configMap": {"name": "trust-openbao-server", "items": [{"key": "ca.crt", "path": "openbao-serving-ca.crt"}]}},
                {"serviceAccountToken": {"audience": "iori://kind/iori-database-data-probe", "path": "data-probe-token",
                                         "expirationSeconds": 600}},
                {"serviceAccountToken": {"audience": "iori://kind/iori-database-binding-probe", "path": "binding-probe-token",
                                         "expirationSeconds": 600}},
                {"configMap": {"name": "iori-d5-lease-key", "items": [{"key": "ed25519", "path": "lease-public.ed25519"}]}},
            ],
        })
        body = json.loads(epoch["data"]["authority.json"])
        self.assertNotIn("cnpgKindWriterFence", json.loads(inactive["ConfigMap", "iori-api-config"]["data"]["config.json"]))
        fence_profile = dict(config["cnpgKindWriterFence"])
        enrollment = fence_profile.pop("qualification")
        self.assertEqual(set(enrollment), {"kubernetes"} | ({"migration"} if enrollment.get("migration") else set()))
        profiles = [json.loads(doc["data"]["cnpg.json"]) for (kind, _), doc in active.items()
                  if kind == "ConfigMap" and "cnpg.json" in doc.get("data", {})]
        self.assertTrue(profiles)
        for settings in profiles:
            expected = {key: val for key, val in settings["kubernetes"].items() if key not in ("caFile", "readTokenFile")}
            self.assertEqual(enrollment["kubernetes"], expected)
            self.assertEqual(enrollment.get("migration"), settings.get("migration"))
        self.assertEqual(fence_profile, {
            "apiServer": body["apiServer"], "controlPlaneNode": body["node"]["name"],
            "auditEpochUid": epoch["metadata"]["uid"], "qualificationPublicUid": "d4262515-4053-4edb-a07f-94d60d68fba8",
            "qualificationClientsUid": "c8f18ee7-babd-4dde-ace6-14e128425d56",
            "leasePublicKey": proof_key("writer-guard-lease"),
            "auditPublicKey": proof_key("control-plane-audit"),
            "capturePublicKey": proof_key("capture"), "qualifierUid": qualifier_uid,
        })
        guard = json.loads(active["ConfigMap", "iori-cnpg-writer-guard"]["data"]["guard.json"])
        self.assertEqual(guard["version"], 3)
        self.assertEqual(guard["kind"]["clientPinsUid"], config["cnpgKindWriterFence"]["qualificationClientsUid"])
        self.assertEqual(guard["kind"]["reader"]["origin"], "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
        self.assertEqual(guard["kind"]["reader"]["peerUri"], "spiffe://iori-kind.local/owners/iori-api")
        self.assertNotIn("peerSpkiSha256", guard["kind"])
        self.assertEqual(active["Role", "iori-cnpg-writer-guard-public"]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["iori-cnpg-qualification-clients"], "verbs": ["get"]},
        ])
        self.assertEqual(active["RoleBinding", "iori-cnpg-writer-guard-public"]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"},
        ])
        fence = "iori-cnpg-writer-fence"
        self.assertEqual(active["ClusterRoleBinding", fence]["subjects"],
                         [{"kind": "ServiceAccount", "name": "iori-api", "namespace": "prt-iori"}])
        self.assertEqual([rule for rule in active["Role", fence]["rules"] if "patch" in rule["verbs"]], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [fence + "-canary"], "verbs": ["get", "patch"]},
        ])
        certificate = active["Certificate", "tls-iori-cnpg-operator-fence-signer"]["spec"]
        self.assertEqual(certificate["privateKey"], {"algorithm": "Ed25519", "encoding": "PKCS8", "rotationPolicy": "Never"})
        self.assertEqual(certificate["issuerRef"]["name"], "bao-iori-cnpg-operator-fence-signing")

    def assert_cnpg_ingress_ownership(self, rendered, *, migration=False):
        name = "iori-cnpg-workload-ingress"
        namespace = "prt-cnpg"
        controller = {"kind": "ServiceAccount", "name": "iori-controller", "namespace": "prt-iori"}
        self.assertEqual(rendered["Role", name]["metadata"], {"name": name, "namespace": namespace})
        self.assertEqual(rendered["Role", name]["rules"], [
            {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"],
             "verbs": ["get", "list", "create", "update", "delete"]},
        ])
        binding = rendered["RoleBinding", name]
        self.assertEqual(binding["metadata"], {"name": name, "namespace": namespace})
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name})
        self.assertEqual(binding["subjects"], [controller])
        self.assertEqual(rendered["ClusterRole", name]["rules"], [
            {"apiGroups": ["admissionregistration.k8s.io"],
             "resources": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"],
             "resourceNames": [name], "verbs": ["get"]},
        ])
        binding = rendered["ClusterRoleBinding", name]
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name})
        self.assertEqual(binding["subjects"], [controller])

        policy = rendered["ValidatingAdmissionPolicy", name]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertEqual(rendered["ValidatingAdmissionPolicyBinding", name]["spec"],
                         {"policyName": name, "validationActions": ["Deny"]})
        writer = "request.userInfo.username == 'system:serviceaccount:prt-iori:iori-controller'"
        family = "(workload|migration)" if migration else "workload"
        self.assertEqual(policy["matchConditions"], [{
            "name": "controller-or-reserved-policy",
            "expression": f"request.namespace == '{namespace}' && ({writer} || "
                          "(request.operation == 'DELETE' ? oldObject.metadata.name : object.metadata.name)"
                          f".matches('^iori-cnpg-{family}-[0-9a-f]{{40}}$'))",
        }])
        expression = policy["validations"][0]["expression"]
        self.assertEqual(expression.count(writer + " && has(request.userInfo.uid)"), 2 if migration else 1)
        self.assertNotIn("system:serviceaccount:prt-iori:iori-proxy", expression)
        self.assertIn(fixture.CNPG_NAMESPACE_UID, expression)

    def test_kind_native_database_owner_profiles(self):
        capture_key = "ConfigMap", "iori-cnpg-qualification-runtime"
        values = self.iori_inputs()
        inactive = self.render_database_qualification(values)
        self.assertNotIn(capture_key, inactive)
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True}
        authority, verification, actor_uid, profile_uid, capture_connections = self.install_cnpg()
        public = self.install_openbao()
        epoch_path = "/api/v1/namespaces/prt-cnpg/configmaps/iori-cnpg-native-audit-epoch"
        del self.server.documents[epoch_path]
        self.render_database_qualification(values, error="requires the immutable enrollment ConfigMap prt-cnpg/iori-cnpg-native-audit-epoch")
        self.server.documents[epoch_path] = authority
        self.assertNotIn("/api/v1/namespaces/prt-iori/configmaps/iori-d5-certificates-public", self.server.documents)
        active = self.render_database_qualification(values)

        self.assertEqual({key for key in active if key[0] in ("Deployment", "Job", "Pod")},
                         {key for key in inactive if key[0] in ("Deployment", "Job", "Pod")})
        controller, = [doc["data"]["config.json"] for (kind, name), doc in active.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        api = active["ConfigMap", "iori-api-config"]["data"]["config.json"]
        api_config = json.loads(api)
        proxy, = [doc["data"] for (kind, name), doc in active.items()
                  if kind == "ConfigMap" and name.startswith("iori-database-workload-material-")]
        controller_config, proxy_config = json.loads(controller), json.loads(proxy["config.json"])
        self.assertFalse(any(name.startswith("iori-cnpg-workload-ingress") for _, name in inactive))
        self.assertIs(proxy_config["networkAccess"], True)
        self.assertIs(controller_config["accountTemplate"]["owners"][0]["embeddedWorkload"]["render"]["databaseNetworkAccess"], True)
        self.assert_cnpg_ingress_ownership(active)
        managed_hook, = [hook for hook in active["ValidatingWebhookConfiguration", "iori-controller-native-create"]["webhooks"]
                         if hook["name"] == "managed-https-create.iori.pro-robotech.io"]
        fixture.acceptance.verify_managed_https_admission_route(managed_hook, native_cnpg_ingress=True)
        native = controller_config["databaseOrderRuntime"]
        self.assertNotIn("publishedBindingProof", native)
        platform_runtime = active["ConfigMap", "openbao-database-v2-runtime"]["data"]
        platform_authority = json.loads(platform_runtime["authority.json"])
        audit_profile = json.loads(platform_runtime["audit.json"])
        self.assertEqual(set(native["openBao"]["ports"]), {"values", "metadata", "kubernetes", "grantPublicKeyFile", "openBaoCAFile"})
        self.assertEqual(platform_authority["directory"]["origin"], "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
        self.assertNotIn("listen", platform_authority)
        self.assertNotIn("audienceTokenFile", platform_authority)
        self.assertEqual(audit_profile["grantPublicKeyFile"], "/var/run/iori/openbao-native-audit/grant.ed25519")
        self.assertEqual(platform_runtime["grant.ed25519"], public["grant.ed25519"])
        self.assertEqual(controller_config["databaseOpenBaoAudit"]["owner"]["origin"],
                         "https://openbao-native-audit.prt-openbao.svc.cluster.local:22443")
        egress = active["NetworkPolicy", "iori-controller"]["spec"]["egress"]
        self.assertFalse(any(any(p["port"] == 21443 for p in rule.get("ports", [])) and
                             "openbao-platform-controller" in json.dumps(rule) for rule in egress))
        qualification = proxy_config["qualificationIssuer"]
        central = qualification["centralCapture"]
        self.assertEqual(qualification["auditEpochUid"], authority["metadata"]["uid"])
        self.assertEqual(set(central), {"owner", "peerSpkiSha256File"})
        self.assertEqual(central["owner"]["origin"], "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
        self.assertEqual(central["owner"]["peerUri"], "spiffe://iori-kind.local/owners/iori-api")
        self.assertNotIn("capture", qualification)
        self.assertEqual(central["owner"]["tls"], proxy_config["metadataVerifier"]["tls"])
        self.assertEqual(central["peerSpkiSha256File"], CENTRAL_PROJECTION_PIN_FILE)
        proxy_pod = active["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        pin_volume = "cnpg-projection-pin"
        volume, = [item for item in proxy_pod["volumes"] if item["name"] == pin_volume]
        self.assertEqual(volume["configMap"], {
            "name": "iori-d5-certificates-public", "items": [{"key": CENTRAL_PROJECTION_PIN, "path": CENTRAL_PROJECTION_PIN}],
        })
        main, = [container for container in proxy_pod["containers"] if container["name"] == "iori-proxy"]
        self.assertIn({"name": pin_volume, "mountPath": CENTRAL_PROJECTION_PIN_MOUNT, "readOnly": True}, main["volumeMounts"])
        for container in proxy_pod.get("initContainers", []):
            self.assertFalse(any(item["name"] == pin_volume for item in container.get("volumeMounts", [])))
        controller_material = active["ConfigMap", "iori-controller-qualification-postgres"]["data"]
        capture = active[capture_key]
        self.assertTrue(capture["immutable"])
        self.assertIs(json.loads(capture["data"]["capture.json"])["serverMetadata"], True)
        capture_profile, capture_cnpg = json.loads(capture["data"]["capture.json"]), json.loads(capture["data"]["cnpg.json"])
        controller_cnpg, proxy_cnpg = json.loads(controller_material["cnpg.json"]), json.loads(proxy["cnpg.json"])
        self.assertEqual(native["reconcileTimeout"], "25s")
        self.assertEqual(qualification["read"]["timeout"], native["reconcileTimeout"])
        self.assertEqual(capture_profile["read"]["timeout"], native["reconcileTimeout"])
        self.assertEqual(native["admission"]["proof"], proxy_config["orderAdmission"]["proof"])
        self.assertEqual(qualification["controllerId"], controller_config["iori"]["controllerId"])
        self.assertEqual(qualification["homeAccountId"], controller_config["iori"]["accountId"])
        self.assertEqual(controller_config["databaseOrderAudit"]["kindPeerSpkiSha256"], verification["reader-server.spki.sha256"])
        self.assertEqual(controller_material["capture.ed25519"], verification["capture.ed25519"])
        for profile in (controller_cnpg, capture_cnpg, proxy_cnpg):
            self.assertEqual(profile["kubernetes"]["serverCA"], self.server_ca)
        self.assertEqual(controller_cnpg["kubernetes"]["qualifierUid"], actor_uid)
        self.assertEqual(proxy_cnpg["kubernetes"]["profileConfigMapUid"], profile_uid)
        self.assertEqual(proxy_cnpg["mode"], "published")
        self.assertFalse({"caFile", "readTokenFile"} & proxy_cnpg["kubernetes"].keys())
        for source in (controller_cnpg, capture_cnpg):
            self.assertNotIn("mode", source)
            for key in ("caFile", "readTokenFile"):
                self.assertTrue(source["kubernetes"][key].startswith("/"))
        self.assertEqual(controller_cnpg["qualificationActivation"]["writerTokenFile"], "/var/run/iori/kubernetes/effect-token")
        self.assertIs(controller_cnpg["tenantMetrics"], True)
        self.assertIs(api_config["runtime"]["victoria"]["database"], True)
        self.assertNotIn("database", json.loads(inactive["ConfigMap", "iori-api-config"]["data"]["config.json"])["runtime"]["victoria"])
        self.assertNotIn("tenantMetrics", proxy_cnpg)
        self.assertNotIn("tenantMetrics", capture_cnpg)
        self.assertNotIn("qualificationActivation", proxy_cnpg)
        self.assertNotIn("qualificationActivation", capture_cnpg)
        self.assertEqual(capture_cnpg["kubernetes"]["profileConfigMapUid"], profile_uid)
        self.assertEqual(capture_cnpg["kubernetes"]["qualifierUid"], actor_uid)
        self.assertEqual(capture_profile["controllerId"], qualification["controllerId"])
        self.assertEqual(capture_profile["homeAccountId"], qualification["homeAccountId"])
        self.assertEqual(capture_profile["caller"]["peerUri"], "spiffe://iori-kind.local/database-workload/verifier")
        self.assertEqual(capture_profile["target"]["peerSpkiSha256"], "@iori-public:target-server.spki.sha256")
        self.assertEqual(capture_profile["walPeerSpkiSha256"], "@iori-public:wal-server.spki.sha256")
        self.assertEqual(capture_profile["vaultProfileDigest"], api_config["platform"]["vault"]["profileDigest"])
        self.assertEqual(capture_profile["targetTimeout"], api_config["vaultProjectionAuthority"]["timeout"])
        self.assertNotEqual(capture_cnpg["kubernetes"]["readTokenFile"], capture_profile["dryRunTokenFile"])
        self.assertEqual(api_config["vaultProjectionAuthority"]["nativeWorkloads"]["qualificationCallerUri"],
                         "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-capture")
        capture_pod = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-cnpg"}},
                       "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-cnpg-qualification-capture",
                                                    "app.kubernetes.io/instance": "cnpg"}}}
        self.assertEqual([rule["ports"] for rule in active["NetworkPolicy", "iori-api"]["spec"]["ingress"]
                          if capture_pod in rule["from"]], [[{"port": 11443, "protocol": "TCP"}]])
        for side, leaf, role_name in (("connection", "postgres", "iori_db_order_qualification"),
                                      ("directory", "directory", "iori_db_order_scope_directory")):
            self.assertTrue(capture_profile["read"]["sql"][side]["dsnFile"].endswith(f"/qualification/{leaf}.dsn"))
            dsn = urlsplit(capture_connections[f"{leaf}.dsn"])
            self.assertEqual(dsn.username, role_name)
            self.assertIsNone(dsn.password)
            self.assertEqual(parse_qs(dsn.query), {"sslmode": ["verify-full"],
                                                  "sslcert": [f"/var/run/iori/cnpg-native-audit/tls/{leaf}.crt"],
                                                  "sslkey": [f"/var/run/iori/cnpg-native-audit/tls/{leaf}.key"]})
        controller_pod = active["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        qualification_mount, = [v["projected"]["sources"] for v in controller_pod["volumes"] if v["name"] == "database-qualification"]
        publication = controller_config["databaseOrderDirectory"]["publicationActivation"]
        self.assertEqual(set(publication), {"signer", "managerDatabase", "metadataDatabase"})
        self.assertEqual(publication["signer"], "iori_db_order_lease")
        mount = "/var/run/iori/database-qualification"
        for side, name, login, client in (
                ("managerDatabase", "publication-manager", "iori_db_order_lease_manager", "lease-manager"),
                ("metadataDatabase", "publication-reader", "iori_db_order_reader", "reader")):
            self.assertEqual(publication[side], {"dsnFile": f"{mount}/{name}.dsn", "caFile": f"{mount}/ca.crt"})
            connection = urlsplit(controller_material[f"{name}.dsn"])
            self.assertEqual(connection.netloc, f"{login}@iori-postgres-rw.prt-iori.svc:5432")
            self.assertEqual(connection.path, "/iori")
            self.assertEqual(parse_qs(connection.query), {"sslmode": ["verify-full"], "sslcert": [f"{mount}/{name}.crt"],
                                                         "sslkey": [f"{mount}/{name}.key"]})
            secret = f"tls-iori-database-{client}-to-postgres-client"
            self.assertIn({"secret": {"name": secret, "items": [
                {"key": "tls.crt", "path": f"{name}.crt"}, {"key": "tls.key", "path": f"{name}.key"},
            ]}}, qualification_mount)
            self.assertEqual([pod for (kind, pod), resource in active.items() if kind in ("Deployment", "Job", "StatefulSet")
                              and secret in json.dumps(resource["spec"]["template"]["spec"].get("volumes", []))], ["iori-controller"])
            self.assertNotIn(f"{name}.dsn", inactive["ConfigMap", "iori-controller-qualification-postgres"]["data"])
        activation, = [source["secret"] for source in qualification_mount
                       if source.get("secret", {}).get("name") == "tls-iori-controller-admission-server"]
        self.assertEqual({item["key"] for item in activation["items"]}, {"ca.crt", "tls.crt"})
        proxy_pod = active["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        workload, = [v["projected"]["sources"] for v in proxy_pod["volumes"] if v["name"] == "openbao-database-workload"]
        self.assertFalse(any("serviceAccountToken" in item or item.get("configMap", {}).get("name") == "kube-root-ca.crt"
                             for item in workload))
        profiles = active["ConfigMap", "iori-openbao-database-v2"]["data"]
        for purpose, name in (("values", "iori-proxy"), ("metadata", "iori-openbao-binding-lease")):
            profile = json.loads(profiles[purpose + ".json"])
            self.assertNotIn("kubernetesTokenFile", profile)
            self.assertTrue(profile["audienceTokenFile"].endswith("/audience-token"))
            pod = active["Deployment", name]["spec"]["template"]["spec"]
            sources, = [v["projected"]["sources"] for v in pod["volumes"] if v["name"] == "database-openbao-v2"]
            self.assertEqual([s["serviceAccountToken"] for s in sources if "serviceAccountToken" in s], [{
                "audience": "iori://kind/iori-database-current-" + purpose, "expirationSeconds": 600, "path": "audience-token",
            }])
        self.assertIn({"configMap": {"name": "iori-controller-qualification-postgres",
                                    "items": [{"key": "capture.ed25519", "path": "capture.ed25519"}]}}, workload)
        self.assertIn({"secret": {"name": "tls-iori-proxy-to-postgres-client", "items": [
            {"key": "tls.crt", "path": "qualification-directory.crt"},
            {"key": "tls.key", "path": "qualification-directory.key"},
        ]}}, workload)
        self.assertIn({"secret": {"name": "tls-iori-proxy-qualification-to-postgres-client", "items": [
            {"key": "tls.crt", "path": "qualification.crt"},
            {"key": "tls.key", "path": "qualification.key"},
        ]}}, workload)
        self.assertIn("openbao-v2-proof-keys", {volume["name"] for volume in proxy_pod["volumes"]})
        postgres = active["Cluster", "iori-postgres"]["spec"]["postgresql"]
        directory = "iori_db_order_scope_directory"
        rules = [rule.split() for rule in postgres["pg_hba"]]
        self.assertEqual([rule[3:] for rule in rules if directory in rule[2].split(",")], [
            ["${podselector:iori-proxy}", "cert", "map=iori_proxy"],
            ["${podselector:iori-controller}", "cert", "map=iori_database_qualification_directory"],
            ["10.244.0.0/16", "cert", "map=iori_q_capture_directory"],
        ])
        self.assertEqual([rule[3:] for rule in rules if rule[2] == "+iori_db_order_qualification"], [
            ["${podselector:iori-controller}", "cert", "map=iori_database_qualification"],
            ["${podselector:iori-proxy}", "cert", "map=iori_database_qualification_proxy"],
            ["10.244.0.0/16", "cert", "map=iori_q_capture"],
        ])
        manager = "iori_db_order_lease_manager"
        login, = [r for r in active["Cluster", "iori-postgres"]["spec"]["managed"]["roles"] if r["name"] == manager]
        self.assertEqual(login["inRoles"], ["iori_openbao_publication"])
        self.assertTrue(login["disablePassword"])
        self.assertEqual([rule[3:] for rule in rules if manager in rule[2].split(",")],
                         [["${podselector:iori-controller}", "cert"]])
        self.assertIn("iori_publication_reader iori_db_order_reader /^iori_dbo_r_[0-9a-f]{48}$", postgres["pg_ident"])
        self.assertIn(["hostssl", "iori", "+iori_db_order_metadata", "${podselector:iori-controller}", "cert", "map=iori_publication_reader"], rules)
        self.assertFalse(any("iori_db_order_reader" in rule[2].split(",") for rule in rules))
        self.assertIn("CREATE ROLE iori_openbao_publication NOLOGIN", active["ConfigMap", "iori-db-order-bootstrap"]["data"]["application.sql"])
        self.assertIn(f"iori_proxy iori_proxy {directory}", postgres["pg_ident"])
        self.assertIn("iori_database_qualification_directory iori_database_qualification_directory iori_db_order_scope_directory", postgres["pg_ident"])
        self.assertIn("iori_q_capture iori_database_qualification_capture /^iori_dbo_q_[0-9a-f]{48}$", postgres["pg_ident"])
        self.assertIn("iori_q_capture_directory iori_database_qualification_capture_directory iori_db_order_scope_directory", postgres["pg_ident"])
        role = active["Role", "iori-managed-cnpg-qualification-reader"]
        self.assertTrue(all(r.get("resourceNames") for r in role["rules"]))
        reader = role["metadata"]["name"]
        writers = {("prt-iori", "iori-controller"), ("prt-cnpg", "iori-cnpg-qualification-capture")}
        for kind, name in (("RoleBinding", reader), ("RoleBinding", reader + "-writer"),
                           ("ClusterRoleBinding", reader), ("RoleBinding", reader + "-tls")):
            subjects = active[kind, name]["subjects"]
            expected = set(writers)
            if not name.endswith("-tls"):
                expected.add(("prt-iori", "iori-api"))
            self.assertEqual({(s["namespace"], s["name"]) for s in subjects}, expected)
            self.assertTrue(all(s["kind"] == "ServiceAccount" for s in subjects))
        self.assertEqual([r for r in active["Role", reader + "-tls"]["rules"] if not r.get("resourceNames")], [
            {"apiGroups": ["cert-manager.io"], "resources": ["certificates", "certificaterequests"], "verbs": ["get"]}])
        self.assertTrue(all(rule["verbs"] == ["get"] for rule in role["rules"]))
        self.assertEqual([r for r in role["rules"] if "secrets" in r["resources"]], [
            {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["iori-cnpg-server-ca"], "verbs": ["get"]}])
        self.assertIn({"apiGroups": ["cert-manager.io"], "resources": ["certificates"], "verbs": ["create"]},
                      active["Role", "iori-cnpg-native-writer"]["rules"])
        for kind in ("certificates", "certificaterequests", "secrets"):
            name = "iori-cnpg-tenant-" + kind
            policy = active["ValidatingAdmissionPolicy", name]["spec"]
            self.assertEqual(policy["failurePolicy"], "Fail")
            self.assertEqual(policy["matchConstraints"]["resourceRules"][0]["resources"], [kind])
            self.assertEqual(active["ValidatingAdmissionPolicyBinding", name]["spec"],
                             {"policyName": name, "validationActions": ["Deny"]})
            validation = policy["validations"][1]["expression"]
            self.assertIn("bao-iori-cnpg-tenant-server", validation)
            self.assertIn("iori-controller" if kind == "certificates" else self.server_ca["tlsSecretWriter"]["uid"], validation)
            self.assertIn(fixture.CNPG_NAMESPACE_UID, policy["validations"][0]["expression"])

        self.ca["data"]["extra"] = "Zg=="
        self.render_database_qualification(values, error="matching the trust-manager root")
        del self.ca["data"]["extra"]
        self.signer["status"]["conditions"][0]["observedGeneration"] = 0
        self.render_database_qualification(values, error="missing ready CNPG tenant server Issuer")
        self.signer["status"]["conditions"][0]["observedGeneration"] = 1
        original_epoch = authority["data"]["authority.json"]
        epoch = json.loads(original_epoch)
        epoch["namespace"]["uid"] = fixture.fixture.UID
        authority["data"]["authority.json"] = json.dumps(epoch)
        self.render_database_qualification(values, error="audit enrollment differs from the installed Kind API server or CREATE webhook")
        authority["data"]["authority.json"] = original_epoch
        verification["approval.ed25519"] = proof_key("wrong-approval")
        self.render_database_qualification(values, error="approval key differs from the installed OpenBao approval signer")

        def proof_config(deployment):
            pod = active["Deployment", deployment]["spec"]["template"]["spec"]
            volume, = [v for v in pod["volumes"] if v["name"] == "vault-projection-proof"]
            config, = [source["configMap"]["name"] for source in volume["projected"]["sources"]
                       if any(item["path"] == "config.json" for item in source.get("configMap", {}).get("items", []))]
            return active["ConfigMap", config]["data"]["config.json"]

        directory = Path(os.getenv("IORI_TEST_RENDERED_DB_CONFIG_DIR") or self.work.name).resolve()
        for name, data in {
            "api.json": api, "controller.json": controller, "proxy.json": proxy["config.json"],
            "controller-proof.json": proof_config("iori-api"), "proxy-proof.json": proof_config("iori-proxy"),
            "tenant-tls-policies.json": json.dumps({
                resource: active["ValidatingAdmissionPolicy", "iori-cnpg-tenant-" + resource]["spec"]
                for resource in ("certificates", "certificaterequests", "secrets")}),
            "controller-cnpg.json": controller_material["cnpg.json"],
            "guard.json": active["ConfigMap", "iori-cnpg-writer-guard"]["data"]["guard.json"],
            "capture.json": capture["data"]["capture.json"], "capture-cnpg.json": capture["data"]["cnpg.json"],
            "proxy-cnpg.json": proxy["cnpg.json"], "capture.ed25519": controller_material["capture.ed25519"], **public,
        }.items():
            # The production reader refuses group-writable material. A fresh
            # 0600 inode also prevents a previous fixture's mode leaking in.
            with NamedTemporaryFile("w", dir=directory, encoding="utf-8", delete=False) as output:
                output.write(data)
            Path(output.name).replace(directory / name)
            self.assertEqual((directory / name).stat().st_mode & 0o777, 0o600)
        # Load the exact guard and controller configuration through production
        # decoders on every render, even outside the extended PostgreSQL suite.
        result = subprocess.run([
            "go", "test", "-mod=readonly", "-count=1", "-v", "-run", "^TestRenderedKindNativeDatabaseProfiles$",
            "./internal/apiconfig",
        ], cwd=Path(__file__).resolve().parents[1],
            env=dict(os.environ, IORI_TEST_RENDERED_DB_CONFIG_DIR=str(directory), GOPROXY="off", GONOPROXY="none"),
            text=True, capture_output=True, timeout=300, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--- PASS: TestRenderedKindNativeDatabaseProfiles ", result.stdout)

    def test_openbao_current_audit_stays_with_the_native_projection(self):
        docs = self.render_openbao("iori-database")
        platform = "openbao-platform-controller"
        self.assertNotIn(("Service", platform), docs)
        platform_pod = docs["Deployment", platform]["spec"]["template"]["spec"]
        controller, = [container for container in platform_pod["initContainers"] if container["name"] == "controller"]
        self.assertEqual(controller["restartPolicy"], "Always")
        self.assertEqual(controller["startupProbe"]["httpGet"], {"path": "/readyz", "port": "http"})
        self.assertFalse(any(port["containerPort"] == 21443
                             for container in platform_pod["initContainers"] + platform_pod["containers"]
                             for port in container.get("ports", [])))
        credentials = next(volume for volume in platform_pod["volumes"] if volume["name"] == "database-v2")
        self.assertFalse(any(source.get("serviceAccountToken", {}).get("audience") == "iori://kind/iori-database-current-audit"
                             for source in credentials["projected"]["sources"]))
        self.assertNotIn("tls-openbao-platform-database-server",
                         {source.get("secret", {}).get("name") for source in credentials["projected"]["sources"]})
        self.assertEqual(docs["NetworkPolicy", platform]["spec"]["ingress"], [])

        server = docs["StatefulSet", "openbao"]["spec"]["template"]["spec"]
        maintainer, = [container for container in server["containers"] if container["name"] == "openbao-tls"]
        self.assertIn({"name": "native-audit-projection", "mountPath": "/var/run/iori/openbao-native-audit", "readOnly": True},
                      maintainer["volumeMounts"])
        projection = next(volume for volume in server["volumes"] if volume["name"] == "native-audit-projection")
        sources = projection["projected"]["sources"]
        published, = [source["configMap"] for source in sources
                      if source.get("configMap", {}).get("name") == "openbao-database-v2-runtime"]
        self.assertEqual(published["items"], [{"key": "audit.json", "path": "audit.json"},
                                              {"key": "grant.ed25519", "path": "grant.ed25519"}])
        self.assertFalse(any("serviceAccountToken" in source for source in sources))
        self.assertEqual(docs["Service", "openbao-native-audit"]["spec"]["ports"],
                         [{"name": "native-audit", "port": 22443, "targetPort": 22443, "protocol": "TCP"}])


if __name__ == "__main__":
    unittest.main(defaultTest=["KindNativeDatabaseRenderTests.test_kind_native_database_owner_profiles",
                               "KindNativeDatabaseRenderTests.test_cnpg_writer_fence_runs_on_the_existing_api_projection",
                               "KindNativeDatabaseRenderTests.test_openbao_current_audit_stays_with_the_native_projection"])
