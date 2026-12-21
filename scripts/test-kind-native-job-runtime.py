#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render and verify the installed native Job authorities."""

from copy import deepcopy
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import patch
import unittest

import yaml

from test_namespace_postgres_tls import install_d5_admission_guards, render_fixture_namespace_chart


HERE = Path(__file__).resolve().parent
NATIVE = runpy.run_path(str(HERE / "test-kind-native-database-render.py"))
FIXTURE = runpy.run_path(str(HERE / "test-namespace-charts.py"))
CREATOR_UID = "b3a67545-10b7-4d84-a84b-49e2bac2df82"
CREATOR_PATH = "/api/v1/namespaces/kube-system/serviceaccounts/job-controller"
JOB_WRITER = "iori-native-job-writer"
CNPG_INGRESS = "iori-cnpg-workload-ingress"
CNPG_BOOTSTRAP = "iori-cnpg-migration-bootstrap-v1"
APPROVAL_KEY = "iori-api-migration-approval.ed25519"
APPROVAL_SECRET = "tls-iori-api-migration-approval-signer"


class NativeJobRuntimeRenderTests(NATIVE["KindNativeDatabaseRenderTests"]):
    def setUp(self):
        super().setUp()
        documents = self.server.documents
        name = "iori-launch-publisher-config"
        documents[f"/api/v1/namespaces/prt-zot/configmaps/{name}"] = FIXTURE["publication"](
            "prt-zot", "zot", name, {"carrier-digest": FIXTURE["applications"].CARRIER_DIGEST})
        documents.setdefault(CREATOR_PATH, {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"namespace": "kube-system", "name": "job-controller", "uid": CREATOR_UID, "resourceVersion": "12"},
        })

    def publish_native_job_key(self):
        super().publish_native_job_key()
        # The shared Helm lookup fixture replaces the ServiceAccount metadata.
        self.server.documents[CREATOR_PATH]["metadata"].setdefault("resourceVersion", "12")

    def render(self, domain, *, values=None, error=None, release=None, flags=(),
               release_version=FIXTURE["charts"].CURRENT_RELEASE_VERSION):
        item = FIXTURE["PLAN"][domain]
        overrides = {"adapterImage": FIXTURE["IMAGE"], **(values or {})}
        archive = FIXTURE["charts"].package(FIXTURE["SOURCE"], item, release_version=release_version)
        result = render_fixture_namespace_chart(self, item, archive, overrides, release=release, flags=flags)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        return {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(result.stdout) if doc}

    def test_native_job_profiles_and_named_writer(self):
        self.pki = FIXTURE["install_pki"](self.server.documents, self.inventory)
        values = self.iori_inputs() | {"nativeJobs": {"enabled": True}}
        self.publish_native_job_key()
        rendered = self.render("iori", values=values)
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in rendered.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        owner = controller["accountTemplate"]["installationWorkload"]["job"]
        self.assertEqual(owner["native"]["podCreatorUid"], self.server.documents[CREATOR_PATH]["metadata"]["uid"])
        self.assertEqual(owner["native"]["planOwnerCertificateFile"], "/var/run/iori/controller/job-proxy.crt")
        expected = {"native-job.iori.pro-robotech.io", "native-job-pod.iori.pro-robotech.io"}
        hooks = rendered["ValidatingWebhookConfiguration", "iori-controller-native-create"]["webhooks"]
        job_hooks = {h["name"]: h for h in hooks if h["name"] in expected}
        self.assertEqual(set(job_hooks), expected)
        self.assertTrue(all(h["failurePolicy"] == "Fail" for h in job_hooks.values()))
        conditions = job_hooks["native-job-pod.iori.pro-robotech.io"]["matchConditions"]
        self.assertIn("'batch.kubernetes.io/controller-uid' in object.metadata.labels", conditions[1]["expression"])
        self.assertIn("'batch.kubernetes.io/controller-uid' in oldObject.metadata.labels", conditions[1]["expression"])

        roles = [doc for (kind, _), doc in rendered.items() if kind == "ClusterRole" and any(
            "rolebindings" in rule.get("resources", []) for rule in doc["rules"])]
        bindings = [rule for doc in roles for rule in doc["rules"] if JOB_WRITER in rule.get("resourceNames", [])
                    and "rolebindings" in rule["resources"]]
        self.assertEqual(bindings, [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"],
                                     "resourceNames": [JOB_WRITER], "verbs": ["get", "patch", "create"]}])

        profiles = {"controller": controller}
        for (kind, name), obj in rendered.items():
            if kind != "ConfigMap" or not name.startswith("iori-") or "config.json" not in obj.get("data", {}):
                continue
            cfg = json.loads(obj["data"]["config.json"])
            if cfg.get("proof", {}).get("nativeJobs"):
                profiles["proof"] = cfg
            if cfg.get("nativeObservation", {}).get("job"):
                profiles["delivery" if cfg.get("jobIssuance") else "guard"] = cfg
        self.assertEqual(set(profiles), {"controller", "proof", "guard", "delivery"})
        self.export("IORI_TEST_NATIVE_JOB_PROFILE_DIR", profiles)
        self.export("IORI_TEST_NATIVE_JOB_POLICY_DIR", {"job-writer": rendered["ValidatingAdmissionPolicy", JOB_WRITER]})
        self.verify_admission_coverage(rendered, profiles["proof"]["proof"]["nativeJobs"]["activation"])

    def verify_admission_coverage(self, rendered, activation):
        projected_ca = {"key": "ca.crt", "path": Path(activation["admissionCaFile"]).name}
        volumes = rendered["Deployment", "iori-proxy"]["spec"]["template"]["spec"]["volumes"]
        ca_secret, = [source["secret"]["name"] for volume in volumes
                      for source in volume.get("projected", {}).get("sources", [])
                      if projected_ca in source.get("secret", {}).get("items", [])]
        fixture = {"activation": activation, "creator": self.server.documents[CREATOR_PATH]}
        for mode in ("validating", "mutating"):
            document = rendered[f"{mode.capitalize()}WebhookConfiguration", "iori-controller-native-create"]
            self.assertEqual(document["metadata"]["annotations"]["cert-manager.io/inject-ca-from"], f"prt-iori/{ca_secret}")
            fixture[mode] = document
        path = Path(self.work.name) / "native-job-admission.json"
        path.write_text(json.dumps(fixture))
        result = subprocess.run([
            "go", "test", "-mod=readonly", "-count=1", "-run", "^TestNativeJobAdmissionCoverageRenderedHelm$", "./internal/kubeobserve",
        ], cwd=HERE.parent, env=dict(os.environ, IORI_TEST_NATIVE_JOB_ADMISSION_FILE=str(path),
                                     GOPROXY="off", GONOPROXY="none", GOSUMDB="off"),
            text=True, capture_output=True, timeout=180, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def install_cnpg_migration(self, cnpg):
        bootstrap = deepcopy(cnpg["ConfigMap", "prt-cnpg", CNPG_BOOTSTRAP])
        bootstrap["metadata"].update(uid="f4ec31b3-aecc-46f9-820c-e6c822c79ff9", resourceVersion="15")
        self.server.documents[f"/api/v1/namespaces/prt-cnpg/configmaps/{CNPG_BOOTSTRAP}"] = bootstrap
        for name, uid in (("bao-iori-cnpg-replication-client", "479fb714-a543-47a7-9af8-f65a9dca6be1"),
                          ("bao-iori-cnpg-migration-broker-client", "80ba29f4-6bb5-4385-b244-a90f1be3e514")):
            issuer = deepcopy(cnpg["Issuer", "prt-cnpg", name])
            issuer["metadata"].update(uid=uid, generation=1, resourceVersion="16",
                                      labels={"app.kubernetes.io/managed-by": "Helm"},
                                      annotations={"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"})
            issuer["status"] = {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]}
            self.server.documents[f"/apis/cert-manager.io/v1/namespaces/prt-cnpg/issuers/{name}"] = issuer

    def test_managed_migration_ingress_joins_existing_guard(self):
        values = self.iori_inputs() | {"nativeJobs": {"enabled": True}}
        self.publish_native_job_key()
        v3_resources = self.render_kind_mode()
        instances = v3_resources["NetworkPolicy", "prt-cnpg", "iori-cnpg-instances"]["spec"]
        self.assertEqual(instances["policyTypes"], ["Ingress"])
        self.assertEqual(instances["podSelector"], {"matchLabels": {"cnpg.io/podRole": "instance"}})
        self.install_cnpg()
        self.install_openbao()
        install_d5_admission_guards(self.server.documents)
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True}
        original = self.render_database_qualification(values)
        original_delivery = self.delivery_config(original)
        self.assertNotIn("nativeJobMigration", original_delivery)
        no_migration_api = json.loads(original["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertNotIn("migrationObservations", no_migration_api["cnpgKindWriterFence"])
        self.assertNotIn("'batch.kubernetes.io/controller-uid'", original["ValidatingAdmissionPolicy", CNPG_INGRESS]["spec"]["validations"][0]["expression"])

        self.install_cnpg_migration(v3_resources)
        rendered = self.render_database_qualification(values)
        policy = rendered["ValidatingAdmissionPolicy", CNPG_INGRESS]
        binding = rendered["ValidatingAdmissionPolicyBinding", CNPG_INGRESS]
        self.assertEqual(policy["spec"]["failurePolicy"], "Fail")
        self.assertEqual(binding["spec"], {"policyName": CNPG_INGRESS, "validationActions": ["Deny"]})
        expression = policy["spec"]["validations"][0]["expression"]
        self.assertIn("'batch.kubernetes.io/controller-uid'", expression)
        self.assertIn("'iori.pro-robotech.io/database-network'", expression)
        self.assertEqual(original["Role", CNPG_INGRESS]["rules"], rendered["Role", CNPG_INGRESS]["rules"])
        self.export("IORI_TEST_NATIVE_JOB_POLICY_DIR", {"migration-ingress": policy})

        delivery = self.delivery_config(rendered)
        cfg = delivery["nativeJobMigration"]
        self.assertEqual(cfg["lease"]["wal"], delivery["nativeObservation"]["wal"])
        self.assertEqual(cfg["lease"]["database"]["dsnFile"], "/var/run/iori/job-migration/migration.dsn")
        db_mount = "/var/run/iori/database-workload"
        self.assertEqual(cfg["cnpgFile"], f"{db_mount}/cnpg.json")
        self.assertEqual(cfg["approvalKeyFile"], "/var/run/iori/public-pins/iori-api-migration-approval.ed25519")
        self.assertEqual(cfg["leaseWALPeerSpkiFile"], f"{db_mount}/iori-proxy-server.spki.sha256")
        self.assertNotIn("databaseProof", cfg)
        proof = cfg["centralDatabaseProof"]
        migration_api = json.loads(rendered["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertIs(migration_api["cnpgKindWriterFence"]["migrationObservations"], True)
        self.assertEqual(proof["owner"]["origin"], "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
        self.assertEqual(proof["owner"]["peerUri"], "spiffe://iori-kind.local/owners/iori-api")
        self.assertEqual(proof["owner"]["tls"], cfg["capture"]["owner"]["tls"])
        self.assertEqual(proof["apiServerUid"], "9357e202-59a3-4fbc-be29-c1fa293cbea9")
        self.assertEqual(proof["clientPinsUid"], "c8f18ee7-babd-4dde-ace6-14e128425d56")
        self.assertEqual(cfg["stage"]["owner"]["tls"], cfg["capture"]["owner"]["tls"])
        self.assertEqual(cfg["stage"]["owner"]["tls"]["certificateFile"], f"{db_mount}/verifier.crt")
        self.assertEqual(cfg["openBaoServerSpkiSha256"], NATIVE["pin"]("openbao-server"))
        self.assertEqual(cfg["stage"]["peerSpkiSha256"], NATIVE["pin"]("openbao-platform-database-server"))
        self.assertEqual(cfg["capture"]["peerSpkiSha256"], NATIVE["pin"]("capture-server"))
        cnpg, = [json.loads(doc["data"]["cnpg.json"]) for (kind, name), doc in rendered.items()
                 if kind == "ConfigMap" and name.startswith("iori-database-workload-material-")]
        self.assertEqual(cnpg["migration"]["bootstrapUid"], "f4ec31b3-aecc-46f9-820c-e6c822c79ff9")
        self.assert_migration_key_projections(original, rendered)
        proxy = rendered["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        controller = rendered["Deployment", "iori-controller"]["spec"]["template"]["spec"]
        projected = {v["name"]: v["projected"]["sources"] for v in controller["volumes"] if "projected" in v}
        self.assertIn({"configMap": {"name": "iori-d5-certificates-public", "items": [
            {"key": "iori-proxy-server.spki.sha256", "path": "iori-proxy-server.spki.sha256"}]}}, projected["material"])
        for mount in ("openbao-database-workload", "job-migration"):
            self.assertTrue(any(v["name"] == mount for v in proxy["volumes"]))
        self.assertEqual(len(proxy["containers"]), 1)
        self.assertEqual(len(proxy.get("initContainers", [])), len(original["Deployment", "iori-proxy"]["spec"]["template"]["spec"].get("initContainers", [])))
        self.export("IORI_TEST_NATIVE_JOB_V3_PROFILE_DIR", {"delivery-v3": delivery, "cnpg-v3": cnpg})

    def test_migration_custody_uses_the_existing_capture_and_openbao(self):
        values = self.iori_inputs() | {"nativeJobs": {"enabled": True}}
        self.publish_native_job_key()
        cnpg = self.render_kind_mode(migration_holder=True)
        capture = "iori-cnpg-qualification-capture"
        capture_pod = cnpg["Deployment", "prt-cnpg", capture]["spec"]["template"]["spec"]
        self.assertEqual([c["name"] for c in capture_pod["containers"]], ["audit"])
        self.assertFalse(capture_pod.get("initContainers"))
        sources = [source for volume in capture_pod["volumes"] for source in volume.get("projected", {}).get("sources", [])]
        self.assertIn({"serviceAccountToken": {"path": "migration-holder.token", "expirationSeconds": 600,
                                                "audience": "iori://kind/cnpg-migration-holder"}}, sources)
        config = next(s["configMap"] for s in sources if s.get("configMap", {}).get("name") == "iori-cnpg-qualification-runtime")
        self.assertTrue(config["optional"])
        self.assertIn({"key": "migration-openbao-ca.crt", "path": "migration-openbao-ca.crt"}, config["items"])

        environment = {"IORI_CERTIFICATE_PROFILE": "iori-database", "IORI_NATIVE_JOBS": "true", "IORI_NATIVE_MIGRATION_BROKER": "true"}
        bao = self.render_openbao("iori-database", openbao={"ioriAdapterImage": FIXTURE["IMAGE"],
                                                           "server": {"extraEnvironmentVars": environment}})
        self.install_cnpg()
        self.install_openbao()
        install_d5_admission_guards(self.server.documents)
        self.install_cnpg_migration(cnpg)
        platform = bao["Deployment", "openbao-platform-controller"]["spec"]["template"]["spec"]
        controller, = platform["initContainers"]
        self.assertEqual(controller["restartPolicy"], "Always")
        self.assertIn({"name": "IORI_NATIVE_MIGRATION_BROKER", "value": "true"}, controller["env"])
        self.assertEqual([c["name"] for c in platform["containers"]], ["openbao-database-v2-agent"])
        stage = next(v["projected"]["sources"] for v in platform["volumes"] if v["name"] == "migration-stage")
        for action in ("reader", "writer"):
            self.assertIn({"serviceAccountToken": {"path": f"holder-{action}-token", "expirationSeconds": 600,
                                                   "audience": f"iori://kind/iori-db-migration-holder-{action}"}}, stage)

        # The previous releases must have enabled their exact peers before
        # Iori may select custody. The Iori renderer only reads those policies.
        self.pki = FIXTURE["install_pki"](self.server.documents, self.database_inventory)
        self.pki["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        api, group, version = "/apis/networking.k8s.io/v1", "networking.k8s.io", "v1"
        documents = self.server.documents
        if api not in documents:
            discovery = {"groupVersion": f"{group}/{version}", "version": version}
            documents["/apis"]["groups"].append({"name": group, "versions": [discovery], "preferredVersion": discovery})
            documents[api] = FIXTURE["fixture"].discovery(f"{group}/{version}", [("networkpolicies", "NetworkPolicy", True)])
        policy = cnpg["NetworkPolicy", "prt-cnpg", "iori-cnpg-migration-broker"]
        expected_peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-cnpg"}},
                         "podSelector": {"matchLabels": {"app.kubernetes.io/name": capture, "app.kubernetes.io/instance": "cnpg"}}}
        self.assertEqual(policy["spec"]["ingress"], [{"from": [expected_peer], "ports": [{"port": 5432, "protocol": "TCP"}]}])
        self.assertIn({"from": [expected_peer], "ports": [{"port": 8200, "protocol": "TCP"}]},
                      bao["NetworkPolicy", "openbao-native-audit"]["spec"]["ingress"])
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True,
                                   "migrationBrokerCustody": True}
        for installed in (policy, bao["NetworkPolicy", "openbao-native-audit"]):
            installed = deepcopy(installed)
            meta = installed["metadata"]
            name, namespace = meta["name"], meta["namespace"]
            path = f"{api}/namespaces/{namespace}/networkpolicies/{name}"
            meta.setdefault("annotations", {}).update({"meta.helm.sh/release-name": namespace[4:], "meta.helm.sh/release-namespace": namespace})
            meta["labels"] = {"app.kubernetes.io/managed-by": "Helm"}
            meta["uid"] = FIXTURE["fixture"].UID
            documents[path] = installed
        rendered = self.render_database_qualification(values)
        self.assertNotIn(("NetworkPolicy", "iori-cnpg-migration-broker"), rendered)
        delivery = self.delivery_config(rendered)["nativeJobMigration"]
        self.assertNotIn("capture", delivery)
        self.assertEqual(delivery["brokerHolder"], {"recipientUid": "781e605e-29ae-4e16-bd8d-b3cadbedde83",
                         "publicCaFile": "/var/run/iori/database-workload/openbao-root.crt", "caDerSha256": self.server_ca["rootDerSha256"]})
        api_config = json.loads(rendered["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertIs(api_config["cnpgKindWriterFence"]["migrationBroker"], True)
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in rendered.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        self.assertIs(controller["databaseOrderRuntime"]["publishedBindingProof"], True)
        runtime = rendered["ConfigMap", "iori-cnpg-qualification-runtime"]["data"]
        self.assertEqual(json.loads(runtime["migration-broker.json"]), {"version": 1, "recipientUid": delivery["brokerHolder"]["recipientUid"],
                                                                       "openBaoServerSpkiSha256": NATIVE["pin"]("openbao-server")})
        tenant, = [json.loads(doc["data"]["cnpg.json"]) for (kind, name), doc in rendered.items()
                   if kind == "ConfigMap" and name.startswith("iori-database-workload-material-")]
        self.export("IORI_TEST_NATIVE_JOB_V3_PROFILE_DIR",
                    {"delivery-holder": self.delivery_config(rendered), "cnpg-holder": tenant})
        self.assert_migration_inventory(bao, cnpg, rendered)
        del documents[path]
        self.render_database_qualification(values, error=f"migrationBrokerCustody requires the installed {namespace}/{name} policy")

    def assert_migration_inventory(self, bao, cnpg, rendered):
        with patch.object(sys, "path", [str(HERE.parent / "deploy/iori/tests"), *sys.path]):
            import test_accept_openbao_kind as profiles
        system = [item for item in profiles.installed_profile()
                  if item["metadata"]["namespace"] not in {"prt-openbao", "prt-iori", "prt-cnpg"}]
        for resources in (bao, cnpg, rendered):
            for (kind, *_), original in resources.items():
                if kind in ("Issuer", "Certificate"):
                    obj = deepcopy(original)
                    obj["metadata"]["generation"] = 1
                    obj["status"] = {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]}
                    system.append(obj)
        accepted = profiles.acceptance.verify_installed_certificates(system, database=True)
        self.assertEqual(sum(item["kind"] == "Certificate" for item in accepted), 95)
        self.assertEqual(sum(item["kind"] == "Issuer" for item in accepted), 98)
        for removed in ("tls-openbao-platform-to-iori-postgres-client", APPROVAL_SECRET,
                        "bao-iori-cnpg-migration-broker-client", "bao-iori-cnpg-replication-client"):
            with self.subTest(removed=removed), self.assertRaises(profiles.acceptance.AcceptanceFailure):
                profiles.acceptance.verify_installed_certificates([x for x in system if x["metadata"]["name"] != removed],
                                                                 database=True)
        configs = []
        for kind in profiles.acceptance.ADMISSION_PATHS:
            config = deepcopy(rendered[kind, "iori-controller-native-create"])
            for hook in config["webhooks"]:
                hook["clientConfig"]["caBundle"] = "cm9vdA=="
                hook.setdefault("namespaceSelector", {})
                hook.setdefault("objectSelector", {})
            configs.append(config)
        profiles.acceptance.verify_admission_bundles(configs, "root")

    def assert_migration_key_projections(self, original, rendered):
        self.assertNotIn(("Certificate", APPROVAL_SECRET), original)
        certificate = rendered["Certificate", APPROVAL_SECRET]["spec"]
        self.assertEqual(certificate["secretName"], APPROVAL_SECRET)
        self.assertEqual(certificate["privateKey"]["algorithm"], "Ed25519")
        private_mounts = []
        for (kind, name), document in rendered.items():
            if kind not in {"Deployment", "StatefulSet", "DaemonSet", "Job"}:
                continue
            pod = document["spec"]["template"]["spec"]
            for volume in pod.get("volumes", []):
                for source in volume.get("projected", {}).get("sources", []):
                    secret = source.get("secret", {})
                    if secret.get("name") != APPROVAL_SECRET:
                        continue
                    self.assertEqual(secret["items"], [{"key": "tls.key", "path": "migration-approval.seed"}])
                    for container in pod.get("containers", []) + pod.get("initContainers", []):
                        for mount in container.get("volumeMounts", []):
                            if mount["name"] == volume["name"]:
                                private_mounts.append((name, container["name"], mount["mountPath"], mount.get("readOnly")))
        self.assertEqual(private_mounts, [("iori-api", "iori-api", "/var/run/iori/database-migration-approval", True)])
        for name in ("iori-controller", "iori-proxy"):
            pod = rendered["Deployment", name]["spec"]["template"]["spec"]
            volume, = [v["configMap"] for v in pod["volumes"] if v["name"] == "iori-public-pins"]
            self.assertEqual(volume["name"], "iori-certificates-public")
            self.assertIn({"key": APPROVAL_KEY, "path": APPROVAL_KEY}, volume["items"])

    @staticmethod
    def delivery_config(documents):
        config, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in documents.items()
                   if kind == "ConfigMap" and name.startswith("iori-workload-delivery-owner-material-")]
        return config

    @staticmethod
    def export(setting, documents):
        directory = os.environ.get(setting)
        if directory:
            for name, data in documents.items():
                (Path(directory) / f"{name}.json").write_text(json.dumps(data))


def load_tests(loader, tests, pattern):
    names = ("test_native_job_profiles_and_named_writer", "test_managed_migration_ingress_joins_existing_guard",
             "test_migration_custody_uses_the_existing_capture_and_openbao")
    return unittest.TestSuite(NativeJobRuntimeRenderTests(name) for name in names)


if __name__ == "__main__":
    unittest.main()
