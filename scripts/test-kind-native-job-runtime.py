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
JOB_WEBHOOK = "iori-controller-native-create"
JOB_WEBHOOK_RESOURCES = ("validatingwebhookconfigurations", "mutatingwebhookconfigurations")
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
        values = self.iori_inputs()
        disabled = self.render("iori", values=values | {"nativeJobs": {"enabled": False}})
        self.verify_job_observer_rbac(disabled, enabled=False)
        for workload in ("iori-controller", "iori-proxy"):
            self.assertEqual(self.admission_ca_sources(disabled, workload), [])
        self.publish_native_job_key()
        rendered = self.render("iori", values=values | {"nativeJobs": {"enabled": True}})
        self.verify_job_observer_rbac(rendered, enabled=True)
        for docs in (disabled, rendered):
            pod = docs["Deployment", "iori-controller"]["spec"]["template"]["spec"]
            material = next(v for v in pod["volumes"] if v["name"] == "material")
            proxy_leaves = [ref["secret"]["items"] for ref in material["projected"]["sources"]
                            if ref.get("secret", {}).get("name") == "tls-iori-proxy-server"]
            self.assertEqual(proxy_leaves, [[{"key": "tls.crt", "path": "proxy-server.crt"}]])
        controller, = [json.loads(doc["data"]["config.json"]) for (kind, name), doc in rendered.items()
                       if kind == "ConfigMap" and name.startswith("iori-controller-material-")]
        owner = controller["accountTemplate"]["installationWorkload"]["job"]
        self.assertEqual(owner["native"]["podCreatorUid"], self.server.documents[CREATOR_PATH]["metadata"]["uid"])
        self.assertEqual(owner["native"]["planOwnerCertificateFile"], "/var/run/iori/controller/proxy-server.crt")
        self.assertEqual(owner["native"]["admissionCaFile"], "/var/run/iori/controller/job-admission-ca.crt")
        self.assertEqual(owner["native"]["kubernetesVersion"], "v1.37.0")
        policy_owner = controller["accountTemplate"]["owners"][0]["embeddedWorkload"]["localPlan"]["preparation"]["policyOwner"]
        self.assertEqual(owner["native"]["planOwner"], policy_owner)
        expected = {"native-job.iori.pro-robotech.io", "native-job-pod.iori.pro-robotech.io"}
        hooks = rendered["ValidatingWebhookConfiguration", JOB_WEBHOOK]["webhooks"]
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

        profiles = {"controller": controller,
                    "fence-infrastructure": json.loads(rendered["ConfigMap", "iori-api-config"]["data"]["config.json"])}
        connections = rendered["ConfigMap", "iori-wal-postgres-connections"]["data"]
        for role, service in (("primary", "rw"), ("standby", "ro")):
            self.assertEqual(connections[f"genesis-{role}.dsn"],
                             f"postgresql://iori_wal_observer@iori-postgres-{service}.prt-iori.svc:5432/iori?"
                             "sslmode=verify-full&sslcert=/var/run/iori/wal-genesis/observer.crt&"
                             "sslkey=/var/run/iori/wal-genesis/observer.key")
        for (kind, name), obj in rendered.items():
            if kind != "ConfigMap" or not name.startswith("iori-") or "config.json" not in obj.get("data", {}):
                continue
            cfg = json.loads(obj["data"]["config.json"])
            if name.startswith("iori-workload-fence-readback-material-"):
                self.assertNotIn("fence-api", profiles)
                profiles["fence-api"] = cfg
            if cfg.get("controllerObservations") is True:
                self.assertNotIn("wal-api", profiles)
                profiles["wal-api"] = cfg
            if cfg.get("assignmentController") is True and "templateIdentity" in cfg:
                self.assertNotIn("wal-genesis", profiles)
                profiles["wal-genesis"] = cfg
            if cfg.get("proof", {}).get("nativeJobs"):
                profiles["proof"] = cfg
            if cfg.get("nativeObservation", {}).get("job"):
                profiles["delivery" if cfg.get("jobIssuance") else "guard"] = cfg
        self.assertEqual(set(profiles), {"controller", "proof", "guard", "delivery", "fence-api",
                                         "fence-infrastructure", "wal-api", "wal-genesis"})
        self.verify_workload_fence_observation(rendered, profiles)
        proxy_job = profiles["proof"]["proof"]["nativeJobs"]
        activation = proxy_job["activation"]
        self.assertEqual(proxy_job["kubernetesVersion"], owner["native"]["kubernetesVersion"])
        self.assertNotIn("kubernetes", activation)
        self.assertEqual(set(proxy_job["material"]), {"clusterId", "kanameOrigin", "protectedOwnerOrigin"})
        self.export("IORI_TEST_NATIVE_JOB_PROFILE_DIR", profiles)
        self.export("IORI_TEST_NATIVE_JOB_POLICY_DIR", {"job-writer": rendered["ValidatingAdmissionPolicy", JOB_WRITER]})
        self.verify_admission_coverage(rendered, activation, owner["native"]["admissionCaFile"])

    @staticmethod
    def admission_ca_sources(rendered, workload):
        pod = rendered["Deployment", workload]["spec"]["template"]["spec"]
        mounts = {mount["name"]: mount for container in pod["containers"] if container["name"] == workload
                  for mount in container["volumeMounts"]}
        return [(str(Path(mounts[volume["name"]]["mountPath"]) / item["path"]), source_type, source["name"],
                 item["key"], mounts[volume["name"]].get("readOnly"))
                for volume in pod["volumes"] if volume["name"] in mounts
                for entry in volume.get("projected", {}).get("sources", [])
                for source_type, source in entry.items()
                for item in source.get("items", []) if item["path"] == "job-admission-ca.crt"]

    def verify_workload_fence_observation(self, rendered, profiles):
        node = profiles["wal-genesis"]["nodeName"]
        fence = profiles["fence-api"]
        mount = "/var/run/iori/workload-fence-readback"
        self.assertNotIn("kubernetes", fence)
        self.assertEqual(fence["controllerObservations"], {"nodeName": node, "jobTargetId": "native-jobs", "owner": {
            "origin": "https://iori-api-projection.prt-iori.svc.cluster.local:11443",
            "peerUri": "spiffe://iori-kind.local/owners/iori-api",
            "tls": {"caFile": f"{mount}/wal-ca.crt", "certificateFile": f"{mount}/api-client.crt",
                    "keyFile": f"{mount}/api-client.key"},
        }})
        self.assertEqual(set(fence["fence"]["install"]["readerUris"]), {
            "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy",
            "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal",
        })
        proxy = rendered["Deployment", "iori-proxy"]["spec"]["template"]["spec"]
        volumes = {v["name"]: v for v in proxy["volumes"]}
        sources = volumes["kubernetes"]["projected"]["sources"]
        self.assertFalse(any("serviceAccountToken" in source for source in sources))
        self.assertFalse(any(item["path"] in {"kube-token", "kube-ca.crt"} for source in sources
                             for ref in source.values() for item in ref.get("items", [])))
        self.assertIn({"secret": {"name": "tls-iori-proxy-to-api-client", "items": [
            {"key": "tls.crt", "path": "api-client.crt"}, {"key": "tls.key", "path": "api-client.key"},
        ]}}, sources)
        self.assertIn({"configMap": {"name": "trust-backend-servers", "items": [
            {"key": "ca.crt", "path": "wal-ca.crt"},
        ]}}, sources)
        guard_sources = volumes["openbao-workload"]["projected"]["sources"]
        self.assertFalse(any("serviceAccountToken" in s and not s["serviceAccountToken"].get("audience")
                             for s in guard_sources))
        self.assertFalse(any(s.get("configMap", {}).get("name") == "kube-root-ca.crt" for s in guard_sources))
        self.assertIn({"serviceAccountToken": {"expirationSeconds": 600, "path": "kube-token"}},
                      volumes["workload-delivery"]["projected"]["sources"])
        api_labels = {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}
        self.assertIn({"to": [{"podSelector": {"matchLabels": api_labels}}],
                       "ports": [{"protocol": "TCP", "port": 11443}]},
                      rendered["NetworkPolicy", "iori-proxy"]["spec"]["egress"])
        self.verify_infrastructure_workload_observations(rendered, node, kubernetes_mount="observations")

    def verify_infrastructure_workload_observations(self, rendered, node, *, kubernetes_mount, database_component=None):
        config = json.loads(rendered["ConfigMap", "iori-api-config"]["data"]["config.json"])
        observations = {"nodeName": node}
        if database_component is not None:
            observations["databaseComponent"] = database_component
        self.assertEqual(config["workloadObservations"], observations)
        projection = config["vaultProjectionAuthority"]
        self.assertIn("spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api", projection["callerUris"])
        self.assertEqual(projection["listen"]["address"], ":11443")
        self.assertEqual(rendered["Service", "iori-api-projection"]["spec"]["ports"], [
            {"name": "projection", "port": 11443, "targetPort": "projection", "protocol": "TCP"},
            {"name": "acl-projection", "port": 11444, "targetPort": "acl-projection", "protocol": "TCP"},
        ])
        acl = rendered["Deployment", "iori-acl-controller"]["spec"]
        peer = {"podSelector": {"matchLabels": acl["selector"]["matchLabels"]}}
        ingress = rendered["NetworkPolicy", "iori-api"]["spec"]["ingress"]
        acl_port = {"port": 11444, "protocol": "TCP"}
        self.assertEqual([rule for rule in ingress if peer in rule["from"] or acl_port in rule["ports"]],
                         [{"from": [peer], "ports": [acl_port]}])
        self.assertEqual(projection["aclFederation"]["audience"],
                         "https://iori-api-projection.prt-iori.svc.cluster.local:11444")
        api = rendered["Deployment", "iori-api"]["spec"]["template"]["spec"]
        volumes = {v["name"]: v for v in api["volumes"]}
        tls = {(kind, ref["name"], item["key"], f'/var/run/iori/api/{item["path"]}')
               for source in volumes["material"]["projected"]["sources"]
               for kind, ref in source.items() for item in ref.get("items", [])}
        self.assertIn(("secret", "tls-iori-api-server", "tls.crt", projection["listen"]["certificateFile"]), tls)
        self.assertIn(("configMap", "trust-candidate-client", "ca.crt", projection["listen"]["clientCAFile"]), tls)
        self.assertEqual(volumes["infrastructure-control-input"]["projected"]["sources"][0], {
            "configMap": {"name": "iori-api-config", "items": [{"key": "config.json", "path": "config.json"}]},
        })
        proxy_template = rendered["Deployment", "iori-proxy"]["spec"]["template"]
        proxy = proxy_template["metadata"]["labels"]
        policy = rendered["NetworkPolicy", "iori-api"]["spec"]["ingress"]
        self.assertTrue(any(all(proxy.get(k) == v for k, v in peer["podSelector"]["matchLabels"].items())
                            for rule in policy if {"protocol": "TCP", "port": 11443} in rule["ports"]
                            for peer in rule["from"] if "podSelector" in peer and "namespaceSelector" not in peer))
        proxy_pod = proxy_template["spec"]
        proxy_container, = [c for c in proxy_pod["containers"] if c["name"] == "iori-proxy"]
        fence_mount = "/var/run/iori/workload-fence-readback"
        fence_config_file = f"{fence_mount}/config.json"
        self.assertEqual([m for m in proxy_container["volumeMounts"]
                          if m["name"] == "kubernetes" or m["mountPath"] == fence_mount], [
            {"name": "kubernetes", "mountPath": fence_mount, "readOnly": True},
        ])
        for volume_name, material_prefix in (
            ("kubernetes", "iori-workload-fence-readback-material-"),
            ("openbao-workload", "iori-vault-workload-route-material-"),
            ("workload-delivery", "iori-workload-delivery-owner-material-"),
        ):
            volume, = [v for v in proxy_pod["volumes"] if v["name"] == volume_name]
            (kind, name, key), = [(kind, ref["name"], item["key"])
                                  for source in volume["projected"]["sources"] for kind, ref in source.items()
                                  for item in ref.get("items", []) if item["path"] == "config.json"]
            self.assertEqual((kind, key), ("configMap", "config.json"))
            self.assertTrue(name.startswith(material_prefix))
            raw_config = rendered["ConfigMap", name]["data"][key]
            profile = json.loads(raw_config)
            if volume_name == "kubernetes":
                self.assertEqual(profile["controllerObservations"]["nodeName"], node)
            else:
                self.assertNotIn("kubernetes", profile["nativeObservation"])
                if volume_name == "workload-delivery":
                    review = profile["tokenReview"]
                    self.assertEqual(review["credentialFile"], "/var/run/iori/workload-delivery-owner/kube-token")
                    self.assertEqual(review["caFile"], "/var/run/iori/workload-delivery-owner/kube-ca.crt")
                    self.assertEqual(review["origin"], "https://172.19.0.2:6443")
                self.assertEqual(profile["nativeObservation"]["workloadFenceConfigFile"], fence_config_file)
                self.assertEqual(raw_config.count('"workloadFenceConfigFile"'), 1)
                self.assertEqual(raw_config.count(f'"{fence_config_file}"'), 1)
                self.assertNotIn('"controllerObservations"', raw_config)
        for component in api["containers"]:
            self.assertEqual(any(m["name"] == kubernetes_mount for m in component["volumeMounts"]),
                             component["name"] == "iori-infrastructure-controller")
            self.assertIn("/run/iori/control", {m["mountPath"] for m in component["volumeMounts"]})
        self.assertIn({"serviceAccountToken": {"expirationSeconds": 600, "path": "token"}},
                      volumes[kubernetes_mount]["projected"]["sources"])
        role = "iori-workload-fence-observations"
        binding = rendered["ClusterRoleBinding", role]
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role})
        self.assertEqual(binding["subjects"], [
            {"kind": "ServiceAccount", "name": api["serviceAccountName"], "namespace": "prt-iori"},
        ])
        self.assertEqual(rendered["ClusterRole", role]["rules"], [
            {"apiGroups": [""], "resources": ["nodes"], "resourceNames": [node], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["namespaces", "serviceaccounts", "configmaps"], "verbs": ["get"]},
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]},
            {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["get", "list"]},
        ])

    def verify_job_observer_rbac(self, rendered, *, enabled):
        def bound_rules(account, binding_kinds):
            identities = {
                ("ServiceAccount", account, "prt-iori"),
                ("User", f"system:serviceaccount:prt-iori:{account}", ""),
                ("Group", "system:serviceaccounts:prt-iori", ""),
                ("Group", "system:serviceaccounts", ""),
                ("Group", "system:authenticated", ""),
            }
            return [rule for (kind, _), obj in rendered.items() if kind in binding_kinds
                    and any((s["kind"], s["name"], s.get("namespace", "")) in identities for s in obj.get("subjects", []))
                    for rule in rendered[obj["roleRef"]["kind"], obj["roleRef"]["name"]]["rules"]]

        def can_access(rule, group, resource, verb, name=""):
            return all(value in options or "*" in options for value, options in (
                (group, rule.get("apiGroups", [])), (resource, rule.get("resources", [])), (verb, rule["verbs"]))) and (
                name is None or not rule.get("resourceNames") or name in rule["resourceNames"])

        proxy = bound_rules("iori-proxy", ("ClusterRoleBinding",))
        controller = bound_rules("iori-controller", ("ClusterRoleBinding",))
        for kind in ("ClusterRole", "ClusterRoleBinding"):
            self.assertNotIn((kind, "iori-workload-observer"), rendered)
            self.assertNotIn((kind, "iori-workload-fence-readback"), rendered)
        proxy_rules = bound_rules("iori-proxy", ("ClusterRoleBinding", "RoleBinding"))
        for group, resource in (("", "pods"), ("", "namespaces"), ("", "serviceaccounts"), ("", "configmaps"),
                                ("apps", "deployments"), ("apps", "replicasets")):
            for verb in ("get", "list", "watch"):
                self.assertFalse(any(can_access(rule, group, resource, verb, name=None) for rule in proxy_rules),
                                 f"iori-proxy can {verb} {resource} via a rendered binding")
        node = rendered["Deployment", "iori-proxy"]["spec"]["template"]["spec"]["nodeSelector"]["kubernetes.io/hostname"]
        self.assertFalse(any(can_access(rule, "", "nodes", "get", node) for rule in proxy))
        self.assertEqual([rule for rule in controller if can_access(rule, "", "nodes", "get", node)], [
            {"apiGroups": [""], "resources": ["nodes"], "resourceNames": [node], "verbs": ["get"]},
        ])
        for resource in JOB_WEBHOOK_RESOURCES:
            self.assertFalse(any(can_access(rule, "admissionregistration.k8s.io", resource, "get", JOB_WEBHOOK)
                                 for rule in proxy))
            self.assertFalse(any(can_access(rule, "admissionregistration.k8s.io", resource, verb, name)
                                 for rule in proxy for verb in ("list", "watch") for name in ("", JOB_WEBHOOK)))
            self.assertEqual([rule for rule in controller
                              if can_access(rule, "admissionregistration.k8s.io", resource, "get", JOB_WEBHOOK)], [{
                "apiGroups": ["admissionregistration.k8s.io"], "resources": list(JOB_WEBHOOK_RESOURCES),
                "resourceNames": [JOB_WEBHOOK], "verbs": ["get"],
            }] if enabled else [])
        for resource, name in (("namespaces", "acc0123456789abcdefg"),
                               ("serviceaccounts", "iap-0123456789abcdefg"), ("serviceaccounts", "job-controller")):
            self.assertTrue(any(can_access(rule, "", resource, "get", name) for rule in controller))
        self.assertTrue(any(can_access(rule, "apps", "deployments", "get", "ien-0123456789abcdefg")
                            for rule in controller))
        self.assertTrue(any(can_access(rule, "authentication.k8s.io", "tokenreviews", "create") for rule in proxy))

    def verify_admission_coverage(self, rendered, activation, controller_ca_file):
        self.assertNotIn("admissionCaFile", activation)
        self.assertEqual(self.admission_ca_sources(rendered, "iori-proxy"), [])
        self.assertEqual(self.admission_ca_sources(rendered, "iori-controller"), [
            (controller_ca_file, "configMap", "trust-native-admission-server", "ca.crt", True),
        ])
        certificate = rendered["Certificate", "tls-iori-controller-admission-server"]
        self.assertEqual(certificate["spec"]["issuerRef"]["name"], "bao-native-admission")
        issuer = rendered["Issuer", "bao-native-admission"]
        self.assertEqual(issuer["spec"]["vault"]["path"], "pki-native-admission-server/sign/native-admission")
        fixture = {"activation": activation, "creator": self.server.documents[CREATOR_PATH]}
        for mode in ("validating", "mutating"):
            document = rendered[f"{mode.capitalize()}WebhookConfiguration", JOB_WEBHOOK]
            self.assertEqual(document["metadata"]["annotations"]["cert-manager.io/inject-ca-from"],
                             f"prt-iori/{certificate['metadata']['name']}")
            fixture[mode] = document
        self.export("IORI_TEST_NATIVE_JOB_PROFILE_DIR", {"native-job-admission": fixture})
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
        bao = self.render_migration_openbao()
        instances = v3_resources["NetworkPolicy", "prt-cnpg", "iori-cnpg-instances"]["spec"]
        self.assertEqual(instances["policyTypes"], ["Ingress"])
        self.assertEqual(instances["podSelector"], {"matchLabels": {"cnpg.io/podRole": "instance"}})
        self.install_cnpg()
        self.install_openbao()
        install_d5_admission_guards(self.server.documents)
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True}
        original = self.render_database_qualification(values)
        self.verify_job_observer_rbac(original, enabled=True)
        node = original["Deployment", "iori-proxy"]["spec"]["template"]["spec"]["nodeSelector"]["kubernetes.io/hostname"]
        self.verify_infrastructure_workload_observations(original, node, kubernetes_mount="cnpg-writer-fence",
                                                        database_component="app")
        original_delivery = self.delivery_config(original)
        self.assertNotIn("nativeJobMigration", original_delivery)
        self.assertNotIn(("NetworkPolicy", "iori-cnpg-migration-broker"), original)
        no_migration_api = json.loads(original["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertNotIn("migrationObservations", no_migration_api["cnpgKindWriterFence"])
        self.export("IORI_TEST_NATIVE_JOB_CNPG_PROFILE_DIR", {"fence-infrastructure-cnpg": no_migration_api})
        self.assertNotIn("'batch.kubernetes.io/controller-uid'", original["ValidatingAdmissionPolicy", CNPG_INGRESS]["spec"]["validations"][0]["expression"])

        self.install_cnpg_migration(v3_resources)
        self.install_migration_custody_policies(v3_resources, bao)
        rendered = self.render_database_qualification(values)
        self.verify_job_observer_rbac(rendered, enabled=True)
        self.assert_cnpg_ingress_ownership(original)
        self.assert_cnpg_ingress_ownership(rendered, migration=True)
        policy = rendered["ValidatingAdmissionPolicy", CNPG_INGRESS]
        expression = policy["spec"]["validations"][0]["expression"]
        self.assertIn("'batch.kubernetes.io/controller-uid'", expression)
        self.assertIn("'iori.pro-robotech.io/database-network'", expression)
        self.export("IORI_TEST_NATIVE_JOB_POLICY_DIR", {
            "workload-ingress": original["ValidatingAdmissionPolicy", CNPG_INGRESS], "migration-ingress": policy,
        })

        delivery = self.delivery_config(rendered)
        cfg = delivery["nativeJobMigration"]
        self.assertEqual(cfg["lease"]["wal"], delivery["nativeObservation"]["wal"])
        self.assertEqual(cfg["lease"]["database"]["dsnFile"], "/var/run/iori/job-migration/migration.dsn")
        db_mount = "/var/run/iori/database-workload"
        self.assertEqual(cfg["cnpgFile"], f"{db_mount}/cnpg.json")
        self.assertEqual(cfg["approvalKeyFile"], f"{db_mount}/{APPROVAL_KEY}")
        self.assertEqual(cfg["leaseWALPeerSpkiFile"], f"{db_mount}/iori-proxy-server.spki.sha256")
        self.assertNotIn("databaseProof", cfg)
        self.assertNotIn("capture", cfg)
        self.assertIn("brokerHolder", cfg)
        proof = cfg["centralDatabaseProof"]
        migration_api = json.loads(rendered["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertIs(migration_api["cnpgKindWriterFence"]["migrationObservations"], True)
        self.assertEqual(proof["owner"]["origin"], "https://iori-api-projection.prt-iori.svc.cluster.local:11443")
        self.assertEqual(proof["owner"]["peerUri"], "spiffe://iori-kind.local/owners/iori-api")
        self.assertEqual(proof["owner"]["tls"], cfg["stage"]["owner"]["tls"])
        self.assertEqual(set(proof), {"owner", "peerSpkiSha256File"})
        self.assertEqual(proof["peerSpkiSha256File"], NATIVE["CENTRAL_PROJECTION_PIN_FILE"])
        self.assertEqual(cfg["stage"]["owner"]["tls"]["certificateFile"], f"{db_mount}/verifier.crt")
        self.assertEqual(cfg["openBaoServerSpkiSha256"], NATIVE["pin"]("openbao-server"))
        self.assertEqual(cfg["stage"]["peerSpkiSha256"], NATIVE["pin"]("openbao-platform-database-server"))
        proxy = rendered["NetworkPolicy", "iori-proxy"]["spec"]
        self.assertFalse(any(p["port"] == 18447 for r in proxy["egress"] for p in r.get("ports", [])))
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

        bao = self.render_migration_openbao()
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
        policy = cnpg["NetworkPolicy", "prt-cnpg", "iori-cnpg-migration-broker"]
        expected_peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-cnpg"}},
                         "podSelector": {"matchLabels": {"app.kubernetes.io/name": capture, "app.kubernetes.io/instance": "cnpg"}}}
        self.assertEqual(policy["spec"]["ingress"], [{"from": [expected_peer], "ports": [{"port": 5432, "protocol": "TCP"}]}])
        self.assertIn({"from": [expected_peer], "ports": [{"port": 8200, "protocol": "TCP"}]},
                      bao["NetworkPolicy", "openbao-native-audit"]["spec"]["ingress"])
        values["databaseOrder"] = {"nativeRuntime": True, "managedQualification": True, "kindWriterFence": True,
                                   "migrationBrokerCustody": True}
        paths = self.install_migration_custody_policies(cnpg, bao)
        rendered = self.render_database_qualification(values)
        self.assertNotIn(("NetworkPolicy", "iori-cnpg-migration-broker"), rendered)
        delivery = self.delivery_config(rendered)["nativeJobMigration"]
        self.assertNotIn("capture", delivery)
        proxy = rendered["NetworkPolicy", "iori-proxy"]["spec"]
        self.assertFalse(any(p["port"] == 18447 for r in proxy["egress"] for p in r.get("ports", [])))
        capture_ingress = cnpg["NetworkPolicy", "prt-cnpg", capture]["spec"]["ingress"]
        readers, = [r["from"] for r in capture_ingress if any(p["port"] == 18447 for p in r["ports"])]
        self.assertEqual([s["podSelector"]["matchLabels"]["app.kubernetes.io/name"] for s in readers], ["iori-controller"])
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
        for path in paths:
            installed = self.server.documents.pop(path)
            name, namespace = installed["metadata"]["name"], installed["metadata"]["namespace"]
            self.render_database_qualification(values, error=f"migrationBrokerCustody requires the installed {namespace}/{name} policy")
            self.server.documents[path] = installed
        values["databaseOrder"]["migrationBrokerCustody"] = False
        self.render_database_qualification(values, error="native CNPG migrations require databaseOrder.migrationBrokerCustody")
        values["nativeJobs"]["enabled"] = False
        disabled = self.render_database_qualification(values)
        self.assertNotIn("nativeJobMigration", self.delivery_config(disabled))
        self.assertNotIn(("NetworkPolicy", "iori-cnpg-migration-broker"), disabled)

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
        self.assertEqual(sum(item["kind"] == "Certificate" for item in accepted), 88)
        self.assertEqual(sum(item["kind"] == "Issuer" for item in accepted), 91)
        names = {item["metadata"]["name"] for item in system}
        self.assertIn("tls-openbao-bootstrap-server", names)
        self.assertTrue(names.isdisjoint({"tls-openbao-bootstrap-ca", "iori-kind-openbao-ca",
                                        "tls-iori-acl-controller-to-proxy-client"}))
        for removed in ("tls-iori-database-reference-to-kaname-client", "bao-d5-reference-kaname",
                        "tls-openbao-platform-to-iori-postgres-client", APPROVAL_SECRET,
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
        profiles.acceptance.verify_admission_bundles(configs, "root", native_cnpg_ingress=True)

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
        base_pins = [
            "iori-api-to-proxy-client.spki.sha256", "iori-controller-to-proxy-client.spki.sha256",
            "iori-proxy-internal-client.spki.sha256",
            "api-route-proof.ed25519", "vault-projection-proof-signing.ed25519", "delivery-proof.ed25519",
            "workload-owner.ed25519",
        ]
        approval = {"configMap": {"name": "iori-certificates-public",
                                  "items": [{"key": APPROVAL_KEY, "path": APPROVAL_KEY}]}}
        migration_mounts = {"iori-api": "/var/run/iori/database-migration-approval",
                            "iori-controller": "/var/run/iori/controller",
                            "iori-proxy": "/var/run/iori/database-workload"}
        for name, path in migration_mounts.items():
            pod = rendered["Deployment", name]["spec"]["template"]["spec"]
            volumes = {v["name"]: v for v in pod["volumes"]}
            public_pins = volumes["iori-public-pins"]
            expected = base_pins
            if name == "iori-controller":
                expected = base_pins + ["job-owner.ed25519"]
            if name == "iori-api":
                expected = base_pins + ["iori-controller-database-provider-server.spki.sha256", "job-owner.ed25519"]
            config_maps = public_pins.get("projected", {}).get("sources", [public_pins])
            with self.subTest(workload=name):
                self.assertCountEqual([item["path"] for record in config_maps
                                       for item in record["configMap"]["items"]], expected)
                container, = [c for c in pod["containers"] if c["name"] == name]
                mount, = [m for m in container["volumeMounts"] if m["mountPath"] == path]
                self.assertTrue(mount["readOnly"])
                self.assertIn(approval, volumes[mount["name"]]["projected"]["sources"])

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
