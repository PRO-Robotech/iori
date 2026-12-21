# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the managed CNPG Kind auditor with an isolated Kubernetes API."""

from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess
import unittest

import yaml


spec = spec_from_file_location("namespace_chart_tests", Path(__file__).with_name("test-namespace-charts.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)

NAMESPACE = "prt-cnpg"
CAPTURE = "iori-cnpg-qualification-capture"
AUDIT_ROLE = "iori-cnpg-kind-audit"
NODE = "iori-rollout-control-plane"
NODE_UID = "6e10d381-be99-4300-9e7b-2bd7acda5232"
MIRROR = f"kube-apiserver-{NODE}"
MIRROR_UID = "9357e202-59a3-4fbc-be29-c1fa293cbea9"
ADDRESS = "172.18.0.2"
MIRROR_PATH = f"/api/v1/namespaces/kube-system/pods/{MIRROR}"
MOUNT = "/var/run/iori/cnpg-native-audit"


class KindCNPGChartTests(fixture.NamespaceChartTests):
    def install_kind_control_plane(self):
        # The inherited namespace tests start from their own public CA profile.
        # Only the database fixture installs the managed auditor and its CA.
        if hasattr(self, "node"):
            return
        documents = self.server.documents
        pki = fixture.install_pki(documents, self.database_inventory)
        pki["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        resources = documents["/api/v1"]["resources"]
        resources.extend(fixture.fixture.discovery("v1", [("nodes", "Node", False)])["resources"])
        if not any(resource["name"] == "pods" for resource in resources):
            resources.extend(fixture.fixture.discovery("v1", [("pods", "Pod", True)])["resources"])
        self.node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": NODE, "uid": NODE_UID,
                     "labels": {"node-role.kubernetes.io/control-plane": "", "kubernetes.io/hostname": NODE}},
                     "status": {"addresses": [{"type": "InternalIP", "address": ADDRESS}]}}
        self.mirror = {"apiVersion": "v1", "kind": "Pod",
                       "metadata": {"name": MIRROR, "namespace": "kube-system", "uid": MIRROR_UID,
                                    "labels": {"component": "kube-apiserver"},
                                    "annotations": {"kubernetes.io/config.source": "file", "kubernetes.io/config.mirror": "static-pod"}},
                       "spec": {"nodeName": NODE}, "status": {"hostIP": ADDRESS, "phase": "Running"}}
        documents["/api/v1/nodes"] = {"apiVersion": "v1", "kind": "NodeList", "items": [self.node]}
        documents[MIRROR_PATH] = self.mirror

    def render_kind_mode(self, *, kind_audit=True, legacy=False, migration_holder=None, error=None):
        self.install_kind_control_plane()
        item = fixture.PLAN["cnpg"]
        path = Path(self.work.name) / item.archive
        path.write_bytes(fixture.charts.package(fixture.SOURCE, item))
        overrides = Path(self.work.name) / "kind-audit-overrides.json"
        values = {"adapterImage": fixture.IMAGE, "managedQualification": {"enabled": True, "kindAudit": kind_audit}}
        if migration_holder is not None:
            values["managedQualification"]["migrationBrokerCustody"] = migration_holder
        if legacy:
            values["cnpgNativeAudit"] = {"enabled": True, "controlPlaneNode": NODE, "apiserverCIDR": f"{ADDRESS}/32",
                                         "lifecycleCIDR": "172.18.0.1/32"}
        overrides.write_text(json.dumps(values))
        result = subprocess.run(["helm", "template", item.release, str(path), "--namespace", NAMESPACE,
                                 "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
                                 "--kube-version", "1.37.0", "--values", str(overrides)],
                                text=True, capture_output=True, timeout=30)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        objects = {}
        for doc in yaml.load_all(result.stdout, Loader=yaml.CSafeLoader):
            if doc:
                key = (doc["kind"], doc["metadata"].get("namespace", NAMESPACE), doc["metadata"]["name"])
                self.assertNotIn(key, objects)
                objects[key] = doc
        return objects

    def render_migration_openbao(self):
        environment = {"IORI_CERTIFICATE_PROFILE": "iori-database", "IORI_NATIVE_JOBS": "true",
                       "IORI_NATIVE_MIGRATION_BROKER": "true"}
        return self.render_openbao("iori-database", openbao={"ioriAdapterImage": fixture.IMAGE,
                                                           "server": {"extraEnvironmentVars": environment}})

    def install_migration_custody_policies(self, cnpg, openbao):
        api, group, version = "/apis/networking.k8s.io/v1", "networking.k8s.io", "v1"
        documents = self.server.documents
        if api not in documents:
            discovery = {"groupVersion": f"{group}/{version}", "version": version}
            documents["/apis"]["groups"].append({"name": group, "versions": [discovery], "preferredVersion": discovery})
            documents[api] = fixture.fixture.discovery(f"{group}/{version}", [("networkpolicies", "NetworkPolicy", True)])
        paths = []
        for policy in (cnpg["NetworkPolicy", NAMESPACE, "iori-cnpg-migration-broker"],
                       openbao["NetworkPolicy", "openbao-native-audit"]):
            installed = deepcopy(policy)
            meta = installed["metadata"]
            name, namespace = meta["name"], meta["namespace"]
            path = f"{api}/namespaces/{namespace}/networkpolicies/{name}"
            meta.setdefault("annotations", {}).update({"meta.helm.sh/release-name": namespace[4:], "meta.helm.sh/release-namespace": namespace})
            meta["labels"] = {"app.kubernetes.io/managed-by": "Helm"}
            meta["uid"] = fixture.fixture.UID
            documents[path] = installed
            paths.append(path)
        return paths

    def test_kind_audit_uses_the_live_control_plane_and_only_public_host_files(self):
        baseline = self.render_kind_mode(kind_audit=False)
        resources = self.render_kind_mode()
        order = resources["ConfigMap", NAMESPACE, "iori-cnpg-qualification-profile"]["data"]
        profile = json.loads(order["installation-profile.json"])
        postgres = yaml.safe_load((fixture.SOURCE / "deploy/platform/iori/values.yaml").read_text())["postgresql"]
        self.assertEqual(profile, {"OperatorImage": profile["OperatorImage"], "PostgresImage": postgres["image"],
                                   "StorageClass": postgres["storageClass"], "StorageGiB": 2, "CPURequestMilli": 100,
                                   "CPULimitMilli": 1000, "MemoryRequestMiB": 128, "MemoryLimitMiB": 512})
        self.assertRegex(profile["OperatorImage"], r":1\.31\.0@sha256:[a-f0-9]{64}$")
        self.assertIn("/api/v1/nodes", self.server.requests)
        self.assertIn(MIRROR_PATH, self.server.requests)
        self.assertEqual({key for key in resources if key[0] in {"Secret", "Job"}},
                         {key for key in baseline if key[0] in {"Secret", "Job"}})
        self.assertIn(("ServiceAccount", NAMESPACE, CAPTURE), baseline)
        self.assertNotIn(("Deployment", NAMESPACE, CAPTURE), baseline)
        config = resources["ConfigMap", NAMESPACE, "iori-cnpg-kind-audit-config"]
        self.assertTrue(config["immutable"])
        self.assertEqual(json.loads(config["data"]["authority.json"]), {
            "version": 2, "kind": {"node": NODE, "nodeUid": NODE_UID, "address": ADDRESS, "podUid": MIRROR_UID},
        })
        issuer = resources["Issuer", NAMESPACE, "bao-iori-cnpg-tenant-server"]
        issuer_spec = json.dumps(issuer["spec"], sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(json.loads(config["data"]["tenant-pki.json"]), {
            "caSha256": sha256(self.pki["data"]["root.crt"].encode()).hexdigest(),
            "issuerSpecSha256": sha256(issuer_spec).hexdigest(),
        })
        self.assertEqual(resources["Service", NAMESPACE, CAPTURE]["spec"]["ports"], [
            {"name": "reader", "targetPort": "reader", "port": 18447, "protocol": "TCP"},
        ])
        pod = resources["Deployment", NAMESPACE, CAPTURE]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], CAPTURE)
        self.assertFalse(pod["automountServiceAccountToken"])
        container, = pod["containers"]
        self.assertEqual(container["args"], ["cnpg-audit-cut", "--config", f"{MOUNT}/config/authority.json"])
        conf = next(volume["configMap"] for volume in pod["volumes"] if volume["name"] == "config")
        self.assertEqual(conf["items"], [{"key": "authority.json", "path": "authority.json"},
                                         {"key": "tenant-pki.json", "path": "tenant-pki.json"}])
        self.assertEqual([port["containerPort"] for port in container["ports"]], [18447, 18081])
        self.assertEqual(pod["securityContext"]["runAsUser"], 0)
        self.assertEqual(container["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        mounts = {mount["name"]: (mount["mountPath"], mount["readOnly"]) for mount in container["volumeMounts"]}
        host = {volume["name"]: volume["hostPath"]["path"] for volume in pod["volumes"] if "hostPath" in volume}
        self.assertEqual(set(host.values()), {"/var/log/iori-cnpg-audit/private", "/etc/kubernetes/pki/apiserver.crt",
                                              "/etc/kubernetes/iori-registry/cnpg-audit-policy.yaml"})
        self.assertTrue(all(mounts[name] == (path, True) for name, path in host.items()))
        projections = {volume["name"]: volume["projected"]["sources"] for volume in pod["volumes"] if "projected" in volume}
        self.assertEqual([source["serviceAccountToken"]["path"] for source in projections["qualifier"] if "serviceAccountToken" in source],
                         ["token", "profile-reader.token"])
        pins, = projections["qualification-pins"]
        self.assertTrue(pins["configMap"]["optional"])
        self.assertEqual({item["key"] for item in pins["configMap"]["items"]}, {
            "reader.spki.sha256", "verifier.spki.sha256", "target-server.spki.sha256", "wal-server.spki.sha256",
        })
        fence_pins, = projections["writer-fence-pins"]
        self.assertEqual(fence_pins["configMap"], {"name": "iori-cnpg-qualification-clients", "optional": True, "items": [
            {"key": "target-server.spki.sha256", "path": "target-server.spki.sha256"},
            {"key": "cnpg-operator-fence.ed25519", "path": "cnpg-operator-fence.ed25519"},
        ]})
        new_certs = {name for kind, ns, name in set(resources) - set(baseline) if kind == "Certificate" and ns == NAMESPACE}
        self.assertEqual(new_certs, {"tls-iori-cnpg-audit-reader-server", "tls-iori-cnpg-audit-cut-signer", "tls-iori-cnpg-guard-lease-signer"})
        lease = resources["Certificate", NAMESPACE, "tls-iori-cnpg-guard-lease-signer"]["spec"]
        self.assertEqual(lease["privateKey"], {"algorithm": "Ed25519", "encoding": "PKCS8", "rotationPolicy": "Never"})
        self.assertEqual(lease["issuerRef"]["name"], "bao-iori-cnpg-guard-lease-signing")

    def test_kind_audit_limits_rbac_and_network(self):
        resources = self.render_kind_mode()
        expected_names = {
            NAMESPACE: {"iori-cnpg-native-audit-epoch", "iori-cnpg-qualification-public", "iori-cnpg-qualification-profile", CAPTURE, "cnpg",
                        "iori-cnpg-server-ca", "bao-iori-cnpg-tenant-server"},
            "prt-openbao": {"openbao-database-v2-public", "openbao-database-v2-endpoints", "openbao-platform-controller"},
            "kube-system": {MIRROR},
        }
        self.assertNotIn(("Role", "prt-iori", AUDIT_ROLE), resources)
        self.assertNotIn(("RoleBinding", "prt-iori", AUDIT_ROLE), resources)
        for namespace, names in expected_names.items():
            role = resources["Role", namespace, AUDIT_ROLE]
            binding = resources["RoleBinding", namespace, AUDIT_ROLE]
            self.assertEqual({name for rule in role["rules"] for name in rule["resourceNames"]}, names)
            self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": CAPTURE, "namespace": NAMESPACE}])
            for rule in role["rules"]:
                allowed = ["get", "patch"] if set(rule["resourceNames"]) == {"iori-cnpg-native-audit-epoch", "iori-cnpg-qualification-public"} else ["get"]
                self.assertEqual(rule["verbs"], allowed)
        local = resources["Role", NAMESPACE, AUDIT_ROLE]["rules"]
        self.assertEqual([rule for rule in local if "secrets" in rule["resources"] or "issuers" in rule["resources"]], [
            {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["iori-cnpg-server-ca"], "verbs": ["get"]},
            {"apiGroups": ["cert-manager.io"], "resources": ["issuers"], "resourceNames": ["bao-iori-cnpg-tenant-server"], "verbs": ["get"]},
        ])
        self.assertEqual(resources["ClusterRole", NAMESPACE, AUDIT_ROLE]["rules"], [
            {"apiGroups": [""], "resources": ["namespaces"], "resourceNames": [NAMESPACE], "verbs": ["get"]},
            {"apiGroups": ["admissionregistration.k8s.io"], "resources": ["validatingwebhookconfigurations"], "verbs": ["list"]},
            {"apiGroups": ["admissionregistration.k8s.io"], "resources": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"],
             "resourceNames": ["iori-cnpg-runtime-password"], "verbs": ["get"]},
            {"nonResourceURLs": ["/metrics"], "verbs": ["get"]},
        ])
        policy = resources["NetworkPolicy", NAMESPACE, CAPTURE]["spec"]
        self.assertEqual({port["port"] for rule in policy["ingress"] for port in rule["ports"]}, {18447, 18081})
        readers, = [r["from"] for r in policy["ingress"] if any(p["port"] == 18447 for p in r["ports"])]
        self.assertEqual([p["podSelector"]["matchLabels"]["app.kubernetes.io/name"] for p in readers], ["iori-controller"])
        self.assertEqual({port["port"] for rule in policy["egress"] for port in rule["ports"]}, {53, 5432, 6443, 10443, 11443})
        self.assertIn({"to": [{"ipBlock": {"cidr": f"{ADDRESS}/32"}}], "ports": [{"protocol": "TCP", "port": 6443}]}, policy["egress"])
        for name in ("iori-cnpg-native-audit-epoch", "iori-cnpg-qualification-public"):
            record = resources["ConfigMap", NAMESPACE, name]
            self.assertFalse(record.get("data"))
            self.assertFalse(record.get("immutable"))
            self.assertEqual(record["metadata"]["annotations"]["meta.helm.sh/release-name"], "cnpg")

    def test_native_jobs_install_migration_issuers_bootstrap_and_custody(self):
        path = "/api/v1/namespaces/prt-openbao/configmaps/openbao-native-job-public"
        record = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
                  "metadata": {"name": "openbao-native-job-public", "namespace": "prt-openbao",
                               "uid": NODE_UID, "resourceVersion": "12",
                               "labels": {"app.kubernetes.io/managed-by": "Helm"},
                               "annotations": {"meta.helm.sh/release-name": "openbao",
                                               "meta.helm.sh/release-namespace": "prt-openbao"}},
                  "data": {"job-owner.ed25519": "B" + "A" * 42}}
        bootstrap = ("ConfigMap", NAMESPACE, "iori-cnpg-migration-bootstrap-v1")
        broker = ("NetworkPolicy", NAMESPACE, "iori-cnpg-migration-broker")
        holder = ("NetworkPolicy", NAMESPACE, "iori-cnpg-migration-holder")
        inactive = self.render_kind_mode(migration_holder=False)
        for key in (bootstrap, broker, holder):
            self.assertNotIn(key, inactive)
        self.server.documents[path] = record
        active = self.render_kind_mode()
        self.assertNotIn(bootstrap, self.render_kind_mode(kind_audit=False))
        self.assertEqual(active[broker]["metadata"]["annotations"]["iori.pro-robotech.io/migration-broker-custody"], "true")
        self.assertIn(holder, active)
        self.render_kind_mode(migration_holder=False, error="native CNPG migrations require managedQualification.migrationBrokerCustody")
        self.assertTrue(active[bootstrap]["immutable"])
        sql = (fixture.SOURCE / "internal/dbordereffect/cnpg_migration_bootstrap.sql").read_text()
        self.assertEqual(active[bootstrap]["data"], {"bootstrap.sql": sql})
        rule, = active["Role", NAMESPACE, "bao-certificates-tokenrequest"]["rules"]
        for role in ("iori-cnpg-replication-client", "iori-cnpg-migration-broker-client"):
            name = f"bao-{role}"
            self.assertIn(name, rule["resourceNames"])
            self.assertIn(("ServiceAccount", NAMESPACE, name), active)
            self.assertNotIn(("Certificate", NAMESPACE, f"tls-{role}"), active)
            issuer = active["Issuer", NAMESPACE, name]["spec"]["vault"]
            self.assertEqual(issuer["path"], f"pki-iori-postgres/sign/{role}")
            self.assertEqual(issuer["auth"]["kubernetes"]["role"], name)
        record["immutable"] = False
        self.render_kind_mode(error="requires the sealed OpenBao native Job installation")

    def test_kind_audit_refuses_conflicting_modes_and_unverified_control_plane(self):
        self.render_kind_mode(kind_audit="true", error="managedQualification.kindAudit must be a boolean")
        legacy = self.render_kind_mode(kind_audit=False, legacy=True)
        self.assertNotIn(("Certificate", NAMESPACE, "tls-iori-cnpg-guard-lease-signer"), legacy)
        self.assertNotIn(("ConfigMap", NAMESPACE, "iori-cnpg-kind-audit-config"), legacy)
        self.assertEqual({port["port"] for port in legacy["Service", NAMESPACE, CAPTURE]["spec"]["ports"]}, {18447, 18448, 18449})
        self.render_kind_mode(legacy=True, error="requires the managed cnpg release in prt-cnpg with cnpgNativeAudit disabled")
        self.mirror["status"]["hostIP"] = "172.18.0.9"
        self.render_kind_mode(error="requires the running kube-apiserver mirror and the control-plane IPv4 address")
        self.mirror["status"]["hostIP"] = ADDRESS
        self.mirror["metadata"]["annotations"]["kubernetes.io/config.source"] = "api"
        self.render_kind_mode(error="requires the running kube-apiserver mirror and the control-plane IPv4 address")
        self.mirror["metadata"]["annotations"]["kubernetes.io/config.source"] = "file"
        second = deepcopy(self.node)
        second["metadata"]["name"] = "second-control-plane"
        self.server.documents["/api/v1/nodes"]["items"].append(second)
        self.render_kind_mode(error="requires exactly one installed Kind control-plane Node")


if __name__ == "__main__":
    unittest.main(defaultTest=["KindCNPGChartTests.test_kind_audit_uses_the_live_control_plane_and_only_public_host_files",
                               "KindCNPGChartTests.test_kind_audit_limits_rbac_and_network",
                               "KindCNPGChartTests.test_native_jobs_install_migration_issuers_bootstrap_and_custody",
                               "KindCNPGChartTests.test_kind_audit_refuses_conflicting_modes_and_unverified_control_plane"])
