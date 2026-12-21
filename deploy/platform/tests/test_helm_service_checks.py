#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the installed-chart packages and check the Helm hook selection offline."""

from copy import deepcopy
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest

import yaml

import helm_service_checks as acceptance

REPO = Path(__file__).resolve().parents[3]
CHECKS = acceptance.CHECKS

AUDIENCE = "https://zot.prt-zot.svc.cluster.local:5000/acceptance"

sys.path.insert(0, str(REPO / "deploy/iori/tests"))
sys.path.insert(0, str(REPO / "scripts"))
import proxy as fixture  # noqa: E402
import trust_manager_fixture  # noqa: E402
import release_namespace_charts as charts  # noqa: E402


class StandaloneAcceptanceTest(unittest.TestCase):
    def test_copied_runner_starts_without_the_repo_or_site_packages(self):
        with TemporaryDirectory(prefix="iori-helm-service-checks.") as folder:
            script = Path(folder) / "helm_service_checks.py"
            shutil.copyfile(acceptance.__file__, script)
            result = subprocess.run([sys.executable, "-IBS", str(script), "--help"], cwd=folder,
                                    text=True, capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--accept", result.stdout)
        self.assertIn("--kube-context", result.stdout)


class ServiceHooksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        docs = cls.server.documents
        docs.pop("/api/v1/namespaces/prt-zot/configmaps/zot-ca", None)
        for group, members in {
            "apps/v1": [("daemonsets", "DaemonSet", True)],
            "batch/v1": [("jobs", "Job", True)],
            "trust.cert-manager.io/v1alpha1": [("bundles", "Bundle", False)],
            "discovery.k8s.io/v1": [("endpointslices", "EndpointSlice", True)],
            "gateway.networking.k8s.io/v1": [("gatewayclasses", "GatewayClass", False)],
            "apiextensions.k8s.io/v1": [("customresourcedefinitions", "CustomResourceDefinition", False)],
        }.items():
            path = f"/apis/{group}"
            if path in docs:
                docs[path]["resources"].extend(fixture.discovery(group, members)["resources"])
            else:
                name, version = group.split("/")
                version_doc = {"groupVersion": group, "version": version}
                docs["/apis"]["groups"].append({"name": name, "versions": [version_doc], "preferredVersion": version_doc})
                docs[path] = fixture.discovery(group, members)
        docs["/api/v1/namespaces/default/services/kubernetes"] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": "kubernetes", "namespace": "default"},
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.0.1",
                     "ports": [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}]},
        }
        slice_path = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"
        endpoint = {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
                    "metadata": {"name": "kubernetes", "namespace": "default", "labels": {"kubernetes.io/service-name": "kubernetes"}},
                    "endpoints": [{"addresses": ["172.18.0.2"], "conditions": {"ready": True}}],
                    "ports": [{"name": "https", "protocol": "TCP", "port": 6443}]}
        docs[slice_path + "/kubernetes"] = endpoint
        docs[slice_path] = {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSliceList", "items": [endpoint]}
        docs["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"name": "cert-manager", "namespace": "prt-cert-manager", "uid": fixture.UID},
        }
        docs["/apis/gateway.networking.k8s.io/v1/gatewayclasses/envoy"] = {
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
            "metadata": {"name": "envoy", "uid": fixture.UID, "generation": 2},
            "spec": {"controllerName": "gateway.envoyproxy.io/prt-envoy"},
            "status": {"conditions": [{"type": "Accepted", "status": "True", "observedGeneration": 2}]},
        }
        platform = REPO / charts.VENDOR / "bao-certificates/files"
        inventory = yaml.safe_load((platform / "inventory.yaml").read_text())
        active = yaml.safe_load((platform / "iori-base.yaml").read_text())
        pki = trust_manager_fixture.platform_anchors(inventory, active)
        trust_manager_fixture.install(docs, fixture.UID, pki)

        cls.rendered = {}
        cls.digest = "sha256:" + "b" * 64
        docs["/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config"] = {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"namespace": "prt-kaname", "name": "iori-kind-identity-config",
                         "labels": {"app.kubernetes.io/managed-by": "Helm"},
                         "annotations": {"meta.helm.sh/release-name": "kaname", "meta.helm.sh/release-namespace": "prt-kaname"}},
            "data": {"config.json": json.dumps({"version": 1, "apiServiceIp": "10.96.0.1",
                                                "apiEndpointIp": "172.18.0.2", "apiEndpointPort": 6443})},
        }
        overrides = {
            "openbao": ["--set-string", f"openbao.ioriAdapterImage={fixture.IMAGE}"],
            "zot": ["--set-string", f"carrierDigest={cls.digest}"],
            "application-publisher": ["--set-string", "source.registry=172.18.0.1:30555",
                                      "--set-string", f"source.caPEM={pki['root.crt']}"],
        }
        for item in charts.installations(REPO):
            if item.release not in overrides:
                continue
            data = charts.package(REPO, item)
            with tarfile.open(fileobj=BytesIO(data)) as archive:
                for vendor in item.dependencies:
                    upstream = (REPO / charts.VENDOR / vendor).read_bytes()
                    build = {charts.OPENBAO_ARCHIVE: charts.openbao_v78_dependency,
                             charts.ZOT_ARCHIVE: charts.zot_v78_dependency}.get(vendor)
                    expected = build(upstream) if build else upstream
                    if archive.extractfile(f"{item.chart}/charts/{vendor}").read() != expected:
                        raise AssertionError(f"the packaged {vendor} dependency changed")
            chart = Path(cls.work.name) / item.archive
            chart.write_bytes(data)
            command = ["helm", "template", item.release, str(chart), "--namespace", item.namespace,
                       "--dry-run=server", "--disable-openapi-validation", "--kubeconfig", str(cls.kubeconfig),
                       *overrides[item.release]]
            if item.release != "openbao":
                command.extend(["--set-string", f"adapterImage={fixture.IMAGE}"])
            if item.release == "zot":
                cls.zot_command = command
            elif item.release == "application-publisher":
                cls.application_publisher_command = command
            result = subprocess.run(command,
                                    env={**os.environ, "KUBECONFIG": "/dev/null", "KACHO_REMOTE_KUBECONFIG": "/dev/null"},
                                    text=True, capture_output=True, timeout=30, check=False)
            if result.returncode:
                raise RuntimeError(result.stderr)
            cls.rendered[item.release] = [resource for resource in yaml.safe_load_all(result.stdout) if resource]
            if item.release == "zot":
                for resource in cls.rendered["zot"]:
                    kind, name = resource["kind"], resource["metadata"]["name"]
                    if (kind, name) in {("Service", "zot"), ("ConfigMap", "iori-launch-publisher-config")}:
                        resource["metadata"].setdefault("namespace", "prt-zot")
                        resource["metadata"].update(uid=fixture.UID, resourceVersion="1")
                        docs[f"/api/v1/namespaces/prt-zot/{kind.lower()}s/{name}"] = resource

    def test_only_the_application_publisher_controller_can_publish_the_packaged_oci_layout(self):
        site = REPO / charts.VENDOR.parent
        node, = yaml.safe_load((site / "kind-openbao.yaml").read_text())["nodes"]
        path = "/opt/iori/oci/iori-launch-init"
        mount, = [m for m in node["extraMounts"] if m["containerPath"] == path]
        self.assertEqual(mount, {"hostPath": "../../../oci/iori-launch-init", "containerPath": path, "readOnly": True})
        self.assertEqual((site / mount["hostPath"]).resolve(), REPO / "oci/iori-launch-init")
        docs = {(r["kind"], r["metadata"]["name"]): r for r in self.rendered["zot"]}
        name = "iori-launch-publisher"
        config = docs["ConfigMap", name + "-config"]
        self.assertTrue(config["immutable"])
        self.assertEqual(config["data"], {"carrier-digest": self.digest})
        receipt = docs["ConfigMap", name]
        self.assertNotIn("data", receipt)
        self.assertNotIn("immutable", receipt)
        for kind in ("Job", "ServiceAccount", "Role", "RoleBinding", "NetworkPolicy"):
            self.assertNotIn((kind, name), docs)
        self.assertFalse(any(path in json.dumps(item) for item in docs.values()))
        role = "application-publisher-carrier-receipt"
        self.assertEqual(docs["Role", role]["rules"],
                         [{"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [name], "verbs": ["get", "patch"]}])
        self.assertEqual(docs["RoleBinding", role]["subjects"],
                         [{"kind": "ServiceAccount", "name": "application-publisher", "namespace": "prt-oci-publish"}])
        registry, = [json.loads(doc["data"]["config.json"]) for doc in docs.values()
                     if doc["kind"] == "ConfigMap" and "config.json" in doc.get("data", {})]
        auth = registry["http"]["auth"]["bearer"]["oidc"]
        issuer, = [item for item in auth if item["audiences"] == [
            "https://zot.prt-zot.svc.cluster.local:5000/platform-publisher"]]
        expressions = [item["expression"] for item in issuer["claimMapping"]["validations"]]
        self.assertIn("claims.sub == 'system:serviceaccount:prt-oci-publish:application-publisher'", expressions)
        self.assertTrue(all(":prt-zot:iori-launch-publisher" not in expr for expr in expressions))
        repositories = registry["http"]["accessControl"]["repositories"]
        self.assertEqual([name for name, acl in repositories.items() if any(
            "iori-platform-publisher" in policy.get("groups", []) for policy in acl.get("policies", []))],
            ["iori/system/iori-launch-init"])

        docs = {(r["kind"], r["metadata"]["name"]): r for r in self.rendered["application-publisher"]}
        name = "application-publisher"
        config = json.loads(docs["ConfigMap", name + "-config"]["data"]["server.json"])
        self.assertEqual(config["carrierDigest"], self.digest)
        self.assertEqual(config["adapterImage"], fixture.IMAGE)
        self.assertNotIn("toolingImage", config)
        deployment = docs["Deployment", name]["spec"]
        self.assertEqual((deployment["replicas"], deployment["strategy"]), (1, {"type": "Recreate"}))
        pod = deployment["template"]["spec"]
        self.assertNotIn("hostAliases", pod)
        self.assertEqual(pod["serviceAccountName"], name)
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertEqual([v for v in pod["volumes"] if "hostPath" in v],
                         [{"name": "carrier", "hostPath": {"path": path, "type": "Directory"}}])
        self.assertNotIn("initContainers", pod)
        main, = pod["containers"]
        self.assertEqual((main["image"], main["command"], main["args"]), (
            fixture.IMAGE, ["/iori-adapter"], ["application-publisher"]))
        self.assertEqual(main["readinessProbe"]["httpGet"], {"path": "/readyz", "port": "readiness"})
        self.assertNotIn(("Service", name), docs)
        self.assertEqual(main["ports"], [{"name": "readiness", "containerPort": 8080, "protocol": "TCP"}])
        self.assertEqual(docs["Role", name]["rules"], [
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["get", "create", "delete"]},
            {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["get", "create", "delete"]},
        ])
        for group, resource in (("", "serviceaccounts"), ("batch", "jobs")):
            guard = f"iori-application-import-{resource}-cleanup"
            policy = docs["ValidatingAdmissionPolicy", guard]["spec"]
            self.assertEqual(policy["failurePolicy"], "Fail")
            self.assertEqual(policy["matchConstraints"]["resourceRules"], [
                {"apiGroups": [group], "apiVersions": ["v1"], "resources": [resource],
                 "operations": ["DELETE"], "scope": "Namespaced"},
            ])
            self.assertEqual(docs["ValidatingAdmissionPolicyBinding", guard]["spec"], {
                "policyName": guard, "validationActions": ["Deny"],
                "matchResources": {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-oci-publish"}}},
            })
        self.assertEqual(main["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        })
        mounts = {m["name"]: m for m in main["volumeMounts"]}
        self.assertEqual(mounts["carrier"], {"name": "carrier", "mountPath": "/inputs/carrier",
                                            "readOnly": True, "recursiveReadOnly": "Enabled"})
        self.assertTrue(all(mount["readOnly"] for mount in mounts.values()))
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertFalse(any("emptyDir" in volume for volume in volumes.values()))
        self.assertEqual(mounts["import"], {"name": "import", "mountPath": "/inputs/import", "readOnly": True})
        self.assertEqual(volumes["import"]["projected"]["sources"], [
            {"secret": {"name": "tls-application-publisher-client",
                        "items": [{"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"}]}},
            {"configMap": {"name": "trust-backend-servers", "items": [{"key": "ca.crt", "path": "backend-ca.crt"}]}},
        ])
        self.assertEqual(volumes["carrier-signer"]["secret"]["secretName"], "tls-launch-publisher")
        self.assertNotIn("tls-application-publisher", [v["secret"]["secretName"] for v in volumes.values() if "secret" in v])
        self.assertEqual(volumes["application-signing-public"]["configMap"], {
            "name": "application-publisher-public", "items": [{"key": "publisher-public.pem", "path": "publisher-public.pem"}],
        })
        self.assertEqual(volumes["zot-identity"]["projected"]["sources"], [{"serviceAccountToken": {
            "path": "token", "audience": "https://zot.prt-zot.svc.cluster.local:5000/platform-publisher", "expirationSeconds": 600,
        }}])
        self.assertEqual([key for key, r in docs.items() if path in json.dumps(r)], [("Deployment", name)])
        rules = docs["NetworkPolicy", name]["spec"]
        self.assertEqual(rules["ingress"], [])
        self.assertCountEqual(rules["egress"], [
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
                     "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}}}],
             "ports": [{"protocol": "TCP", "port": 18443}]},
            {"to": [{"ipBlock": {"cidr": "172.18.0.2/32"}}], "ports": [{"protocol": "TCP", "port": 6443}]},
            {"to": [{"ipBlock": {"cidr": "10.96.0.50/32"}}, {
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-zot"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "zot", "app.kubernetes.io/instance": "zot"}}}],
             "ports": [{"protocol": "TCP", "port": 5000}]},
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
        ])

    def test_application_publisher_rejects_a_mutable_carrier_pin(self):
        path = "/api/v1/namespaces/prt-zot/configmaps/iori-launch-publisher-config"
        config = self.server.documents[path]
        self.server.documents[path] = {**config, "immutable": False}
        try:
            result = subprocess.run(self.application_publisher_command, text=True, capture_output=True, timeout=30,
                                    env={**os.environ, "KUBECONFIG": "/dev/null", "KACHO_REMOTE_KUBECONFIG": "/dev/null"})
        finally:
            self.server.documents[path] = config
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires the immutable Zot carrier digest configuration", result.stderr)

    def test_zot_rejects_malformed_pins_and_network_fallback(self):
        for value, reason in [
            ("carrierDigest=", "carrierDigest must be"),
            ("carrierDigest=sha256:" + "A" * 64, "carrierDigest must be"),
            ("carrierDigest=sha256:" + "b" * 63, "carrierDigest must be"),
            ("carrierDigest=registry.example/iori/iori-launch-init@" + self.digest, "carrierDigest must be"),
            ("source.ip=172.18.0.10", "accepts only the OCI layout"),
            ("carrierImage=external.example:5443/demo@" + self.digest, "accepts only the OCI layout"),
        ]:
            with self.subTest(value=value):
                result = subprocess.run([*self.zot_command, "--set-string", value],
                                        env={**os.environ, "KUBECONFIG": "/dev/null", "KACHO_REMOTE_KUBECONFIG": "/dev/null"},
                                        text=True, capture_output=True, timeout=30, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)

    def test_pins_test_hooks_and_limits_inputs_and_network(self):
        expected_args = {"iori-openbao-https-health": ["openbao"], "iori-zot-anonymous-authentication": ["zot-anonymous"],
                         "iori-zot-carrier-read": ["zot-reader", self.digest]}
        for release in CHECKS:
            docs = self.rendered[release]
            namespace = "prt-" + release
            hooks = {doc["metadata"]["name"]: doc for doc in docs
                     if doc["metadata"].get("annotations", {}).get("helm.sh/hook") == "test"}
            self.assertEqual(hooks.keys(), CHECKS[release].keys())
            self.assertEqual(len(hooks), sum("helm.sh/hook" in doc["metadata"].get("annotations", {})
                                             for doc in docs))
            for name in CHECKS[release]:
                with self.subTest(name=name):
                    doc = hooks[name]
                    pod, labels = doc["spec"], doc["metadata"]["labels"]
                    (container,) = pod["containers"]
                    self.assertEqual(doc["kind"], "Pod")
                    self.assertEqual(doc["metadata"]["namespace"], namespace)
                    self.assertIs(pod["automountServiceAccountToken"], False)
                    self.assertFalse(set(pod) & {"hostNetwork", "hostPID", "initContainers"})
                    self.assertEqual(container["args"], ["kind-service-check", *expected_args[name]])
                    self.assertEqual(container["image"], fixture.IMAGE)
                    self.assertFalse(set(container) & {"env", "envFrom", "command"})
                    self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                                   "capabilities": {"drop": ["ALL"]}})
                    reader = name == "iori-zot-carrier-read"
                    trust, key = ("trust-openbao-root" if release == "openbao" else "trust-zot-server"), "ca.crt"
                    volumes = [{"name": "ca", "configMap": {"name": trust, "items": [{"key": key, "path": "ca.crt"}]}}]
                    if reader:
                        volumes.append({"name": "identity", "projected": {"defaultMode": 0o440, "sources": [{"serviceAccountToken": {
                            "audience": AUDIENCE, "expirationSeconds": 600, "path": "token"}}]}})
                    self.assertEqual(pod["volumes"], volumes)
                    self.assertEqual(pod.get("serviceAccountName"), "zot-acceptance" if reader else None)
                    self.assertEqual(container["volumeMounts"], [
                        {"name": volume["name"], "mountPath": "/trust" if volume["name"] == "ca" else "/identity", "readOnly": True}
                        for volume in volumes
                    ])
                    policies = [resource["spec"] for resource in docs if resource["kind"] == "NetworkPolicy"
                                and resource["spec"]["podSelector"].get("matchLabels") == labels]
                    self.assertEqual(len(policies), 1)
                    self.assertEqual(policies[0]["ingress"], [])
                    server = {"app.kubernetes.io/name": release, "app.kubernetes.io/instance": release}
                    port = 5000
                    if release == "openbao":
                        server["component"], port = "server", 8200
                        ingress = next(resource["spec"]["ingress"] for resource in docs
                                       if resource["kind"] == "NetworkPolicy" and resource["metadata"]["name"] == "openbao-iori-ingress")
                        self.assertEqual([rule["ports"] for rule in ingress for client in rule.get("from", [])
                                          if client.keys() == {"podSelector"} and client["podSelector"]["matchLabels"].items() <= labels.items()],
                                         [[{"protocol": "TCP", "port": port}]])
                    self.assertEqual(policies[0]["egress"], [
                        {"to": [{"podSelector": {"matchLabels": server}}], "ports": [{"protocol": "TCP", "port": port}]},
                        {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                                 "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                         "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
                    ])
                    for service in (resource for resource in docs if resource["kind"] == "Service"):
                        selector = service["spec"].get("selector")
                        if selector:
                            self.assertFalse(selector.items() <= labels.items())

    def test_noop_stale_or_vendor_runs_cannot_pass_acceptance(self):
        release = "zot"
        hooks = [{"name": name, "path": f"iori-zot/templates/tests/{template}", "kind": "Pod", "events": ["test"]}
                 for name, template in CHECKS[release].items()]
        before = {"name": release, "namespace": "prt-zot", "info": {"status": "deployed"}, "version": 1, "hooks": hooks}
        after = deepcopy(before)
        success = {"phase": "Succeeded", "started_at": "2026-12-18T18:00:00Z", "completed_at": "2026-12-18T18:00:01Z"}
        for hook in after["hooks"]:
            hook["last_run"] = success.copy()
        acceptance.verify_test_run(release, before, after)
        with self.assertRaisesRegex(ValueError, "exactly the selected"):
            acceptance.verify_test_run(release, after, after)
        wrong = deepcopy(after)
        wrong["hooks"][0]["last_run"]["phase"] = "Failed"
        with self.assertRaisesRegex(ValueError, "fresh successful"):
            acceptance.verify_test_run(release, before, wrong)
        wrong = deepcopy(after)
        wrong["hooks"].append({"name": "zot-test-connection", "events": ["test"], "last_run": success.copy()})
        with self.assertRaisesRegex(ValueError, "unexpected Helm test"):
            acceptance.verify_test_run(release, before, wrong)
        with self.assertRaisesRegex(ValueError, "unexpected Helm test"):
            acceptance.test_hook_state(wrong, release)
        wrong = deepcopy(after)
        wrong["hooks"][0]["path"] = "iori-zot/charts/zot/templates/tests/test-connection.yaml"
        with self.assertRaisesRegex(ValueError, "missing parent Helm test"):
            acceptance.verify_test_run(release, before, wrong)


if __name__ == "__main__":
    unittest.main()
