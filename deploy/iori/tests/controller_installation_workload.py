#!/usr/bin/env python3
"""Render the explicit installation workload profile without a cluster."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import unittest

import yaml

from accept_openbao_kind import verify_managed_https_request_admission_route
import controller_issued as issued
import proxy as fixture


CHART = Path(__file__).resolve().parents[1]
NAMESPACE = "prt-iori"
CONTROLLER = "iori-controller"
MATERIAL = "/var/run/iori/controller"
KUBERNETES = "/var/run/iori/kubernetes"
API_AUDIENCE = "https://kubernetes.default.svc"
KANAME_ORIGIN = issued.KANAME_ISSUER
IMAGE = f"fixture.test/iori-controller@sha256:{'a' * 64}"
REVISION = "b" * 40
NATIVE_SERVICE = "iori-controller-native-create"
NATIVE_CERTIFICATE = "tls-iori-controller-admission-server"
NATIVE_LISTEN = {
    "address": ":9444",
    "certificateFile": f"{MATERIAL}/native-admission.crt",
    "keyFile": f"{MATERIAL}/native-admission.key",
}
NATIVE_VALUES = {"apiServerCIDR": "192.0.2.9/32"}
MANAGED_AUDIT = "/var/run/iori/managed-https-audit"
MANAGED_ROUTE_CA = "fixture-managed-route-ca"
GATEWAY_CLASS_UID = "10000000-1234-4234-8234-000000000001"
CERT_MANAGER_UID = "10000000-1234-4234-8234-000000000002"


CONFIG = {
    "version": 1,
    "installationId": "iori-mvp",
    "stateDirectory": "/var/lib/iori-controller/journal",
    "pollInterval": "5s",
    "timeout": "3s",
    "environments": [],
    "projectTemplates": [],
    "iori": {
        "accountId": "installation-account",
        "controllerId": "sva0123456789abcdefg",
        "privateAudience": issued.IORI_ORIGIN,
        "connection": issued.peer(issued.IORI_ORIGIN, "spiffe://iori-kind.local/owners/iori-api", "controller"),
        "federatedCredential": issued.federation(kube_origin="https://kube.fixture.test", kube_issuer=API_AUDIENCE),
    },
    "accountTemplate": {
        "installationProjects": True,
        "installationWorkload": {
            "clusterId": "cluster-fixture",
            "dormantImage": f"fixture.test/dormant@sha256:{'c' * 64}",
            "kubernetesAudience": API_AUDIENCE,
            "identityTokenFile": f"{KUBERNETES}/identity-token",
            "deploymentTokenFile": f"{KUBERNETES}/deployment-token",
        },
        "owners": [{
            "kind": "workloads",
            "targetId": "initial-workload",
            "workloadComponentId": "worker",
            "embeddedWorkload": {
                "kubernetesTokenFile": f"{KUBERNETES}/effect-token",
                "signer": {"issuer": "iori-workload-owner", "keyId": "v1"},
                "planOwner": issued.peer("https://plan.fixture.test", "spiffe://fixture.test/owner/plan",
                                         "controller-plan-owner", "plan-owner-ca.crt"),
                "wal": {"owner": issued.peer("https://iori-wal-owner.prt-iori.svc.cluster.local:443",
                                             "spiffe://iori-kind.local/owners/iori-proxy", "controller-wal")},
            },
        }],
    },
    "proofs": {"audience": "iori-assignment", "keys": [{
        "issuer": "iori-workload-owner", "keyId": "v1",
        "scopes": [{"kind": "workloads", "targetId": "initial-workload", "mechanism": "fenced_at_owner"}],
    }]},
}


class InstallationWorkloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        cls.chart = Path(cls.work.name) / "controller-chart"
        issued.controller_only_chart(CHART, cls.chart)

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        group = "admissionregistration.k8s.io/v1"
        self.server.documents[f"/apis/{group}"]["resources"].extend(fixture.discovery(group, [
            ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration", False),
            ("validatingwebhookconfigurations", "ValidatingWebhookConfiguration", False),
        ])["resources"])
        self.server.requests = []
        self.signers, self.cluster = issued.install_public_inputs(self.server.documents)
        self.external = {purpose: issued.external_trust(self.server.documents, purpose)
                         for purpose in ("planOwner", "ownerControl")}

    @staticmethod
    def material_resource(pod, resources):
        volume = next(volume for volume in pod["volumes"] if volume["name"] == "material")
        name = volume["projected"]["sources"][0]["configMap"]["name"]
        return next(doc for doc in resources.get("ConfigMaps", [resources["ConfigMap"]]) if doc["metadata"]["name"] == name)

    def render(self, config, error=None, materials=None, native_values=None, workload_journal=False, runtime_class=None,
               external=None, release="iori", managed_values=None):
        material_files = dict(materials or {})
        material_files["config.json"] = json.dumps(config)
        values = {
            "assignmentController": {
                "enabled": True,
                "image": IMAGE,
                "sourceRevision": REVISION,
                "federationAPIServer": {"cidr": "192.0.2.4/32", "port": 6443},
                "workloadJournal": {"enabled": workload_journal},
                "externalPeerTrust": self.external if external is None else external,
                "materialFiles": material_files,
                "egressPeers": [*issued.ISSUED_EGRESS, *issued.WORKLOAD_EGRESS],
            },
            "api": {"database": {"kindGenesis": True}},
            "walOwner": {"enabled": True, "allowedCallers": {"assignmentController": issued.WAL_CALLER}},
            "postgresql": {"enabled": False},
            "walAdmission": {"enabled": False},
        }
        if native_values is not None:
            values["assignmentController"]["nativeAdmission"] = native_values
        if managed_values is not None:
            values["assignmentController"]["managedHTTPS"] = managed_values
        if runtime_class is not None:
            values["nativeWorkloadRuntimeClass"] = runtime_class
        result = subprocess.run([
            "helm", "template", release, str(self.chart), "--namespace", NAMESPACE, "--values", "-",
            "--show-only", "templates/assignment-controller.yaml", "--skip-crds",
            "--disable-openapi-validation", "--dry-run=server", "--kubeconfig", str(self.kubeconfig),
        ], input=json.dumps(values), capture_output=True, text=True, check=False, timeout=15)
        if error is not None:
            self.assertNotEqual(result.returncode, 0, "render accepted an invalid controller profile")
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = [doc for doc in yaml.safe_load_all(result.stdout) if doc is not None]
        result = {doc["kind"]: doc for doc in docs}
        config_maps = [doc for doc in docs if doc["kind"] == "ConfigMap"]
        if len(config_maps) > 1:
            result["ConfigMaps"] = config_maps
        return result

    @staticmethod
    def kubernetes_volume(pod):
        return next(volume for volume in pod["volumes"] if volume["name"] == "controller-kubernetes")

    @staticmethod
    def native_config():
        config = deepcopy(CONFIG)
        config["accountTemplate"]["installationWorkload"]["nativeAdmission"] = {"listen": dict(NATIVE_LISTEN)}
        return config

    def material(self, docs):
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        return self.material_resource(pod, docs)

    def decoded_config(self, docs):
        return json.loads(self.material(docs)["data"]["config.json"])

    def test_installation_profile_projects_exact_api_tokens_without_effect_grants(self):
        rendered = self.render(CONFIG)
        self.assertEqual(set(rendered), {
            "ServiceAccount", "Role", "RoleBinding", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
            "ConfigMap", "PersistentVolumeClaim", "NetworkPolicy", "Deployment",
        })
        deployment = rendered["Deployment"]
        self.assertEqual(deployment["spec"]["replicas"], 1)
        pod = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], CONTROLLER)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual([container["name"] for container in pod["containers"]], [CONTROLLER])
        self.assertNotIn("initContainers", pod)
        controller = pod["containers"][0]
        self.assertIn({"name": "controller-kubernetes", "mountPath": KUBERNETES, "readOnly": True}, controller["volumeMounts"])
        self.assertEqual(controller["readinessProbe"]["exec"]["command"], [
            "/iori-controller", "readiness", "--file", "/var/run/iori/controller-ops/targets.ready", "--max-age", "2m",
        ])
        self.assertIn({"name": "state", "mountPath": "/var/lib/iori-controller"}, controller["volumeMounts"])
        state, = [volume for volume in pod["volumes"] if volume["name"] == "state"]
        self.assertEqual(state, {"name": "state", "persistentVolumeClaim": {"claimName": "iori-controller-state"}})
        projection = self.kubernetes_volume(pod)["projected"]
        self.assertEqual(projection["defaultMode"], 0o440)
        self.assertEqual(projection["sources"][0], {
            "configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]},
        })
        self.assertEqual(projection["sources"][1:], [
            {"serviceAccountToken": {"path": path, "expirationSeconds": 600, "audience": API_AUDIENCE}}
            for path in ("token", "identity-token", "deployment-token", "effect-token")
        ])
        self.assertEqual(rendered["Role"]["rules"], [{
            "apiGroups": [""], "resources": ["serviceaccounts/token"], "resourceNames": [CONTROLLER], "verbs": ["create"],
        }])
        self.assertNotIn("managed-https-audit", [volume["name"] for volume in pod["volumes"]])
        rule, = rendered["ValidatingAdmissionPolicy"]["spec"]["matchConstraints"]["resourceRules"]
        self.assertEqual(rule["resources"], ["serviceaccounts/token"])
        self.assertIn(KANAME_ORIGIN, rendered["ValidatingAdmissionPolicy"]["spec"]["validations"][0]["expression"])
        decoded = self.decoded_config(rendered)
        self.assertEqual(decoded["stateVolume"], "/var/lib/iori-controller")
        self.assertEqual(decoded["stateDirectory"], "/var/lib/iori-controller/journal")
        self.assertEqual(decoded["iori"], CONFIG["iori"])
        self.assertEqual(self.material(rendered)["data"]["plan-owner-ca.crt"], issued.EXTERNAL_CA)
        volume, = [value for value in pod["volumes"] if value["name"] == "material"]
        projected = {source["secret"]["name"] for source in volume["projected"]["sources"] if "secret" in source}
        self.assertEqual(projected, {"tls-iori-controller-to-api-client", "tls-iori-controller-to-proxy-client", "tls-iori-controller-to-plan-owner-client", "tls-iori-controller-workload-signer"})
        self.assertFalse(any("/secrets/" in path for path in self.server.requests))
        self.assertEqual(rendered["NetworkPolicy"]["spec"]["ingress"], [])

    def managed_https_config(self):
        config = self.native_config()
        self.prepare_local_plan(config)
        native = config["accountTemplate"]["installationWorkload"]["nativeAdmission"]
        native["managedHTTPS"] = {
            "gatewayClass": {"name": "fixture-envoy"},
            "certificateRequester": {"namespace": "prt-cert-manager", "name": "cert-manager"},
            "controllerName": "gateway.envoyproxy.io/prt-envoy",
            "envoyNamespace": "prt-envoy", "clusterDomain": "cluster.local",
            "vaultOrigin": "https://openbao.prt-openbao.svc.cluster.local:8200",
            "vaultPkiMount": "pki-managed-https", "vaultAuthMount": "/v1/auth/k8s-managed-https",
        }
        group = "gateway.networking.k8s.io/v1"
        self.server.documents[f"/apis/{group}"]["resources"].extend(fixture.discovery(group, [
            ("gatewayclasses", "GatewayClass", False),
        ])["resources"])
        self.server.documents[f"/apis/{group}/gatewayclasses/fixture-envoy"] = {
            "apiVersion": group, "kind": "GatewayClass", "metadata": {"name": "fixture-envoy", "uid": GATEWAY_CLASS_UID},
            "spec": {"controllerName": native["managedHTTPS"]["controllerName"]},
        }
        self.server.documents["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"namespace": "prt-cert-manager", "name": "cert-manager", "uid": CERT_MANAGER_UID},
        }
        issued.public_map(self.server.documents, NAMESPACE, MANAGED_ROUTE_CA, {"ca.crt": issued.EXTERNAL_CA})
        values = {"auditClaim": "fixture-managed-https-audit", "routeCA": {
            "configMap": MANAGED_ROUTE_CA, "caSha256": sha256(issued.EXTERNAL_CA.encode()).hexdigest(),
        }}
        runtime_class = yaml.safe_load((CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml").read_text())["nativeWorkloadRuntimeClass"]
        inputs = {"native_values": NATIVE_VALUES, "workload_journal": True, "runtime_class": runtime_class}
        return config, values, inputs

    def test_managed_https_uses_native_server_tls_and_only_enrolled_resources(self):
        config, values, inputs = self.managed_https_config()
        rendered = self.render(config, managed_values=values, **inputs)
        webhooks = rendered["ValidatingWebhookConfiguration"]["webhooks"]
        managed, = [hook for hook in webhooks if hook["name"] == "managed-https-create.iori.pro-robotech.io"]
        self.assertNotIn("caBundle", managed["clientConfig"])
        self.assertEqual(rendered["ValidatingWebhookConfiguration"]["metadata"]["annotations"]["cert-manager.io/inject-ca-from"],
                         f"{NAMESPACE}/{NATIVE_CERTIFICATE}")
        self.assertEqual(managed["clientConfig"], {
            **webhooks[0]["clientConfig"], "service": {**webhooks[0]["clientConfig"]["service"], "path": "/validate/managed-https-create"},
        })
        self.assertEqual((managed["failurePolicy"], managed["matchPolicy"], managed["sideEffects"], managed["admissionReviewVersions"]),
                         ("Fail", "Exact", "NoneOnDryRun", ["v1"]))
        resources = (
            ("", "services", True), ("networking.k8s.io", "networkpolicies", True),
            ("cert-manager.io", "certificates", False), ("gateway.envoyproxy.io", "envoyproxies", False),
            ("gateway.networking.k8s.io", "gateways", False), ("gateway.networking.k8s.io", "httproutes", True),
        )
        self.assertEqual(managed["rules"], [
            {"operations": ["CREATE", "UPDATE"] if guarded else ["CREATE"], "apiGroups": [group],
             "apiVersions": ["*"], "resources": [resource], "scope": "Namespaced"}
            for group, resource, guarded in resources
        ])
        condition, = managed["matchConditions"]
        self.assertIn('request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" ||', condition["expression"])
        self.assertIn("request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')", condition["expression"])
        self.assertIn("object.metadata.name.matches('^iori-web-[a-f0-9]{32}(-upstream|-tls)?$')", condition["expression"])
        self.assertNotIn("objectSelector", managed)
        self.assertNotIn("namespaceSelector", managed)
        request_hook, = [hook for hook in webhooks if hook["name"] == "managed-https-request.iori.pro-robotech.io"]
        verify_managed_https_request_admission_route(request_hook)
        self.assertEqual(request_hook["failurePolicy"], "Fail")
        self.assertEqual(request_hook["clientConfig"], {
            "service": {"name": NATIVE_SERVICE, "namespace": NAMESPACE, "port": 443, "path": "/validate/managed-https-request"},
        })
        self.assertEqual(rendered["ClusterRoleBinding"]["subjects"], [{
            "kind": "ServiceAccount", "name": CONTROLLER, "namespace": NAMESPACE,
        }])
        role = rendered["ClusterRole"]["rules"]
        by_resource = {(rule["apiGroups"][0], item): rule for rule in role for item in rule["resources"]}
        for group, resource, guarded in resources:
            self.assertEqual(by_resource[group, resource]["verbs"], ["get", "create", "patch"] if guarded else ["get", "create"])
        self.assertEqual(by_resource["gateway.networking.k8s.io", "gatewayclasses"]["resourceNames"], ["fixture-envoy"])
        self.assertEqual(by_resource["", "pods"]["verbs"], ["list", "watch"])
        self.assertEqual(by_resource["discovery.k8s.io", "endpointslices"]["verbs"], ["list", "watch"])
        self.assertEqual(by_resource["cert-manager.io", "issuers"]["verbs"], ["get"])
        self.assertEqual(by_resource["cert-manager.io", "certificaterequests"]["verbs"], ["get"])
        self.assertNotIn(("cert-manager.io", "certificaterequests/status"), by_resource)
        self.assertNotIn(("", "secrets"), by_resource)
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        self.assertIn({"name": "managed-https-audit", "persistentVolumeClaim": {
            "claimName": values["auditClaim"], "readOnly": True,
        }}, pod["volumes"])
        self.assertIn({"name": "managed-https-audit", "mountPath": MANAGED_AUDIT, "readOnly": True}, pod["containers"][0]["volumeMounts"])
        self.assertTrue(all(volume["name"] != "managed-https-audit"
                            for container in pod.get("initContainers", []) for volume in container.get("volumeMounts", [])))
        material = self.material(rendered)["data"]
        self.assertEqual(material["managed-https-route-ca.crt"], issued.EXTERNAL_CA)
        enrolled = self.decoded_config(rendered)["accountTemplate"]["installationWorkload"]["nativeAdmission"]["managedHTTPS"]
        self.assertEqual(enrolled["gatewayClass"], {"name": "fixture-envoy", "uid": GATEWAY_CLASS_UID})
        self.assertEqual(enrolled["certificateRequester"], {
            "namespace": "prt-cert-manager", "name": "cert-manager", "uid": CERT_MANAGER_UID,
        })
        self.assertEqual(enrolled["auditFile"], f"{MANAGED_AUDIT}/audit.jsonl")
        self.assertEqual(enrolled["routeCaFile"], f"{MATERIAL}/managed-https-route-ca.crt")

    def test_managed_https_create_witness_needs_no_audit_volume(self):
        config, values, inputs = self.managed_https_config()
        witness = {"routeCA": values["routeCA"], "createWitness": True}
        rendered = self.render(config, managed_values=witness, **inputs)
        enrolled = self.decoded_config(rendered)["accountTemplate"]["installationWorkload"]["nativeAdmission"]["managedHTTPS"]
        self.assertIs(enrolled["createWitness"], True)
        self.assertNotIn("auditFile", enrolled)
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        self.assertNotIn("managed-https-audit", json.dumps(pod))
        for wrong in (values | witness, {"routeCA": witness["routeCA"]},
                      witness | {"createWitness": False}, witness | {"createWitness": "true"}):
            self.render(config, managed_values=wrong, error="routeCA and exactly one", **inputs)
        native = config["accountTemplate"]["installationWorkload"]["nativeAdmission"]["managedHTTPS"]
        native["auditFile"] = f"{MANAGED_AUDIT}/audit.jsonl"
        self.render(config, managed_values=witness, error="cannot combine createWitness with auditFile", **inputs)

    def test_managed_https_rejects_incomplete_or_drifted_enrollment(self):
        config, values, inputs = self.managed_https_config()
        native = config["accountTemplate"]["installationWorkload"]["nativeAdmission"]
        self.render(config, error="requires a config object, routeCA and exactly one", **inputs)
        self.render(self.native_config(), managed_values=values, error="requires installationWorkload.nativeAdmission.managedHTTPS",
                    **inputs)
        for key, wrong, wanted in (
            ("auditFile", "/var/lib/iori-controller/journal/audit.jsonl", "must use the protected chart mount"),
            ("routeCaFile", f"{MATERIAL}/native-admission-server-ca.crt", "must use the protected chart mount"),
            ("gatewayClass", {"name": "fixture-envoy", "uid": CERT_MANAGER_UID}, "requires the installed GatewayClass controller"),
            ("certificateRequester", {"name": "other", "namespace": "prt-cert-manager"}, "requires the installed GatewayClass controller"),
        ):
            with self.subTest(key=key):
                original = native["managedHTTPS"].get(key)
                native["managedHTTPS"][key] = wrong
                self.render(config, managed_values=values, error=wanted, **inputs)
                if original is None:
                    del native["managedHTTPS"][key]
                else:
                    native["managedHTTPS"][key] = original
        self.render(config, managed_values={**values, "auditClaim": "iori-controller-state"},
                    error="requires a named protected audit PVC", **inputs)
        untrusted = {**values, "routeCA": {**values["routeCA"], "caSha256": "0" * 64}}
        self.render(config, managed_values=untrusted, error="requires the installed immutable ConfigMap", **inputs)

    def test_native_create_webhook_has_exact_transport_and_scope(self):
        config = self.native_config()
        rendered = self.render(config, native_values=NATIVE_VALUES, release="iori-controller")
        service = rendered["Service"]
        self.assertEqual(service["metadata"]["name"], NATIVE_SERVICE)
        self.assertEqual(service["metadata"]["namespace"], NAMESPACE)
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertTrue(service["spec"]["publishNotReadyAddresses"])
        self.assertEqual(service["spec"]["ports"], [
            {"name": "https", "protocol": "TCP", "port": 443, "targetPort": "native-create"},
        ])
        deployment = rendered["Deployment"]["spec"]
        self.assertEqual(service["spec"]["selector"], deployment["selector"]["matchLabels"])
        pod = deployment["template"]["spec"]
        controller, = pod["containers"]
        self.assertEqual(controller["name"], CONTROLLER)
        self.assertFalse(pod.get("shareProcessNamespace", False))
        self.assertTrue(all(mount["name"] != "state" for container in pod.get("initContainers", [])
                            for mount in container["volumeMounts"]))
        self.assertEqual(controller["ports"], [{"name": "native-create", "protocol": "TCP", "containerPort": 9444}])
        self.assertEqual(rendered["NetworkPolicy"]["spec"]["ingress"], [{
            "from": [{"ipBlock": {"cidr": NATIVE_VALUES["apiServerCIDR"]}}],
            "ports": [{"protocol": "TCP", "port": 9444}],
        }])
        validating = rendered["ValidatingWebhookConfiguration"]
        self.assertEqual(validating["metadata"]["annotations"]["cert-manager.io/inject-ca-from"],
                         f"{NAMESPACE}/{NATIVE_CERTIFICATE}")
        webhook, update = validating["webhooks"]
        self.assertEqual(webhook["name"], "native-create.iori.pro-robotech.io")
        self.assertEqual(webhook["failurePolicy"], "Fail")
        self.assertEqual(webhook["matchPolicy"], "Exact")
        self.assertEqual(webhook["sideEffects"], "NoneOnDryRun")
        self.assertEqual(webhook["admissionReviewVersions"], ["v1"])
        condition, = webhook["matchConditions"]
        self.assertEqual(condition["name"], "controller-or-reserved-name")
        self.assertIn('request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" ||',
                      condition["expression"])
        self.assertIn("has(request.namespace) &&", condition["expression"])
        self.assertIn("request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')", condition["expression"])
        for resource, pattern in (("namespaces", "^acc"), ("serviceaccounts", "^iap-"), ("deployments", "^ien-")):
            self.assertIn(f"request.resource.resource == '{resource}' && object.metadata.name.matches('{pattern}",
                          condition["expression"])
        self.assertNotIn("namespaceSelector", webhook)
        self.assertNotIn("objectSelector", webhook)
        self.assertEqual(webhook["rules"], [
            {"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
             "resources": ["namespaces"], "scope": "Cluster"},
            {"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
             "resources": ["serviceaccounts"], "scope": "Namespaced"},
            {"operations": ["CREATE"], "apiGroups": ["apps"], "apiVersions": ["v1"],
             "resources": ["deployments"], "scope": "Namespaced"},
        ])
        client_config = webhook["clientConfig"]
        self.assertEqual(client_config["service"], {
            "name": NATIVE_SERVICE, "namespace": NAMESPACE, "port": 443, "path": "/validate/native-create",
        })
        self.assertEqual(set(client_config), {"service"})
        material_mount, = [mount for mount in controller["volumeMounts"] if mount["name"] == "material"]
        self.assertEqual(material_mount, {"name": "material", "mountPath": MATERIAL, "readOnly": True})
        volume = next(v for v in deployment["template"]["spec"]["volumes"] if v["name"] == "material")
        server, = [source["secret"] for source in volume["projected"]["sources"]
                   if source.get("secret", {}).get("name") == NATIVE_CERTIFICATE]
        self.assertEqual(server["items"], [
            {"key": "tls.crt", "path": "native-admission.crt"},
            {"key": "tls.key", "path": "native-admission.key"},
        ])
        self.assertNotIn("Certificate", rendered)
        self.assertEqual(update, {
            **{key: webhook[key] for key in ("admissionReviewVersions", "failurePolicy", "matchPolicy", "timeoutSeconds")},
            "name": "native-update.iori.pro-robotech.io",
            "sideEffects": "None",
            "clientConfig": {**client_config, "service": {**client_config["service"], "path": "/validate/native-update"}},
            "matchConditions": [{
                "name": "controller-or-reserved-workload",
                "expression": ('request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" || '
                               "(request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$') &&\n"
                               " request.name.matches('^ien-[0-9a-hjkmnp-tv-z]{17}$'))"),
            }],
            "rules": [
                {"operations": ["UPDATE"], "apiGroups": ["apps"], "apiVersions": ["v1"],
                 "resources": [resource], "scope": "Namespaced"}
                for resource in ("deployments", "deployments/scale")
            ],
        })
        self.assertEqual(self.decoded_config(rendered)["accountTemplate"]["installationWorkload"],
                         config["accountTemplate"]["installationWorkload"])
        role = rendered["ClusterRole"]
        self.assertEqual(role["metadata"]["name"], NATIVE_SERVICE)
        self.assertEqual(role["rules"], [
            {"apiGroups": [""], "resources": ["namespaces", "serviceaccounts"], "verbs": ["get", "create"]},
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "create", "patch"]},
        ])
        binding = rendered["ClusterRoleBinding"]
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                                              "name": NATIVE_SERVICE})
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": CONTROLLER, "namespace": NAMESPACE}])
        self.assertEqual(rendered["Role"]["rules"], [{
            "apiGroups": [""], "resources": ["serviceaccounts/token"], "resourceNames": [CONTROLLER], "verbs": ["create"],
        }])

    def test_native_create_webhook_rejects_incomplete_or_broad_transport(self):
        config = self.native_config()
        self.render(config, error="requires only apiServerCIDR")
        self.render(CONFIG, native_values=NATIVE_VALUES,
                    error="requires installationWorkload.nativeAdmission in config.json")
        self.render(config, native_values={**NATIVE_VALUES, "apiServerCIDR": "192.0.2.0/24"},
                    error="must be an exact API server host CIDR")

    def test_native_create_webhook_rejects_removed_transport_fields(self):
        for name, value in (("caBundleFile", "ca.crt"), ("clientCASha256", "a" * 64)):
            with self.subTest(name=name):
                self.render(self.native_config(), native_values={**NATIVE_VALUES, name: value},
                            error="requires only apiServerCIDR")

        config = self.native_config()
        native = config["accountTemplate"]["installationWorkload"]["nativeAdmission"]
        native["callerUri"] = "spiffe://fixture.test/kubernetes/apiserver"
        self.render(config, native_values=NATIVE_VALUES, error="supports only the server TLS listener")
        del native["callerUri"]
        native["listen"]["clientCAFile"] = f"{MATERIAL}/ca.crt"
        self.render(config, native_values=NATIVE_VALUES, error="requires only address, certificateFile and keyFile")

    def test_federated_profile_requires_separate_installed_key_set_trust(self):
        config = deepcopy(CONFIG)
        federation = config["iori"]["federatedCredential"]
        keys = dict(federation["jwks"])
        path = f"/api/v1/namespaces/prt-kaname/configmaps/kaname-server-public"
        public = self.server.documents.pop(path)
        self.render(config, error="expected immutable public pins")
        self.server.documents[path] = public
        federation["jwks"] = {**keys, "origin": KANAME_ORIGIN}
        self.render(config, error="must use the published Kaname origin, CA and SPKI")
        federation["jwks"] = {**keys, "caFile": f"{MATERIAL}/missing-ca.pem"}
        self.render(config, error="must use the published Kaname origin, CA and SPKI")
        federation["jwks"] = keys
        federation["tokenKeys"] = []
        self.render(config, error="requires the Kaname JWKS peer")

    def test_native_create_webhook_uses_only_projected_server_tls_paths(self):
        for name in ("certificateFile", "keyFile"):
            with self.subTest(name=name):
                config = self.native_config()
                listen = config["accountTemplate"]["installationWorkload"]["nativeAdmission"]["listen"]
                listen[name] = f"{MATERIAL}/other-file"
                self.render(config, native_values=NATIVE_VALUES, error="requires the projected server certificate and key")

    def test_native_workload_uses_the_installed_cnpg_journal(self):
        config = self.native_config()
        options = {"native_values": NATIVE_VALUES}
        default = self.render(config, **options)
        rendered = self.render(config, workload_journal=True, **options)
        self.assertNotEqual(self.material(rendered)["metadata"]["name"], self.material(default)["metadata"]["name"])
        material = self.decoded_config(rendered)
        owner = material["accountTemplate"]["owners"][0]["embeddedWorkload"]
        self.assertEqual(owner["database"], {
            "dsnFile": "/var/run/iori/workload-journal/dsn",
            "caFile": "/var/run/iori/workload-journal/ca.crt",
        })
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        volume, = [volume for volume in pod["volumes"] if volume["name"] == "workload-journal"]
        self.assertEqual(volume["projected"], {
            "defaultMode": 0o440,
            "sources": [
                {"configMap": {"name": "iori-controller-postgres-connections", "items": [{"key": "dsn", "path": "dsn"}]}},
                {"secret": {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                {"secret": {"name": fixture.CONTROLLER_POSTGRES_CERTIFICATE, "items": [
                    {"key": "tls.crt", "path": "postgres-client.crt"}, {"key": "tls.key", "path": "postgres-client.key"},
                ]}},
            ],
        })
        mount, = [mount for mount in pod["containers"][0]["volumeMounts"] if mount["name"] == "workload-journal"]
        self.assertEqual(mount, {"name": "workload-journal", "mountPath": "/var/run/iori/workload-journal", "readOnly": True})
        self.assertIn({
            "to": [{"podSelector": {"matchLabels": {"cnpg.io/cluster": "iori-postgres"}}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }, rendered["NetworkPolicy"]["spec"]["egress"])
        config["accountTemplate"]["owners"][0]["embeddedWorkload"]["database"] = {"dsnFile": "/outside/dsn"}
        self.render(config, workload_journal=True, **options, error="omit embeddedWorkload.database")
        self.render(CONFIG, workload_journal=True, error="requires the native installation workload")

    def test_native_admission_pins_the_site_runtime_class_in_controller_material(self):
        config = self.native_config()
        owner = config["accountTemplate"]["owners"][0]["embeddedWorkload"]
        owner["render"] = {"readOnlyRootFilesystem": True}
        options = {"native_values": NATIVE_VALUES}
        runtime_class = {"name": "iori-native-workload", "handler": "runc"}
        previous = self.render(config, **options)
        rendered = self.render(config, runtime_class=runtime_class, **options)
        self.assertNotEqual(self.material(rendered)["metadata"]["name"], self.material(previous)["metadata"]["name"])
        material = self.decoded_config(rendered)
        self.assertEqual(material["accountTemplate"]["owners"][0]["embeddedWorkload"]["render"], {
            "readOnlyRootFilesystem": True, "runtimeClassName": runtime_class["name"],
        })
        self.assertEqual(previous["ClusterRole"]["rules"], rendered["ClusterRole"]["rules"])

        owner["render"]["runtimeClassName"] = "another-class"
        self.render(config, runtime_class=runtime_class, **options,
                    error="assignmentController embeddedWorkload render.runtimeClassName must match nativeWorkloadRuntimeClass.name")
        owner["render"] = {"readOnlyRootFilesystem": False}
        self.render(config, runtime_class=runtime_class, **options,
                    error="assignmentController embeddedWorkload requires render.readOnlyRootFilesystem=true")

    def test_site_runtime_class_requires_a_valid_name_and_handler(self):
        for runtime_class in (
            {"name": "iori-native-workload"},
            {"name": "a" * 64, "handler": "runc"},
            {"name": "iori-native-workload", "handler": "io.containerd.runc.v2"},
            {"name": "iori-native-workload", "handler": "runc", "scheduling": {}},
        ):
            with self.subTest(runtime_class=runtime_class):
                self.render(CONFIG, runtime_class=runtime_class,
                            error="nativeWorkloadRuntimeClass requires only a DNS subdomain name and a DNS label handler")

    def test_local_plan_rejects_legacy_scoped_reader_material(self):
        config = self.native_config()
        embedded = config["accountTemplate"]["owners"][0]["embeddedWorkload"]
        external = embedded.pop("planOwner")
        reader = {"origin": "https://kube.fixture.test", "caFile": f"{KUBERNETES}/ca.crt",
                  "readTokenFile": f"{MATERIAL}/plan-material-reader"}
        embedded["localPlan"] = {"profileId": "workload-profile", "material": {
            "clusterId": "cluster-fixture", "kubernetes": reader,
        }}
        inputs = {"native_values": NATIVE_VALUES, "workload_journal": True}
        self.render(config, materials={"plan-material-reader": "scoped reader credential"},
                    **inputs, error="config.json only")
        for path in (f"{MATERIAL}/plan-material-reader", f"{MATERIAL}/absent", None):
            with self.subTest(path=path):
                if path is None:
                    reader.pop("readTokenFile")
                else:
                    reader["readTokenFile"] = path
                self.render(config, **inputs, error="requires installed preparation")
        embedded["planOwner"] = external
        self.render(config, **inputs, error="requires exactly one of localPlan or planOwner")

    @staticmethod
    def prepare_local_plan(config):
        embedded = config["accountTemplate"]["owners"][0]["embeddedWorkload"]
        external = embedded.pop("planOwner")
        embedded["localPlan"] = {"profileId": "workload-profile", "material": {
            "clusterId": "cluster-fixture",
            "kubernetes": {"origin": "https://kube.fixture.test", "caFile": f"{KUBERNETES}/ca.crt"},
        }}
        embedded["localPlan"]["preparation"] = {
            "profileDigest": f"sha256:{'a' * 64}",
            "subjectTokenAudience": "urn:subject",
            "vaultAudience": "urn:vault",
            "protectedOwnerCaFile": f"{MATERIAL}/backend-servers-ca.crt",
            "policyOwner": issued.peer(f"https://iori-vault-projection-proof.{NAMESPACE}.svc.cluster.local:443",
                                       "spiffe://iori-kind.local/owners/iori-proxy", "controller-plan-policy"),
        }
        embedded["render"] = {"readOnlyRootFilesystem": True}
        return embedded, external

    def test_prepared_local_plan_retains_runtime_class_and_admission_guards(self):
        config = self.native_config()
        embedded, external = self.prepare_local_plan(config)
        preparation_inputs = {"native_values": NATIVE_VALUES}
        self.render(config, workload_journal=True, **preparation_inputs,
                    error="localPlan preparation requires nativeWorkloadRuntimeClass")
        preparation_inputs["runtime_class"] = yaml.safe_load(
            (CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml").read_text()
        )["nativeWorkloadRuntimeClass"]
        rendered = self.render(config, workload_journal=True, **preparation_inputs)
        self.assertNotIn("Secret", rendered)
        prepared = self.decoded_config(rendered)
        owner = prepared["accountTemplate"]["owners"][0]["embeddedWorkload"]
        self.assertNotIn("planOwner", owner)
        self.assertEqual(owner["localPlan"]["database"], {
            "dsnFile": "/var/run/iori/workload-plan-journal/plan.dsn", "caFile": "/var/run/iori/workload-plan-journal/ca.crt",
        })
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        plan_volume = next(volume for volume in pod["volumes"] if volume["name"] == "workload-plan-journal")
        self.assertEqual(plan_volume["projected"]["sources"], [
            {"configMap": {"name": "iori-controller-postgres-connections", "items": [{"key": "plan.dsn", "path": "plan.dsn"}]}},
            {"secret": {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"secret": {"name": fixture.CONTROLLER_POSTGRES_CERTIFICATE, "items": [
                {"key": "tls.crt", "path": "postgres-client.crt"}, {"key": "tls.key", "path": "postgres-client.key"},
            ]}},
        ])
        self.assertEqual(owner["render"], {
            "readOnlyRootFilesystem": True, "runtimeClassName": "iori-native-workload",
        })
        create, _, material, validate_pod = rendered["ValidatingWebhookConfiguration"]["webhooks"]
        self.assertEqual(material["name"], "native-material-create.iori.pro-robotech.io")
        self.assertEqual(material["clientConfig"], {
            **create["clientConfig"],
            "service": {**create["clientConfig"]["service"], "path": "/validate/native-material-create"},
        })
        self.assertEqual(material["matchPolicy"], "Exact")
        self.assertEqual(material["failurePolicy"], "Fail")
        self.assertEqual(material["sideEffects"], "None")
        self.assertEqual(material["rules"], [{
            "operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
            "resources": ["configmaps"], "scope": "Namespaced",
        }])
        condition, = material["matchConditions"]
        self.assertIn('request.userInfo.username == "system:serviceaccount:prt-iori:iori-controller" ||', condition["expression"])
        self.assertIn("request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')", condition["expression"])
        self.assertIn("object.metadata.name.startsWith('iori-delivery.')", condition["expression"])
        self.assertEqual(rendered["ClusterRole"]["rules"][-1], {
            "apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "create"],
        })
        self.assertIn({"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["get"]},
                      rendered["ClusterRole"]["rules"])
        for kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
            webhook = rendered[kind]
            self.assertEqual(webhook["metadata"]["annotations"]["cert-manager.io/inject-ca-from"],
                             f"{NAMESPACE}/{NATIVE_CERTIFICATE}")
            for hook in webhook["webhooks"]:
                self.assertNotIn("caBundle", hook["clientConfig"])
        mutate_pod, = rendered["MutatingWebhookConfiguration"]["webhooks"]
        self.assertEqual(mutate_pod["clientConfig"], {
            **create["clientConfig"],
            "service": {**create["clientConfig"]["service"], "path": "/mutate"},
        })
        self.assertEqual(validate_pod["clientConfig"], {
            **create["clientConfig"],
            "service": {**create["clientConfig"]["service"], "path": "/validate"},
        })
        account_only = {"name": "account-namespace",
                        "expression": "request.namespace.matches('^acc[0-9a-hjkmnp-tv-z]{17}$')"}

        def replica_set_pod(pod):
            return (f"has({pod}.spec.serviceAccountName) && "
                    f"{pod}.spec.serviceAccountName.matches('^iap-[0-9a-hjkmnp-tv-z]{{17}}$') && "
                    f"has({pod}.metadata.ownerReferences) && "
                    f"{pod}.metadata.ownerReferences.exists(ref, has(ref.controller) && ref.controller && "
                    "ref.apiVersion == 'apps/v1' && ref.kind == 'ReplicaSet')")

        def database_pod(pod):
            return (f"has({pod}.metadata.labels) && "
                    f"'iori.pro-robotech.io/database-network' in {pod}.metadata.labels")

        create_scope = replica_set_pod("object")
        validate_scope = (f"({create_scope}) || ({database_pod('object')}) || "
                          f"(request.operation == 'UPDATE' && (({replica_set_pod('oldObject')}) || "
                          f"({database_pod('oldObject')})))")
        for hook, expected in ((mutate_pod, create_scope), (validate_pod, validate_scope)):
            scope, deployment = hook["matchConditions"]
            self.assertEqual(scope, account_only)
            self.assertEqual(deployment, {"name": "application-deployment", "expression": expected})
            self.assertEqual(hook["failurePolicy"], "Fail")
            self.assertNotIn("objectSelector", hook)
        self.assertEqual(validate_pod["sideEffects"], "NoneOnDryRun")
        self.assertEqual(mutate_pod["sideEffects"], "None")
        self.assertEqual(mutate_pod["rules"], [{
            "operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
            "resources": ["pods"], "scope": "Namespaced",
        }])
        self.assertEqual(validate_pod["rules"], [{
            **mutate_pod["rules"][0], "operations": ["CREATE", "UPDATE"],
        }, {
            **mutate_pod["rules"][0], "operations": ["UPDATE"], "resources": ["pods/ephemeralcontainers"],
        }])
        self.assertIn({
            "to": [{"podSelector": {"matchLabels": {
                "app.kubernetes.io/name": "iori-vault-projection-owner",
                "app.kubernetes.io/instance": "iori-vault-projection-proof",
                "app.kubernetes.io/component": "vault-projection-proof",
            }}}],
            "ports": [{"protocol": "TCP", "port": 8443}],
        }, rendered["NetworkPolicy"]["spec"]["egress"])
        reader = prepared["accountTemplate"]["owners"][0]["embeddedWorkload"]["localPlan"]["material"]["kubernetes"]
        self.assertNotIn("readTokenFile", reader)
        embedded["localPlan"]["material"]["kubernetes"]["readTokenFile"] = f"{MATERIAL}/old-reader"
        self.render(config, workload_journal=True, **preparation_inputs, error="runtime Kubernetes credential")
        del embedded["localPlan"]["material"]["kubernetes"]["readTokenFile"]
        self.render(config, **preparation_inputs, error="requires the installed CNPG workload journal")
        embedded["planOwner"] = external
        self.render(config, workload_journal=True, **preparation_inputs, error="requires exactly one of localPlan or planOwner")

    def test_ordinary_federated_profile_rejects_an_issued_remote_execution_credential(self):
        config = deepcopy(CONFIG)
        del config["accountTemplate"]["installationWorkload"]
        config["accountTemplate"]["owners"][0] = {
            "kind": "workloads", "targetId": "initial-workload", "workloadComponentId": "worker",
            "control": issued.peer("https://control.fixture.test", "spiffe://fixture.test/owner/control",
                                   "controller-owner-control", "owner-control-ca.crt"),
        }
        self.render(config, error="Deployment execution requires embeddedWorkload without external control")

    def test_profile_rejects_mixed_paths_and_authority(self):
        for key, value, message in (
            ("identityTokenFile", f"{KUBERNETES}/token", "exact separate Kubernetes"),
            ("deploymentTokenFile", f"{KUBERNETES}/../deployment-token", "exact separate Kubernetes"),
            ("kubernetesAudience", KANAME_ORIGIN, "requires the Kubernetes API audience"),
            ("kubernetesAudience", issued.IORI_ORIGIN, "requires the Kubernetes API audience"),
            ("kubernetesAudience", "contains whitespace", "requires the Kubernetes API audience"),
            ("dormantImage", "fixture.test/dormant:latest", "digest-pinned dormant image"),
        ):
            with self.subTest(key=key, value=value):
                config = deepcopy(CONFIG)
                config["accountTemplate"]["installationWorkload"][key] = value
                self.render(config, error=message)

        config = deepcopy(CONFIG)
        config["accountTemplate"]["owners"][0]["embeddedWorkload"]["kubernetesTokenFile"] = f"{KUBERNETES}/identity-token"
        self.render(config, error="exact separate Kubernetes")

        config = deepcopy(CONFIG)
        config["accountTemplate"]["installationProjects"] = False
        self.render(config, error="requires federated installation Projects")

        config = deepcopy(CONFIG)
        config["accountTemplate"]["owners"].append(deepcopy(config["accountTemplate"]["owners"][0]))
        self.render(config, error="requires one installation workload owner")

    def test_remote_plan_rejects_wrong_trust_and_reused_service_credential(self):
        self.render(CONFIG, external={}, error="externalPeerTrust.planOwner requires a public ConfigMap")
        trust = self.server.documents[f"/api/v1/namespaces/{NAMESPACE}/configmaps/fixture-plan-owner-trust"]
        trust["data"]["ca.crt"] = issued.SERVER_CA
        self.render(CONFIG, error="requires the installed immutable ConfigMap and matching public ca.crt")
        trust["data"]["ca.crt"] = issued.EXTERNAL_CA
        config = deepcopy(CONFIG)
        remote = config["accountTemplate"]["owners"][0]["embeddedWorkload"]["planOwner"]
        remote["tls"]["keyFile"] = f"{MATERIAL}/controller-wal.key"
        self.render(config, error="requires its external HTTPS origin, SPIFFE peer and dedicated issued TLS paths")
        self.render(CONFIG, materials={"plan.key": "synthetic-key"}, error="config.json only")


if __name__ == "__main__":
    unittest.main()
