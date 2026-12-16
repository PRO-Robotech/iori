#!/usr/bin/env python3
"""Render the explicit installation workload profile without a cluster."""

import base64
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
NAMESPACE = "prt-iori"
CONTROLLER = "iori-controller"
MATERIAL = "/var/run/iori/controller"
KUBERNETES = "/var/run/iori/kubernetes"
API_AUDIENCE = "https://kubernetes.default.svc"
KANAME_ORIGIN = "https://kaname.fixture.test"
IORI_ORIGIN = "https://iori.fixture.test"
IMAGE = f"fixture.test/iori-controller@sha256:{'a' * 64}"
REVISION = "b" * 40
TLS_MATERIAL = {"ca.pem": "fixture CA"}
for peer in ("iori", "plan", "wal"):
    TLS_MATERIAL[f"{peer}.crt"] = "fixture client certificate"
    TLS_MATERIAL[f"{peer}.key"] = "fixture client key"

NATIVE_SERVICE = "iori-controller-native-create"
NATIVE_SERVER_CA = "-----BEGIN CERTIFICATE-----\nU2VydmVyIENB\n-----END CERTIFICATE-----\n"
NATIVE_CLIENT_CA = "-----BEGIN CERTIFICATE-----\nQ2xpZW50IENB\n-----END CERTIFICATE-----\n"
NATIVE_VALUES = {"apiServerCIDR": "192.0.2.9/32", "caBundleFile": "native-server-ca.pem"}
NATIVE_MATERIAL = {
    **TLS_MATERIAL,
    "native-server-ca.pem": NATIVE_SERVER_CA,
    "native-client-ca.pem": NATIVE_CLIENT_CA,
    "native.crt": "fixture server certificate",
    "native.key": "fixture server key",
}


def peer(name, origin):
    return {
        "origin": origin,
        "peerUri": f"spiffe://fixture.test/owner/{name}",
        "tls": {
            "caFile": f"{MATERIAL}/ca.pem",
            "certificateFile": f"{MATERIAL}/{name}.crt",
            "keyFile": f"{MATERIAL}/{name}.key",
        },
    }


CONFIG = {
    "version": 1,
    "installationId": "iori-mvp",
    "stateDirectory": "/var/lib/iori-controller/journal",
    "environments": [],
    "projectTemplates": [],
    "iori": {
        "accountId": "installation-account",
        "controllerId": "sva0123456789abcdefg",
        "privateAudience": IORI_ORIGIN,
        "connection": peer("iori", IORI_ORIGIN),
        "federatedCredential": {
            "clientId": "soc0123456789abcdefg",
            "issuance": {"origin": KANAME_ORIGIN},
            "jwks": {"origin": "https://kaname-internal.fixture.test:9097", "caFile": f"{MATERIAL}/ca.pem", "spkiSha256": "a" * 64},
            "kubernetes": {
                "origin": "https://kube.fixture.test",
                "issuer": API_AUDIENCE,
                "serviceAccount": CONTROLLER,
                "caFile": f"{KUBERNETES}/ca.crt",
                "tokenFile": f"{KUBERNETES}/token",
            },
        },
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
                "planOwner": peer("plan", "https://plan.fixture.test"),
                "wal": {"owner": peer("wal", "https://wal.fixture.test")},
            },
        }],
    },
}


class InstallationWorkloadTests(unittest.TestCase):
    def render(self, config, error=None, materials=None, native_values=None, workload_journal=False, runtime_class=None):
        material_files = dict(TLS_MATERIAL if materials is None else materials)
        material_files["config.json"] = json.dumps(config)
        values = {
            "assignmentController": {
                "enabled": True,
                "image": IMAGE,
                "sourceRevision": REVISION,
                "federationAPIServer": {"cidr": "192.0.2.4/32", "port": 6443},
                "workloadJournal": {"enabled": workload_journal},
                "materialFiles": material_files,
                "egressPeers": [{
                    "namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9096,
                }],
            },
            "postgresql": {"enabled": False},
            "walAdmission": {"enabled": False},
        }
        if native_values is not None:
            values["assignmentController"]["nativeAdmission"] = native_values
        if runtime_class is not None:
            values["nativeWorkloadRuntimeClass"] = runtime_class
        result = subprocess.run([
            "helm", "template", "iori", str(CHART), "--namespace", NAMESPACE, "--values", "-",
            "--show-only", "templates/assignment-controller.yaml", "--skip-crds",
            "--disable-openapi-validation", "--dry-run=client",
        ], input=json.dumps(values), capture_output=True, text=True, check=False, timeout=15)
        if error is not None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return {doc["kind"]: doc for doc in yaml.safe_load_all(result.stdout) if doc is not None}

    @staticmethod
    def kubernetes_volume(pod):
        return next(volume for volume in pod["volumes"] if volume["name"] == "controller-kubernetes")

    @staticmethod
    def native_config():
        config = deepcopy(CONFIG)
        config["accountTemplate"]["installationWorkload"]["nativeAdmission"] = {
            "listen": {
                "address": ":9444",
                "certificateFile": f"{MATERIAL}/native.crt",
                "keyFile": f"{MATERIAL}/native.key",
                "clientCAFile": f"{MATERIAL}/native-client-ca.pem",
            },
            "callerUri": "spiffe://fixture.test/kube-apiserver",
        }
        return config

    def test_installation_profile_projects_exact_api_tokens_without_effect_grants(self):
        rendered = self.render(CONFIG)
        self.assertEqual(set(rendered), {
            "ServiceAccount", "Role", "RoleBinding", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
            "Secret", "PersistentVolumeClaim", "NetworkPolicy", "Deployment",
        })
        deployment = rendered["Deployment"]
        self.assertEqual(deployment["spec"]["replicas"], 1)
        pod = deployment["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], CONTROLLER)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual([container["name"] for container in pod["containers"]], [CONTROLLER])
        self.assertEqual([container["name"] for container in pod["initContainers"]], ["prepare-state"])
        controller = pod["containers"][0]
        self.assertIn({"name": "controller-kubernetes", "mountPath": KUBERNETES, "readOnly": True}, controller["volumeMounts"])
        self.assertEqual(controller["readinessProbe"]["exec"]["command"], [
            "/iori-controller", "readiness", "--file", "/var/run/iori/controller-ops/targets.ready", "--max-age", "2m",
        ])
        self.assertIn({"name": "state", "mountPath": "/var/lib/iori-controller/journal", "subPath": "journal"}, controller["volumeMounts"])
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
        rule, = rendered["ValidatingAdmissionPolicy"]["spec"]["matchConstraints"]["resourceRules"]
        self.assertEqual(rule["resources"], ["serviceaccounts/token"])
        self.assertIn(KANAME_ORIGIN, rendered["ValidatingAdmissionPolicy"]["spec"]["validations"][0]["expression"])
        self.assertEqual(json.loads(base64.b64decode(rendered["Secret"]["data"]["config.json"])), CONFIG)
        self.assertEqual(rendered["NetworkPolicy"]["spec"]["ingress"], [])

    def test_native_create_webhook_has_exact_transport_and_scope(self):
        config = self.native_config()
        rendered = self.render(config, materials=NATIVE_MATERIAL, native_values=NATIVE_VALUES)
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
        controller, = deployment["template"]["spec"]["containers"]
        self.assertEqual(controller["name"], CONTROLLER)
        self.assertEqual(controller["ports"], [{"name": "native-create", "protocol": "TCP", "containerPort": 9444}])
        self.assertEqual(rendered["NetworkPolicy"]["spec"]["ingress"], [{
            "from": [{"ipBlock": {"cidr": NATIVE_VALUES["apiServerCIDR"]}}],
            "ports": [{"protocol": "TCP", "port": 9444}],
        }])
        webhook, update = rendered["ValidatingWebhookConfiguration"]["webhooks"]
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
        self.assertEqual(base64.b64decode(client_config["caBundle"]), NATIVE_SERVER_CA.encode())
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
        self.assertEqual(json.loads(base64.b64decode(rendered["Secret"]["data"]["config.json"])), config)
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
        self.render(config, materials=NATIVE_MATERIAL, error="requires apiServerCIDR and caBundleFile")
        self.render(CONFIG, materials=NATIVE_MATERIAL, native_values=NATIVE_VALUES,
                    error="requires installationWorkload.nativeAdmission in config.json")
        self.render(config, materials=NATIVE_MATERIAL, native_values={**NATIVE_VALUES, "apiServerCIDR": "192.0.2.0/24"},
                    error="must be an exact API server host CIDR")

        config["accountTemplate"]["installationWorkload"]["nativeAdmission"]["callerUri"] = "spiffe://fixture.test/*"
        self.render(config, materials=NATIVE_MATERIAL, native_values=NATIVE_VALUES,
                    error="requires the exact kube-apiserver SPIFFE callerUri")

    def test_federated_profile_requires_separate_installed_key_set_trust(self):
        config = deepcopy(CONFIG)
        federation = config["iori"]["federatedCredential"]
        keys = federation.pop("jwks")
        self.render(config, error="requires the Kaname JWKS peer")
        federation["jwks"] = {**keys, "origin": KANAME_ORIGIN}
        self.render(config, error="requires a distinct trusted Kaname JWKS HTTPS peer and mounted CA")
        federation["jwks"] = {**keys, "caFile": f"{MATERIAL}/missing-ca.pem"}
        self.render(config, error="requires a distinct trusted Kaname JWKS HTTPS peer and mounted CA")
        federation["jwks"] = keys
        federation["tokenKeys"] = []
        self.render(config, error="requires the Kaname JWKS peer")

    def test_native_create_webhook_rejects_shared_or_private_ca_material(self):
        config = self.native_config()
        shared_ca = {**NATIVE_MATERIAL, "native-server-ca.pem": NATIVE_SERVER_CA + NATIVE_CLIENT_CA}
        self.render(config, materials=shared_ca, native_values=NATIVE_VALUES,
                    error="server caBundle cannot include a client CA certificate")
        private_ca = {**NATIVE_MATERIAL, "native-server-ca.pem": NATIVE_SERVER_CA +
                      "-----BEGIN PRIVATE KEY-----\nRml4dHVyZQ==\n-----END PRIVATE KEY-----\n"}
        self.render(config, materials=private_ca, native_values=NATIVE_VALUES,
                    error="requires public PEM certificate bundles")

    def test_native_workload_uses_the_installed_cnpg_journal(self):
        config = self.native_config()
        options = {"materials": NATIVE_MATERIAL, "native_values": NATIVE_VALUES}
        default = self.render(config, **options)
        rendered = self.render(config, workload_journal=True, **options)
        self.assertNotEqual(rendered["Secret"]["metadata"]["name"], default["Secret"]["metadata"]["name"])
        material = json.loads(base64.b64decode(rendered["Secret"]["data"]["config.json"]))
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
                {"secret": {"name": "iori-workload-fence-connection", "items": [{"key": "dsn", "path": "dsn"}]}},
                {"secret": {"name": "iori-postgres-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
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
        options = {"materials": NATIVE_MATERIAL, "native_values": NATIVE_VALUES}
        runtime_class = {"name": "iori-native-workload", "handler": "runc"}
        previous = self.render(config, **options)
        rendered = self.render(config, runtime_class=runtime_class, **options)
        self.assertNotEqual(rendered["Secret"]["metadata"]["name"], previous["Secret"]["metadata"]["name"])
        material = json.loads(base64.b64decode(rendered["Secret"]["data"]["config.json"]))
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

    def test_native_workload_can_use_local_plan_login_without_remote_peer(self):
        config = self.native_config()
        embedded = config["accountTemplate"]["owners"][0]["embeddedWorkload"]
        external = embedded.pop("planOwner")
        embedded["localPlan"] = {"profileId": "workload-profile", "material": {
            "clusterId": "cluster-fixture",
            "kubernetes": {"origin": "https://kube.fixture.test", "caFile": f"{KUBERNETES}/ca.crt",
                           "readTokenFile": f"{MATERIAL}/plan-material-reader"},
        }}
        materials = {name: value for name, value in NATIVE_MATERIAL.items() if not name.startswith("plan.")}
        materials["plan-material-reader"] = "scoped reader credential"
        inputs = {"materials": materials, "native_values": NATIVE_VALUES}
        rendered = self.render(config, workload_journal=True, **inputs)
        data = json.loads(base64.b64decode(rendered["Secret"]["data"]["config.json"]))
        owner = data["accountTemplate"]["owners"][0]["embeddedWorkload"]
        self.assertNotIn("planOwner", owner)
        self.assertEqual(owner["localPlan"]["database"], {
            "dsnFile": "/var/run/iori/workload-journal/plan.dsn", "caFile": "/var/run/iori/workload-journal/ca.crt",
        })
        volumes = rendered["Deployment"]["spec"]["template"]["spec"]["volumes"]
        journal, = [volume for volume in volumes if volume["name"] == "workload-journal"]
        self.assertIn({"secret": {"name": "iori-workload-plan-connection", "items": [{"key": "dsn", "path": "plan.dsn"}]}},
                      journal["projected"]["sources"])
        self.assertTrue(all("configmaps" not in rule["resources"] for rule in rendered["ClusterRole"]["rules"]))
        embedded["localPlan"]["preparation"] = {
            "profileDigest": f"sha256:{'a' * 64}",
            "subjectTokenAudience": "urn:subject",
            "vaultAudience": "urn:vault",
            "protectedOwnerCaFile": f"{MATERIAL}/delivery-owner-ca.pem",
            "policyOwner": peer("policy", f"https://iori-vault-projection-proof.{NAMESPACE}.svc.cluster.local:443"),
        }
        preparation_inputs = {**inputs, "materials": {
            **materials,
            "delivery-owner-ca.pem": NATIVE_SERVER_CA,
            "policy.crt": "policy client certificate",
            "policy.key": "policy client key",
        }}
        embedded["render"] = {"readOnlyRootFilesystem": True}
        self.render(config, workload_journal=True, **preparation_inputs,
                    error="localPlan preparation requires nativeWorkloadRuntimeClass")
        preparation_inputs["runtime_class"] = yaml.safe_load(
            (CHART.parent / "kind-mvp/prerequisites/iori-combined.yaml").read_text()
        )["nativeWorkloadRuntimeClass"]
        rendered = self.render(config, workload_journal=True, **preparation_inputs)
        prepared = json.loads(base64.b64decode(rendered["Secret"]["data"]["config.json"]))
        self.assertEqual(prepared["accountTemplate"]["owners"][0]["embeddedWorkload"]["render"], {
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
        for hook in (mutate_pod, validate_pod):
            scope, deployment = hook["matchConditions"]
            self.assertEqual(scope, account_only)
            self.assertEqual(deployment["name"], "application-deployment")
            self.assertIn("object.spec.serviceAccountName.matches('^iap-[0-9a-hjkmnp-tv-z]{17}$')", deployment["expression"])
            self.assertIn("ref.apiVersion == 'apps/v1' && ref.kind == 'ReplicaSet'", deployment["expression"])
            self.assertNotIn("object.metadata.labels", deployment["expression"])
            self.assertEqual(hook["failurePolicy"], "Fail")
            self.assertNotIn("objectSelector", hook)
        self.assertIn("request.operation == 'UPDATE' && has(oldObject.spec.serviceAccountName)",
                      validate_pod["matchConditions"][1]["expression"])
        self.assertIn("oldObject.metadata.ownerReferences.exists", validate_pod["matchConditions"][1]["expression"])
        self.assertNotIn("oldObject", mutate_pod["matchConditions"][1]["expression"])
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
        reader = embedded["localPlan"]["material"]["kubernetes"]
        read_token = reader.pop("readTokenFile")
        projected_inputs = {**preparation_inputs, "materials": dict(preparation_inputs["materials"])}
        del projected_inputs["materials"]["plan-material-reader"]
        projected = self.render(config, workload_journal=True, **projected_inputs)
        projected_material = projected["Secret"]["data"]
        self.assertNotIn("plan-material-reader", projected_material)
        projected_config = json.loads(base64.b64decode(projected_material["config.json"]))
        projected_plan = projected_config["accountTemplate"]["owners"][0]["embeddedWorkload"]["localPlan"]
        self.assertNotIn("readTokenFile", projected_plan["material"]["kubernetes"])
        self.assertEqual(projected["ClusterRole"]["rules"], rendered["ClusterRole"]["rules"])
        self.assertEqual(self.kubernetes_volume(projected["Deployment"]["spec"]["template"]["spec"]),
                         self.kubernetes_volume(rendered["Deployment"]["spec"]["template"]["spec"]))
        del embedded["localPlan"]["preparation"]
        self.render(config, workload_journal=True, **inputs, error="requires its scoped material reader token")
        reader["readTokenFile"] = read_token
        self.render(config, **inputs, error="requires the installed CNPG workload journal")
        embedded["planOwner"] = external
        self.render(config, workload_journal=True, **inputs, error="requires exactly one of localPlan or planOwner")
        del embedded["planOwner"]
        embedded["localPlan"]["material"]["kubernetes"]["readTokenFile"] = f"{MATERIAL}/absent"
        self.render(config, workload_journal=True, **inputs, error="requires its scoped material reader token")

    def test_ordinary_federated_profile_keeps_its_legacy_projection(self):
        config = deepcopy(CONFIG)
        del config["accountTemplate"]["installationWorkload"]
        config["accountTemplate"]["owners"][0] = {
            "kind": "workloads", "targetId": "initial-workload", "workloadComponentId": "worker",
            "control": peer("plan", "https://plan.fixture.test"),
        }
        rendered = self.render(config)
        pod = rendered["Deployment"]["spec"]["template"]["spec"]
        self.assertEqual(self.kubernetes_volume(pod)["projected"]["sources"][1:], [
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}},
        ])

    def test_profile_rejects_mixed_paths_and_authority(self):
        for key, value, message in (
            ("identityTokenFile", f"{KUBERNETES}/token", "exact separate Kubernetes"),
            ("deploymentTokenFile", f"{KUBERNETES}/../deployment-token", "exact separate Kubernetes"),
            ("kubernetesAudience", KANAME_ORIGIN, "requires the Kubernetes API audience"),
            ("kubernetesAudience", IORI_ORIGIN, "requires the Kubernetes API audience"),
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
        self.render(config, error="one installation-wide owner")

    def test_profile_requires_installed_peer_material(self):
        materials = deepcopy(TLS_MATERIAL)
        del materials["plan.key"]
        self.render(CONFIG, materials=materials, error="mTLS peer files must be in the read-only controller materials")


if __name__ == "__main__":
    unittest.main()
