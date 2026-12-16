#!/usr/bin/env python3
"""Render the complete Kind OpenBao application against installed public inputs."""

from base64 import b64decode, b64encode, urlsafe_b64encode
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
import sys
import unittest
from unittest.mock import patch
from uuid import NAMESPACE_DNS, uuid5

import yaml

import proxy as fixture
from bao_materials import SIGNING_PIN_ROLES, WAL_PIN_ROLES
from bao_projection import KANAME, OPENBAO, PROFILE, projection_jwt_inputs
from cnpg_mtls import CNPGMutualTLS, PREREQUISITES, RELEASE as POSTGRES
from controller_installation_workload import NATIVE_CLIENT_CA, NATIVE_SERVER_CA
from cold_install_values import OPENBAO_CA, install_openbao_ca


VALUES = PREREQUISITES / "iori-openbao.yaml"
INSTALLATION = "iori-mvp"
NAMESPACE = "prt-iori"
KANAME_NAMESPACE = "prt-kaname"
OPENBAO_NAMESPACE = "prt-openbao"
KANAME_IMAGE = "registry.kind/iori/kaname@sha256:e0bbdcc49c41c9dbcd25b5446fcfddf90bec7c94d915069c709111757eac7df9"
KUBE_ISSUER = "https://kubernetes.default.svc.cluster.local"
ADMISSION_CALLER = "spiffe://iori-kind.local/kubernetes/kube-apiserver"
DORMANT_IMAGE = "registry.k8s.io/pause@sha256:278fb9dbcca9518083ad1e11276933a2e96f23de604a3a08cc3c80002767d24c"
CONTROLLER = "openbao-authorization-controller"
PURPOSES = ("primary", "vault", "registration")
IMAGES = {
    key: f"registry.kind/iori-{name}@sha256:{digit * 64}"
    for key, name, digit in (
        ("api", "api", "1"), ("admin", "admin", "2"), ("adapter", "adapter", "3"),
        ("controller", "controller", "4"), ("projection", "vault-projection-owner", "5"),
        ("carrier", "launch-init", "6"), ("wal", "wal-owner", "7"),
    )
}


CARRIER = "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@" + IMAGES["carrier"].split("@")[1]
SIGNER = "-----BEGIN PUBLIC KEY-----\nZml4dHVyZQ==\n-----END PUBLIC KEY-----\n"
APPLICATION_SIGNER = "-----BEGIN PUBLIC KEY-----\nYXBw\n-----END PUBLIC KEY-----\n"


def carrier_record(digest=CARRIER.split("sha256:")[1]):
    statement = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://sigstore.dev/cosign/sign/v1",
                 "subject": [{"digest": {"sha256": digest}}]}
    return {
        "carrier-image": CARRIER, "publisher-public.pem": SIGNER, "publisher-key.sha256": sha256(SIGNER.encode()).hexdigest(),
        "signature-bundle.json": json.dumps({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": {"publicKey": {"hint": "fixture"}},
            "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "fixture"}],
                             "payload": b64encode(json.dumps(statement).encode()).decode()},
        }),
    }


def public_metadata(namespace, name, annotations=None):
    return {
        "name": name, "namespace": namespace, "uid": str(uuid5(NAMESPACE_DNS, f"{namespace}/{name}")),
        "resourceVersion": "1", "labels": {"app.kubernetes.io/managed-by": "Helm"},
        "annotations": dict(annotations or {}),
    }


def pod(docs, kind, name):
    return docs[kind, name]["spec"]["template"]["spec"]


def volumes(spec):
    return {volume["name"]: volume for volume in spec["volumes"]}


def secret_sources(spec, name):
    return {source["secret"]["name"]: source["secret"]["items"]
            for source in volumes(spec)[name]["projected"]["sources"] if "secret" in source}


class BaoInstallTests(CNPGMutualTLS):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Use the same packaged producer as the Kind install. Only the live
        # Kubernetes status and the database publication receipt are simulated.
        with patch.object(sys, "path", [str(PREREQUISITES / "kaname/tests"), *sys.path]):
            import test_kind_bao as producer

        cls.server.documents = producer.fixture_documents()
        cls.server.requests = []
        metadata = yaml.safe_load((PREREQUISITES / "kaname/Chart.yaml").read_text())
        chart = PREREQUISITES / "helm" / f'{metadata["name"]}-{metadata["version"]}.tgz'
        contracts = fixture.CHART.parent / "kaname"
        rendered = producer.helm(
            "kaname", chart, KANAME_NAMESPACE, "--dry-run=server", "--disable-openapi-validation",
            "--kubeconfig", str(cls.kubeconfig), "-f", str(PREREQUISITES / "kind-kaname.yaml"),
            "-f", str(PREREQUISITES / "helm/kind-identity/kaname-publication.yaml"),
            "--set-string", f"kaname.image={KANAME_IMAGE}",
            "--set-string", f'publication.adapterImage={IMAGES["adapter"]}',
            "--set-file", rf"publication.manifests.iori\.iam\.yaml={contracts}/iori.iam.yaml",
            "--set-file", rf"publication.manifests.iori-installation\.iam\.yaml={contracts}/iori-installation.iam.yaml",
        )
        if rendered.returncode != 0:
            raise AssertionError(rendered.stderr)
        cls.kaname_deployment, = [doc for doc in producer.resources(rendered)
                                  if doc["kind"] == "Deployment" and doc["metadata"]["name"] == "kaname"]

    def setUp(self):
        super().setUp()
        group = "admissionregistration.k8s.io/v1"
        webhooks = fixture.discovery(group, [
            ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration", False),
            ("validatingwebhookconfigurations", "ValidatingWebhookConfiguration", False),
        ])
        self.server.documents[f"/apis/{group}"]["resources"].extend(webhooks["resources"])

    def public_map(self, namespace, name, release, data, annotations=None):
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": public_metadata(namespace, name, annotations), "data": data,
        }, release)

    def ready_database(self):
        database = self.install_kind_database()
        self.assertFalse([name for kind, name in database if kind == "Secret"])
        owner = {"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "name": POSTGRES,
                 "uid": database["Cluster", POSTGRES]["metadata"]["uid"], "controller": True}
        for ordinal in (1, 2):
            name = f"{POSTGRES}-{ordinal}"
            self.add_installed_resource("Pod", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {
                    **public_metadata(NAMESPACE, name), "labels": {"cnpg.io/cluster": POSTGRES}, "ownerReferences": [owner],
                },
                "spec": {"nodeName": "iori-control-plane"},
                "status": {"phase": "Running", "podIP": f"10.244.0.{ordinal + 1}",
                           "conditions": [{"type": "Ready", "status": "True"}]},
            }, None)
            self.add_installed_resource("PersistentVolumeClaim", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": public_metadata(NAMESPACE, name),
                "spec": {"volumeName": f"pvc-original-{ordinal}"}, "status": {"phase": "Bound"},
            }, None)

    def install_public_identity(self):
        selection = {"module": "iori-controller-installation", "accountId": "acc1a18042d81fb438d6",
                     "serviceAccountName": "kacho-iori-controller",
                     "audience": "https://iori-api-private.prt-iori.svc.cluster.local:9443"}
        federation = json.dumps({
            **selection, "clientId": "soc0123456789abcdefg", "issuer": KUBE_ISSUER,
            "subject": "system:serviceaccount:prt-iori:iori-controller", "keyAlgorithm": "RS256",
            "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nZml4dHVyZQ==\n-----END PUBLIC KEY-----\n",
            "expiresAt": int((datetime.now(timezone.utc) + timedelta(hours=46)).timestamp()),
        }, indent=2) + "\n"
        self.public_map(KANAME_NAMESPACE, "iori-kind-identity", "iori-kind-identity", {
            "initial-federation.json": federation, "initial-federation.sha256": sha256(federation.encode()).hexdigest(),
            "signer.kid": "fixture-control-plane",
        })
        api = {"version": 1, "apiServiceIp": "10.96.0.1", "apiEndpointIp": "172.18.0.2",
               "apiEndpointPort": 6443, "federation": selection}
        self.public_map(KANAME_NAMESPACE, "iori-kind-identity-config", "iori-kind-identity", {"config.json": json.dumps(api)})
        self.public_map(KANAME_NAMESPACE, "kaname-publication-owner", "kaname", {"initial-federation.json": federation})
        self.add_installed_resource("Service", {
            "apiVersion": "v1", "kind": "Service", "metadata": public_metadata("default", "kubernetes"),
            "spec": {"type": "ClusterIP", "clusterIP": api["apiServiceIp"],
                     "ports": [{"name": "https", "port": 443, "targetPort": 6443, "protocol": "TCP"}]},
        }, None)
        self.add_installed_resource("Service", {
            "apiVersion": "v1", "kind": "Service", "metadata": public_metadata("prt-envoy", "public-gw-envoy"),
            "spec": {"type": "ClusterIP", "clusterIP": "10.96.51.17", "selector": {
                "gateway.envoyproxy.io/owning-gateway-name": "public-gw",
                "gateway.envoyproxy.io/owning-gateway-namespace": "prt-envoy",
            }, "ports": [{"port": 443, "targetPort": 10443}, {"port": 9096, "targetPort": 9096}]},
        }, None)

    def install_kaname(self):
        deployment = deepcopy(self.kaname_deployment)
        fingerprint = deployment["metadata"]["annotations"]["kaname.cloud/publication-delivery-fingerprint"]
        annotations = {"kaname.cloud/publication-profile": "initial-full-pod-v1",
                       "kaname.cloud/publication-delivery-fingerprint": fingerprint}
        self.public_map(KANAME_NAMESPACE, "kaname-publication-receipt", "kaname", {
            "revision": "1", "deliveryFingerprint": fingerprint, "digest": "sha256:" + "7" * 64,
            "catalogId": "8" * 64, "systemIdentifier": "1020304050607080", "databaseOID": "16384",
        }, annotations)
        primary = "https://iori-api.prt-iori.svc.cluster.local"
        self.public_map(KANAME_NAMESPACE, "kaname-config", "kaname", {"config.yaml": yaml.safe_dump({
            "authn": {"interactive-client": {"allowed-audiences": [primary, KANAME, OPENBAO]}},
        })})
        deployment["metadata"].update(public_metadata(KANAME_NAMESPACE, "kaname", deployment["metadata"]["annotations"]),
                                      generation=1)
        deployment["status"] = {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1,
                                "readyReplicas": 1, "availableReplicas": 1}
        self.add_installed_resource("Deployment", deployment, "kaname")
        self.public_map(KANAME_NAMESPACE, "kaname-server-public", "bao-certificates", {
            "kaname-server.spki.sha256": sha256(b"Kaname server").hexdigest(),
        })

    def install_public_trust(self):
        install_openbao_ca(self)
        self.public_map("prt-zot", "iori-launch-publisher", "iori-launch-publisher", carrier_record())
        self.public_map("prt-oci-publish", "application-publisher-public", "bao-certificates", {
            "publisher-public.pem": APPLICATION_SIGNER,
        })
        self.server.documents[fixture.OPENBAO_CA_PATH]["metadata"].update(uid=fixture.UID, resourceVersion="1")
        jwt, annotations = projection_jwt_inputs(INSTALLATION)
        self.public_map(OPENBAO_NAMESPACE, "openbao-iori-jwt-bootstrap", "openbao-jwt-authority", jwt, annotations)
        self.public_map(NAMESPACE, "bao-certificates-trust", "bao-certificates", {
            name + ".crt": OPENBAO_CA for name in (
                "kaname-server.ca", "public-gateway.ca", "backend-servers.ca", "candidate-client.ca", "controller-client.ca",
                "operator-client.ca", "workload-status.ca", "registry-client.ca", "wal-client.ca", "route-client.ca",
                "application-publisher-server.ca",
                "iori-postgres.anchor", "projection-client.ca", "proof-client.ca", "workload-observer-client.ca",
                "workload-readback-client.ca",
            )
        } | {"native-admission-server.ca.crt": NATIVE_SERVER_CA, "native-admission-client.ca.crt": NATIVE_CLIENT_CA})
        self.public_map(NAMESPACE, "iori-controller-apiserver-trust", "bao-certificates", {
            "ca.crt": NATIVE_CLIENT_CA, "callerUri": ADMISSION_CALLER,
        })
        self.public_map(NAMESPACE, "iori-certificates-public", "bao-certificates", {
            **{role + ".spki.sha256": sha256(role.encode()).hexdigest() for role in WAL_PIN_ROLES},
            **{role + ".ed25519": urlsafe_b64encode(sha256(role.encode()).digest()).decode().rstrip("=")
               for role in SIGNING_PIN_ROLES},
        })
        self.server.documents[fixture.ZOT_CA_PATH]["data"]["ca.crt"] = OPENBAO_CA

    def assert_key_agent(self, docs, spec, role):
        named = volumes(spec)
        agent, = [container for container in spec["initContainers"] if container["name"] == "openbao-agent"]
        self.assertNotIn("restartPolicy", agent)
        config = docs["ConfigMap", named["openbao-agent"]["configMap"]["name"]]
        self.assertTrue(config["immutable"])
        hcl = config["data"]["agent.hcl"]
        self.assertIn(f'role = "{role}"', hcl)
        self.assertIn('perms = "0400"', hcl)
        self.assertEqual(named["openbao-keys"]["emptyDir"]["medium"], "Memory")
        self.assertIn({"serviceAccountToken": {"audience": f"iori://kind/{role}", "expirationSeconds": 600, "path": "token"}},
                      named["openbao-identity"]["projected"]["sources"])
        for container in spec["containers"]:
            mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
            self.assertNotIn("openbao-identity", mounts)
            self.assertTrue(mounts["openbao-keys"]["readOnly"])
        return hcl

    def assert_receipt_permissions(self, docs):
        receipts = [f"iori-api-oauth-{purpose}-receipt" for purpose in PURPOSES]
        self.assertEqual(docs["Role", "iori-oauth-initializer"]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": receipts, "verbs": ["get", "update"]},
            {"apiGroups": ["apps"], "resources": ["deployments"], "resourceNames": ["iori-api"], "verbs": ["get"]},
        ])
        self.assertEqual(docs["Role", CONTROLLER]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"],
             "resourceNames": ["iori-api-oauth-vault-receipt", "iori-projection-public"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [PROFILE], "verbs": ["get", "patch"]},
        ])
        self.assertEqual(docs["RoleBinding", CONTROLLER]["subjects"], [
            {"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NAMESPACE},
        ])
        self.assertNotIn(("Role", "iori-admin-exec"), docs)
        self.assertEqual(docs["Role", "iori-admin-session"]["rules"], [
            {"apiGroups": [""], "resources": [resource], "resourceNames": ["iori-admin-0"], "verbs": verbs}
            for resource, verbs in (("pods", ["get"]), ("pods/portforward", ["get", "create"]))
        ])

    def test_full_kind_application_projects_credentials_without_reading_or_rendering_secrets(self):
        self.ready_database()
        self.install_public_identity()
        self.install_kaname()
        self.install_public_trust()
        self.server.requests.clear()
        docs = self.render({
            "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
            "kindApplication": {"enabled": True, "sourceRevision": fixture.REVISION, "images": IMAGES, "kanameImage": KANAME_IMAGE},
        }, release="iori", base_values=VALUES)

        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        audience_role = "iori-kubelet-registry-audience"
        policy = docs["ImageValidatingPolicy", "iori-base-signed-images"]["spec"]
        self.assertEqual(policy["credentials"], {"allowInsecureRegistry": False, "providers": ["default"]})
        self.assertEqual(policy["attestors"][0]["cosign"]["key"]["data"], SIGNER.strip())
        self.assertEqual(policy["attestors"][1]["cosign"]["key"]["data"], APPLICATION_SIGNER.strip())
        self.assertIn("request.namespace + '--' + object.spec.serviceAccountName", policy["validations"][-1]["expression"])
        self.assertIn("[attestors.application]", policy["validations"][-1]["expression"])
        self.assertIn("subject[0].annotations['iori.application-image'] == ref", policy["validations"][-1]["expression"])
        self.assertIn(CARRIER, policy["validations"][-1]["expression"])
        self.assertNotIn(IMAGES["carrier"], json.dumps(list(docs.values())))
        self.assertEqual(docs["ClusterRoleBinding", audience_role]["subjects"], [{
            "apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "system:node:iori-control-plane",
        }])
        self.assertEqual(docs["ClusterRole", audience_role]["rules"], [{
            "apiGroups": [""], "resources": ["https://zot.prt-zot.svc.cluster.local:5000/runtime"],
            "verbs": ["request-serviceaccounts-token-audience"],
        }])
        self.assertFalse([path for path in self.server.requests if "secrets" in path.split("/")])
        self.assertTrue({
            "/api/v1/namespaces/default/services/kubernetes",
            "/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity",
            "/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config",
            "/api/v1/namespaces/prt-kaname/configmaps/kaname-publication-owner",
            "/api/v1/namespaces/prt-kaname/configmaps/kaname-publication-receipt",
            "/api/v1/namespaces/prt-iori/configmaps/iori-controller-apiserver-trust",
        }.issubset(self.server.requests))
        for (kind, name), resource in docs.items():
            if kind == "ConfigMap":
                for field, value in resource.get("data", {}).items():
                    self.assertFalse(re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", value), f"{name}/{field}")
            if kind in {"Role", "ClusterRole"}:
                self.assertTrue(all(not {"*", "secrets"}.intersection(rule.get("resources", ()))
                                    for rule in resource["rules"]), name)

        for kind, name, image in (
            ("Deployment", "iori-api", "api"), ("Deployment", "iori-controller", "controller"),
            ("Deployment", "iori-acl-controller", "projection"), ("Deployment", "iori-proxy", "adapter"),
            ("StatefulSet", "iori-admin", "admin"), ("Job", CONTROLLER, "adapter"),
        ):
            with self.subTest(workload=name):
                workload = pod(docs, kind, name)
                self.assertEqual(workload["containers"][0]["image"], IMAGES[image])
                self.assertFalse(workload["automountServiceAccountToken"])
                self.assertEqual(docs[kind, name]["metadata"]["namespace"], OPENBAO_NAMESPACE if name == CONTROLLER else NAMESPACE)

        api = pod(docs, "Deployment", "iori-api")
        hcl = self.assert_key_agent(docs, api, "iori-reader")
        public = docs["ConfigMap", "iori-api-config"]
        descriptor = (fixture.CHART / "files/kind/kaname-registration.pb").read_bytes()
        self.assertEqual(sha256(b64decode(public["binaryData"]["kaname-api.pb"])).hexdigest(), sha256(descriptor).hexdigest())
        self.assertEqual(json.loads(public["data"]["config.json"])["runtime"]["registration"]["modelRevision"], "1")
        self.assertIn("tls-api-private", secret_sources(api, "material"))
        self.assertEqual(secret_sources(api, "material")["tls-application-publisher-client"], [
            {"key": "tls.crt", "path": "api-to-publisher.crt"}, {"key": "tls.key", "path": "api-to-publisher.key"},
        ])
        pipeline = json.loads(public["data"]["config.json"])["runtime"]["imagePipeline"]
        self.assertEqual(pipeline["registry"], IMAGES["carrier"].split("/")[0])
        self.assertEqual(pipeline["owner"]["tls"]["caFile"], "/var/run/iori/api/publisher-ca.crt")
        self.assertEqual(secret_sources(api, "material")["tls-iori-postgres-api"], [
            {"key": "tls.crt", "path": "postgres-client.crt"}, {"key": "tls.key", "path": "postgres-client.key"},
        ])
        admin = pod(docs, "StatefulSet", "iori-admin")["containers"][0]
        env = {entry["name"]: entry for entry in admin["env"]}
        self.assertEqual(env["IORI_ADMIN_TUNNEL"]["value"], "enabled")
        for purpose in PURPOSES:
            name = f"iori-api-oauth-{purpose}"
            receipt = name + "-receipt"
            self.assertIn(f"platform-secrets/data/prt-iori/cli-oauth/{purpose}/v1/credentials", hcl)
            self.assertEqual(volumes(api)[name]["emptyDir"]["medium"], "Memory")
            self.assertEqual(volumes(api)[receipt]["configMap"]["name"], receipt)
            self.assertFalse(volumes(api)[receipt]["configMap"].get("optional", False))
            self.assertEqual(env[f"IORI_ADMIN_{purpose.upper()}_CLIENT_ID"]["valueFrom"], {
                "configMapKeyRef": {"name": receipt, "key": "client-id"},
            })
            job = docs["Job", name]
            self.assertNotIn("helm.sh/hook", job["metadata"].get("annotations", {}))
            self.assertEqual(job["spec"]["template"]["spec"]["serviceAccountName"], "iori-oauth-initializer")
            self.assertFalse(docs["ConfigMap", receipt].get("data"))
        self.assert_receipt_permissions(docs)

        assignment = pod(docs, "Deployment", "iori-controller")
        self.assert_full_assignment(docs, assignment, public)
        acl = pod(docs, "Deployment", "iori-acl-controller")
        self.assertIn("tls-iori-projection-reconcile-metadata", secret_sources(acl, "material"))
        self.assertEqual(volumes(acl)["openbao-readback"]["configMap"]["name"], PROFILE)
        self.assertFalse(docs["ConfigMap", PROFILE].get("data"))
        auditor = pod(docs, "Job", CONTROLLER)
        agent, = auditor["initContainers"]
        self.assertEqual((agent["name"], agent["restartPolicy"]), ("openbao-agent", "Always"))
        self.assertEqual(auditor["serviceAccountName"], CONTROLLER)
        self.assertEqual(volumes(auditor)["agent-auth"]["projected"]["sources"], [
            {"serviceAccountToken": {"audience": f"iori://kind/{CONTROLLER}", "expirationSeconds": 600, "path": "token"}},
        ])

        proxy = pod(docs, "Deployment", "iori-proxy")
        self.assert_key_agent(docs, proxy, "iori-proxy-reader")
        for spec, names in ((proxy, ("genesis", "open-database-clients")), (api, ("wait-database-clients",))):
            init = {container["name"]: container for container in spec["initContainers"]}
            for name in names:
                with self.subTest(wal_stage=name):
                    self.assertEqual(init[name]["image"], IMAGES["wal"])
        for volume, leaf in (
            ("registry", "tls-registry-owner"), ("postgres-wal", "tls-wal-owner"),
            ("vault-projection-proof", "tls-projection-proof"), ("openbao-user", "tls-vault-route"),
            ("openbao-workload", "tls-workload-guard"), ("workload-delivery", "tls-workload-delivery"),
            ("installation-observation", "tls-workload-observer"), ("installation-observation", "tls-workload-readback"),
        ):
            with self.subTest(volume=volume, leaf=leaf):
                self.assertIn(leaf, secret_sources(proxy, volume))
        proxy_labels = docs["Deployment", "iori-proxy"]["spec"]["template"]["metadata"]["labels"]
        for name in ("iori-registry-owner", "iori-wal-owner", "iori-vault-route", "iori-vault-projection-proof",
                     "iori-workload-delivery-owner", "iori-vault-workload-route", "iori-workload-fence-readback",
                     "iori-workload-observer", "iori-workload-readback"):
            with self.subTest(service=name):
                service_selector = docs["Service", name]["spec"]["selector"]
                self.assertTrue(service_selector)
                self.assertLessEqual(service_selector.items(), proxy_labels.items())

    def assert_full_assignment(self, docs, assignment, public_api):
        material_source = volumes(assignment)["material"]["projected"]["sources"][0]["configMap"]["name"]
        material = docs["ConfigMap", material_source]
        self.assertTrue(material["immutable"])
        self.assertEqual(material["data"]["kube-apiserver-client-ca.crt"], NATIVE_CLIENT_CA)
        config = json.loads(material["data"]["config.json"])
        self.assertNotIn("coldStart", config)
        account = config["accountTemplate"]
        self.assertTrue(account["installationProjects"])
        workload = account["installationWorkload"]
        self.assertEqual(workload["dormantImage"], DORMANT_IMAGE)
        self.assertEqual(workload["nativeAdmission"]["callerUri"], ADMISSION_CALLER)
        embedded = account["owners"][0]["embeddedWorkload"]
        api_profile = json.loads(public_api["data"]["config.json"])["vaultProjectionAuthority"]["nativeWorkloads"]
        self.assertEqual(embedded["localPlan"]["preparation"]["profileDigest"], api_profile["profileDigest"])
        self.assertEqual(embedded["render"]["runtimeClassName"], "iori-native-workload")
        self.assertEqual(volumes(assignment)["state"]["persistentVolumeClaim"]["claimName"], "iori-controller-state")
        self.assertTrue({
            "tls-controller", "tls-controller-wal", "tls-workload-owner", "tls-native-admission",
            "tls-controller-plan-policy", "tls-controller-workload-observer-client", "tls-controller-workload-readback-client",
        }.issubset(secret_sources(assignment, "material")))
        self.assertIn(fixture.ZOT_TOKEN, volumes(assignment)["material"]["projected"]["sources"])
        for volume, role in (("workload-journal", "fence"), ("workload-plan-journal", "plan")):
            self.assertIn(f"tls-iori-postgres-workload-{role}", secret_sources(assignment, volume))
        connections = docs["ConfigMap", "iori-controller-postgres-connections"]["data"]
        self.assertIn("postgresql://iori_workload_fence@iori-postgres-rw.prt-iori.svc:5432/iori?", connections["dsn"])
        self.assertIn("postgresql://iori_workload_plan@iori-postgres-rw.prt-iori.svc:5432/iori?", connections["plan.dsn"])

        listener = docs["Service", "iori-controller-native-create"]["spec"]
        self.assertTrue(listener["publishNotReadyAddresses"])
        for kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
            hooks = docs[kind, "iori-controller-native-create"]["webhooks"]
            self.assertTrue(hooks)
            for hook in hooks:
                self.assertEqual(hook["failurePolicy"], "Fail")
                self.assertEqual(b64decode(hook["clientConfig"]["caBundle"]), NATIVE_SERVER_CA.encode())
        network = docs["NetworkPolicy", "iori-controller"]["spec"]
        self.assertEqual(network["ingress"], [{
            "from": [{"ipBlock": {"cidr": "172.18.0.2/32"}}], "ports": [{"protocol": "TCP", "port": 9444}],
        }])
        self.assertIn({
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-zot"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "zot", "app.kubernetes.io/instance": "zot"}}}],
            "ports": [{"protocol": "TCP", "port": 5000}],
        }, network["egress"])

    def test_kind_rejects_unsealed_or_inconsistent_carrier_records(self):
        self.ready_database()
        self.install_public_identity()
        self.install_kaname()
        self.install_public_trust()
        path = "/api/v1/namespaces/prt-zot/configmaps/iori-launch-publisher"
        for sealed, change, reason in (
            (False, {}, "missing immutable public record"),
            (True, {"carrier-image": IMAGES["carrier"]}, "invalid Kind carrier publication"),
            (True, {"publisher-key.sha256": "0" * 64}, "invalid Kind carrier publication"),
            (True, {"signature-bundle.json": "{}"}, "invalid Kind carrier signature bundle"),
            (True, carrier_record("a" * 64), "signature subject does not match"),
        ):
            with self.subTest(reason=reason, fields=tuple(change)):
                self.server.documents[path].update(immutable=sealed, data=carrier_record() | change)
                self.render({
                    "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
                    "kindApplication": {"enabled": True, "sourceRevision": fixture.REVISION,
                                        "images": IMAGES, "kanameImage": KANAME_IMAGE},
                }, release="iori", base_values=VALUES, expected=reason)

    def test_kind_rejects_a_single_signer_for_platform_and_application(self):
        self.ready_database()
        self.install_public_identity()
        self.install_kaname()
        self.install_public_trust()
        path = "/api/v1/namespaces/prt-oci-publish/configmaps/application-publisher-public"
        self.server.documents[path]["data"]["publisher-public.pem"] = SIGNER
        self.render({
            "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
            "kindApplication": {"enabled": True, "sourceRevision": fixture.REVISION, "images": IMAGES, "kanameImage": KANAME_IMAGE},
        }, release="iori", base_values=VALUES, expected="independent application signing key")

    def test_kind_rejects_kaname_image_or_publication_drift(self):
        self.ready_database()
        self.install_public_identity()
        self.install_kaname()
        self.install_public_trust()
        for image, reason in (
            (KANAME_IMAGE.split("@")[0] + "@sha256:" + "b" * 64, "approved digest"),
            (KANAME_IMAGE.replace("registry.kind", "another.kind"), "expected Kaname image"),
        ):
            with self.subTest(image=image):
                self.render({
                    "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
                    "kindApplication": {"enabled": True, "sourceRevision": fixture.REVISION,
                                        "images": IMAGES, "kanameImage": image},
                }, release="iori", base_values=VALUES, expected=reason)

    def test_kind_pins_both_agents_and_the_complete_publication_sequence(self):
        self.ready_database()
        self.install_public_identity()
        self.install_kaname()
        self.install_public_trust()
        path = "/apis/apps/v1/namespaces/prt-kaname/deployments/kaname"
        installed = self.server.documents[path]
        for name, field, value, reason in (
            ("openbao-private-agent", None, None, "complete initial publication lifecycle"),
            ("openbao-private-agent", "restartPolicy", None, "pinned OpenBao"),
            ("openbao-private-agent", "image", IMAGES["adapter"], "pinned OpenBao"),
            ("openbao-private-agent", "args", ["agent", "-config=/other"], "pinned OpenBao"),
            ("openbao-agent", "restartPolicy", "Always", "must complete before"),
            ("migrate", "restartPolicy", None, "migration sidecar"),
            ("publish-receipt", "restartPolicy", "Always", "must complete before"),
        ):
            with self.subTest(name=name, field=field):
                deployment = self.server.documents[path] = deepcopy(installed)
                init = deployment["spec"]["template"]["spec"]["initContainers"]
                selected, = [item for item in init if item["name"] == name]
                if field is None:
                    init.remove(selected)
                elif value is None:
                    del selected[field]
                else:
                    selected[field] = value
                self.render({
                    "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
                    "kindApplication": {"enabled": True, "sourceRevision": fixture.REVISION,
                                        "images": IMAGES, "kanameImage": KANAME_IMAGE},
                }, release="iori", base_values=VALUES, expected=reason)

    def test_kind_rejects_native_admission_client_ca_mismatch(self):
        self.ready_database()
        self.install_public_identity()
        self.install_kaname()
        self.install_public_trust()
        path = "/api/v1/namespaces/prt-iori/configmaps/iori-controller-apiserver-trust"
        self.server.documents[path]["data"]["ca.crt"] = NATIVE_SERVER_CA
        self.render({
            "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
            "kindApplication": {"enabled": True, "sourceRevision": fixture.REVISION, "images": IMAGES, "kanameImage": KANAME_IMAGE},
        }, release="iori", base_values=VALUES,
           expected="Kind native admission client CA differs from native-admission-client.ca.crt")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoInstallTests(name) for name in loader.getTestCaseNames(BaoInstallTests)
                              if name in BaoInstallTests.__dict__)


if __name__ == "__main__":
    unittest.main()
