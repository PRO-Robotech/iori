#!/usr/bin/env python3
"""Render the complete Kind OpenBao application against installed public inputs."""

from base64 import b64decode, b64encode, urlsafe_b64encode
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import NAMESPACE_DNS, uuid5

import yaml

import proxy as fixture
from bao_materials import SIGNING_PIN_ROLES, WAL_PIN_ROLES
from proxy import KANAME, OPENBAO, PROJECTION_RECEIPT as PROFILE, projection_jwt_inputs
from cnpg_mtls import CNPGMutualTLS, PREREQUISITES, RELEASE as POSTGRES
from controller_installation_workload import (
    CERT_MANAGER_UID, GATEWAY_CLASS_UID, NATIVE_CERTIFICATE, NATIVE_LISTEN, NATIVE_SERVICE,
)
from cold_install_values import OPENBAO_CA, install_openbao_ca


VALUES = PREREQUISITES / "iori-openbao.yaml"
INSTALLATION = "iori-mvp"
NAMESPACE = "prt-iori"
IORI_CERTIFICATE_TRUST = "/api/v1/namespaces/prt-iori/configmaps/bao-certificates-trust"
OPENBAO_KEY_DIR = fixture.OPENBAO_KEY_DIR
KIND_RUNTIME_SECRET = fixture.KIND_RUNTIME_SECRET
KANAME_NAMESPACE = "prt-kaname"
OPENBAO_NAMESPACE = "prt-openbao"
OPENBAO_IMAGE = fixture.KIND_OPENBAO_IMAGE
KANAME_IMAGE = "registry.kind/iori/kaname@sha256:ffac4bb0c673687c79879e0c9c09723232d1adedcc3250f34f9fda135de04663"
KUBE_ISSUER = "https://kubernetes.default.svc.cluster.local"
KUBE_SLICE = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes"
API_BACKEND = "172.19.0.2"
API_ORIGIN = f"https://{API_BACKEND}:6443"
DORMANT_IMAGE = "registry.k8s.io/pause@sha256:278fb9dbcca9518083ad1e11276933a2e96f23de604a3a08cc3c80002767d24c"
CONTROLLER = "openbao-authorization-controller"
GATEWAY = "iori-gateway"
GATEWAY_ACCOUNT = "kacho-iori-gateway"
PURPOSES = ("primary", "vault", "registration")
IMAGES = {
    key: f"registry.kind/iori-{name}@sha256:{digit * 64}"
    for key, name, digit in (
        ("api", "api", "1"), ("admin", "admin", "2"), ("adapter", "adapter", "3"),
        ("controller", "controller", "4"), ("projection", "vault-projection-owner", "5"),
        ("carrier", "launch-init", "6"), ("wal", "wal-owner", "7"),
    )
}


CARRIER_DIGEST = IMAGES["carrier"].split("@")[1]
CARRIER = f"zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@{CARRIER_DIGEST}"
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
    by_secret = {}
    for source in volumes(spec)[name]["projected"]["sources"]:
        if "secret" in source:
            secret = source["secret"]
            by_secret.setdefault(secret["name"], []).extend(secret["items"])
    return by_secret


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
        discovery = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        self.server.documents["/apis"]["groups"].append({
            "name": "discovery.k8s.io", "versions": [discovery], "preferredVersion": discovery,
        })
        self.server.documents["/apis/discovery.k8s.io/v1"] = fixture.discovery(
            "discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)],
        )

    def public_map(self, namespace, name, release, data, annotations=None):
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": public_metadata(namespace, name, annotations), "data": data,
        }, release)

    def ready_database(self):
        database = self.install_kind_database()
        self.assertFalse([name for kind, name in database if kind == "Secret"])
        self.install_wal_placement(database["Cluster", POSTGRES])

    def install_public_identity(self):
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": public_metadata("prt-observability", "iori-observation-registry",
                                        {"helm.sh/resource-policy": "keep"}),
            "data": {"registry.json": '{"version":1,"tenants":{},"routes":{},"revoked":{}}'},
        }, "iori-observability")
        group = "gateway.networking.k8s.io/v1"
        self.server.documents[f"/apis/{group}"]["resources"].extend(fixture.discovery(group, [
            ("gatewayclasses", "GatewayClass", False),
        ])["resources"])
        self.server.documents[f"/apis/{group}/gatewayclasses/envoy"] = {
            "apiVersion": group, "kind": "GatewayClass", "metadata": {"name": "envoy", "uid": GATEWAY_CLASS_UID},
            "spec": {"controllerName": "gateway.envoyproxy.io/prt-envoy"},
        }
        self.server.documents["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"namespace": "prt-cert-manager", "name": "cert-manager", "uid": CERT_MANAGER_UID, "resourceVersion": "114"},
        }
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
        api = {"version": 1, "apiServiceIp": "10.96.0.1", "apiEndpointIp": API_BACKEND,
               "apiEndpointPort": 6443, "federation": selection}
        self.public_map(KANAME_NAMESPACE, "iori-kind-identity-config", "iori-kind-identity", {"config.json": json.dumps(api)})
        self.public_map(KANAME_NAMESPACE, "kaname-publication-owner", "kaname", {"initial-federation.json": federation})
        self.add_installed_resource("Service", {
            "apiVersion": "v1", "kind": "Service", "metadata": public_metadata("default", "kubernetes"),
            "spec": {"type": "ClusterIP", "clusterIP": api["apiServiceIp"],
                     "ports": [{"name": "https", "port": 443, "targetPort": 6443, "protocol": "TCP"}]},
        }, None)
        self.server.documents[KUBE_SLICE] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"namespace": "default", "name": "kubernetes",
                         "labels": {"kubernetes.io/service-name": "kubernetes"}},
            "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
            "endpoints": [{"addresses": [API_BACKEND], "conditions": {"ready": True}}],
        }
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
        self.public_map(OPENBAO_NAMESPACE, "openbao-iori-jwt-bootstrap", "openbao", jwt, annotations)
        self.public_map(NAMESPACE, "bao-certificates-trust", "bao-certificates", {
            name + ".crt": OPENBAO_CA for name in (
                "root", "kaname-server.ca", "public-gateway.ca", "backend-servers.ca", "candidate-client.ca", "controller-client.ca",
                "operator-client.ca", "proxy-client.ca", "kaname-internal.ca", "kaname-login-edge.ca",
                "application-publisher-server.ca",
                "iori-postgres.anchor", "projection-client.ca", "proof-client.ca", "workload-observer-client.ca",
                "workload-readback-client.ca",
            )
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
        self.assertEqual(agent["image"], OPENBAO_IMAGE)
        hcl_source, ca_source = named["openbao-agent"]["projected"]["sources"]
        self.assertEqual(hcl_source["configMap"]["items"], [{"key": "agent.hcl", "path": "agent.hcl"}])
        self.assertEqual(ca_source, {"configMap": {"name": "trust-openbao-server",
                                                  "items": [{"key": "ca.crt", "path": "ca.crt"}]}})
        config = docs["ConfigMap", hcl_source["configMap"]["name"]]
        self.assertTrue(config["immutable"])
        self.assertEqual(set(config["data"]), {"agent.hcl"})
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
        self.assertEqual(docs["Role", GATEWAY_ACCOUNT]["rules"], [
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

    def prepare_kind_application(self):
        self.ready_database()
        self.install_public_identity()
        self.install_kaname()
        self.install_public_trust()
        return {
            "walAdmission": {"enabled": False}, "postgresql": {"enabled": False},
            "kindApplication": {"enabled": True, "sourceRevision": fixture.REVISION, "images": IMAGES, "kanameImage": KANAME_IMAGE},
        }

    def test_full_kind_application_projects_credentials_without_reading_or_rendering_secrets(self):
        values = self.prepare_kind_application()
        self.server.requests.clear()
        docs = self.render(values, release="iori", base_values=VALUES)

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
            KUBE_SLICE,
            "/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity",
            "/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config",
            "/api/v1/namespaces/prt-kaname/configmaps/kaname-publication-owner",
            "/api/v1/namespaces/prt-kaname/configmaps/kaname-publication-receipt",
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
            ("StatefulSet", "iori-admin", "admin"), ("StatefulSet", GATEWAY, "adapter"),
            ("Job", CONTROLLER, "adapter"),
        ):
            with self.subTest(workload=name):
                workload = pod(docs, kind, name)
                self.assertEqual(workload["containers"][0]["image"], IMAGES[image])
                self.assertFalse(workload["automountServiceAccountToken"])
                self.assertEqual(docs[kind, name]["metadata"]["namespace"], OPENBAO_NAMESPACE if name == CONTROLLER else NAMESPACE)
                if name != CONTROLLER:
                    for volume in workload["volumes"]:
                        sources = [volume, *volume.get("projected", {}).get("sources", [])]
                        for source in sources:
                            self.assertNotEqual(source.get("configMap", {}).get("name"), "bao-certificates-trust")
                            if source.get("configMap", {}).get("name", "").startswith("trust-"):
                                self.assertEqual({item["key"] for item in source["configMap"]["items"]}, {"ca.crt"})

        api = pod(docs, "Deployment", "iori-api")
        hcl = self.assert_key_agent(docs, api, "iori-reader")
        public = docs["ConfigMap", "iori-api-config"]
        descriptor = (fixture.CHART / "files/kind/kaname-registration.pb").read_bytes()
        self.assertEqual(sha256(b64decode(public["binaryData"]["kaname-api.pb"])).hexdigest(), sha256(descriptor).hexdigest())
        api_config = json.loads(public["data"]["config.json"])
        self.assertEqual(api_config["runtime"]["registration"]["modelRevision"], "1")
        api_sources = secret_sources(api, "material")
        self.assert_tls_aliases(self.projected_files(volumes(api)["material"]["projected"]["sources"]),
                                "tls-iori-api-server", "api", "api-private", "api-projection", "api-maintenance")
        self.assertEqual(api_sources["tls-iori-api-to-kaname-client"], [
            {"key": "tls.crt", "path": "api-to-kaname.crt"}, {"key": "tls.key", "path": "api-to-kaname.key"},
        ])
        self.assertEqual(api_sources["tls-iori-registration-to-kaname-client"], [
            {"key": "tls.crt", "path": "kaname-registration-reader.crt"}, {"key": "tls.key", "path": "kaname-registration-reader.key"},
        ])
        self.assertEqual(api_config["runtime"]["kanameAuthorities"]["registration"]["tls"]["keyFile"],
                         "/var/run/iori/api/kaname-registration-reader.key")
        for tls in (api_config["runtime"]["publicKaname"]["tls"], api_config["runtime"]["privateKaname"]["tls"],
                    api_config["platform"]["vault"]["protected"]["kaname"]["tls"],
                    api_config["vaultProjectionAuthority"]["kaname"]["tls"],
                    *(api_config["cliLogin"][mode]["kaname"]["inspectionTls"] for mode in PURPOSES)):
            self.assertEqual(tls, {"caFile": "/var/run/iori/api/kaname-ca.crt",
                                   "certificateFile": "/var/run/iori/api/api-to-kaname.crt",
                                   "keyFile": "/var/run/iori/api/api-to-kaname.key"})
        self.assertEqual(api_sources["tls-iori-api-to-application-publisher-client"], [
            {"key": "tls.crt", "path": "api-to-publisher.crt"}, {"key": "tls.key", "path": "api-to-publisher.key"},
        ])
        pipeline = api_config["runtime"]["imagePipeline"]
        self.assertEqual(pipeline["registry"], IMAGES["carrier"].split("/")[0])
        self.assertEqual(pipeline["owner"]["tls"]["caFile"], "/var/run/iori/api/publisher-ca.crt")
        self.assertEqual(secret_sources(api, "material")["tls-iori-api-to-postgres-client"], [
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
            self.assertNotIn(("Job", name), docs)
            self.assertFalse(docs["ConfigMap", receipt].get("data"))
        self.assert_receipt_permissions(docs)

        gateway = pod(docs, "StatefulSet", GATEWAY)
        self.assertEqual(gateway["serviceAccountName"], GATEWAY_ACCOUNT)
        prepare, bootstrap = gateway["initContainers"]
        self.assertEqual(prepare["args"], ["prepare-gateway", API_ORIGIN])
        self.assertEqual((prepare["image"], bootstrap["image"]), (IMAGES["adapter"], OPENBAO_IMAGE))
        self.assertEqual(bootstrap["args"], ["gateway-oauth"])
        self.assertNotIn("restartPolicy", bootstrap)
        serve, = gateway["containers"]
        self.assertEqual(serve["args"], ["public-gateway"])
        self.assertEqual(serve["volumeMounts"], [
            {"name": "gateway", "mountPath": "/var/run/iori/gateway", "readOnly": True},
        ])
        self.assertEqual(set(secret_sources(gateway, "enrollment")), {
            "tls-iori-bootstrap-to-kaname-client", "tls-iori-oauth-bootstrap-to-kaname-client",
        })
        self.assertEqual(secret_sources(gateway, "gateway"), {
            f"tls-iori-gateway-{role}": [{"key": "tls.crt", "path": f"{peer}.crt"},
                                         {"key": "tls.key", "path": f"{peer}.key"}]
            for role, peer in (("server", "server"), ("to-kaname-login-client", "login"), ("to-kaname-client", "iam"))
        })

        assignment = pod(docs, "Deployment", "iori-controller")
        self.assert_full_assignment(docs, assignment, public)
        acl = pod(docs, "Deployment", "iori-acl-controller")
        self.assertIn("tls-iori-acl-controller-to-openbao-metadata-client", secret_sources(acl, "material"))
        self.assertEqual(volumes(acl)["openbao-readback"]["configMap"]["name"], PROFILE)
        self.assertFalse(docs["ConfigMap", PROFILE].get("data"))
        auditor = pod(docs, "Job", CONTROLLER)
        agent, = auditor["initContainers"]
        self.assertEqual((agent["name"], agent["restartPolicy"]), ("openbao-agent", "Always"))
        self.assertEqual(agent["image"], OPENBAO_IMAGE)
        self.assertEqual(auditor["serviceAccountName"], CONTROLLER)
        controller, = auditor["containers"]
        self.assertEqual(controller["args"], [CONTROLLER, API_ORIGIN])
        api_routes = [rule for rule in docs["NetworkPolicy", CONTROLLER]["spec"]["egress"]
                      if any("ipBlock" in target for target in rule["to"])]
        self.assertEqual(api_routes, [{"to": [{"ipBlock": {"cidr": f"{API_BACKEND}/32"}}],
                                      "ports": [{"protocol": "TCP", "port": 6443}]}])
        self.assertEqual(volumes(auditor)["agent-auth"]["projected"]["sources"], [
            {"serviceAccountToken": {"audience": f"iori://kind/{CONTROLLER}", "expirationSeconds": 600, "path": "token"}},
        ])

        proxy = pod(docs, "Deployment", "iori-proxy")
        self.assert_key_agent(docs, proxy, "iori-proxy-reader")
        migration, = [c for c in api["initContainers"] if c["name"] == "iori-migrate"]
        self.assertEqual(migration["image"], IMAGES["api"])
        self.assertIn("--require-wal", migration["args"])
        self.assertNotIn("restartPolicy", migration)
        self.assertNotIn("database-clients", {m["name"] for c in api["containers"] for m in c["volumeMounts"]})
        self.assertEqual(proxy["containers"][0]["args"][-2:], ["--wal-controller", "--wal-clients"])
        self.assertNotIn("database-clients", {m["name"] for c in proxy["initContainers"] for m in c["volumeMounts"]})
        for volume in ("registry", "postgres-wal", "vault-projection-proof", "openbao-user",
                       "openbao-workload", "workload-delivery", "kubernetes", "installation-observation"):
            with self.subTest(volume=volume):
                self.assertIn("tls-iori-proxy-server", secret_sources(proxy, volume))
        observation_files = self.projected_files(volumes(proxy)["installation-observation"]["projected"]["sources"])
        self.assert_tls_aliases(observation_files, "tls-iori-proxy-server", "sampler", "readback")
        for volume in ("openbao-user", "openbao-workload", "workload-delivery"):
            with self.subTest(volume=volume):
                self.assertEqual(secret_sources(proxy, volume)["tls-iori-proxy-to-kaname-client"], [
                    {"key": "tls.crt", "path": "proxy-to-kaname.crt"}, {"key": "tls.key", "path": "proxy-to-kaname.key"},
                ])
        proxy_labels = docs["Deployment", "iori-proxy"]["spec"]["template"]["metadata"]["labels"]
        for name in ("iori-registry-owner", "iori-wal-owner", "iori-vault-route", "iori-vault-projection-proof",
                     "iori-workload-delivery-owner", "iori-vault-workload-route", "iori-workload-fence-readback",
                     "iori-workload-observer", "iori-workload-readback"):
            with self.subTest(service=name):
                service_selector = docs["Service", name]["spec"]["selector"]
                self.assertTrue(service_selector)
                self.assertLessEqual(service_selector.items(), proxy_labels.items())

    def test_one_iori_release_has_six_workloads_and_projects_only_cli_ids_to_proxy_main(self):
        values = self.prepare_kind_application()
        docs = self.render(values, release="iori", base_values=VALUES)
        controller_peer = {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-controller", "app.kubernetes.io/instance": "iori-controller",
        }}}
        proxy_peer = {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
        }}}
        proxy_ingress = docs["NetworkPolicy", "iori-proxy"]["spec"]["ingress"]
        wal_ingress, = [rule for rule in proxy_ingress if rule["ports"] == [{"port": "postgres-wal", "protocol": "TCP"}]]
        self.assertIn(controller_peer, wal_ingress["from"])
        controller_egress = docs["NetworkPolicy", "iori-controller"]["spec"]["egress"]
        self.assertIn({"to": [proxy_peer], "ports": [{"protocol": "TCP", "port": 10443}]}, controller_egress)
        volumes = docs["Deployment", "iori-proxy"]["spec"]["template"]["spec"]["volumes"]
        wal_material = next(volume["projected"]["sources"][0]["configMap"]["name"] for volume in volumes
                            if volume["name"] == "postgres-wal")
        wal_config = json.loads(docs["ConfigMap", wal_material]["data"]["config.json"])
        self.assertEqual(wal_config["allowedCallers"]["assignmentController"], {
            "uri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy",
            "spkiSha256": sha256(b"iori-controller-to-proxy-client").hexdigest(),
        })
        route = "iori-vault-route"
        for kind in ("Deployment", "ServiceAccount", "NetworkPolicy"):
            self.assertNotIn((kind, route), docs)
        controller_kinds = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob"}
        self.assertEqual({(kind, name) for kind, name in docs if kind in controller_kinds and kind != "Job"}, {
            ("Deployment", "iori-api"), ("Deployment", "iori-controller"), ("Deployment", "iori-acl-controller"),
            ("Deployment", "iori-proxy"), ("StatefulSet", "iori-admin"), ("StatefulSet", GATEWAY),
        })
        self.assertEqual({name for kind, name in docs if kind == "Job"}, {CONTROLLER})
        gateway = docs["StatefulSet", GATEWAY]["spec"]
        self.assertEqual((gateway["replicas"], gateway["podManagementPolicy"]), (2, "OrderedReady"))
        pod = docs["Deployment", "iori-proxy"]["spec"]["template"]
        service = docs["Service", route]["spec"]
        self.assertEqual(service, {"type": "ClusterIP",
            "selector": {"app.kubernetes.io/name": "iori-proxy", "app.kubernetes.io/instance": "iori-proxy",
                         "iori.pro-robotech.io/vault-route": "true"},
            "ports": [{"name": "https", "port": 443, "targetPort": "vault-route", "protocol": "TCP"}],
        })
        self.assertTrue(all(pod["metadata"]["labels"][key] == value for key, value in service["selector"].items()))
        proxy = pod["spec"]
        self.assertEqual([item["name"] for item in proxy["initContainers"]],
                         ["openbao-agent"])
        for init in proxy["initContainers"]:
            self.assertNotIn("openbao-user", [mount["name"] for mount in init["volumeMounts"]])
        container, = proxy["containers"]
        self.assertIn({"name": "vault-route", "containerPort": 13443, "protocol": "TCP"}, container["ports"])
        self.assertIn({"name": "openbao-user", "mountPath": "/var/run/iori/vault-route", "readOnly": True}, container["volumeMounts"])
        volume = next(volume for volume in proxy["volumes"] if volume["name"] == "openbao-user")
        sources = volume["projected"]["sources"]
        self.assertFalse(any(source.get("secret", {}).get("optional", False) for source in sources))
        self.assertIn(fixture.PROXY_POSTGRES_CERTIFICATE, secret_sources(proxy, "openbao-user"))
        self.assertIn({"configMap": {"name": "trust-openbao-server",
                                                   "items": [{"key": "ca.crt", "path": "openbao-ca.crt"}]}}, sources)
        self.assertNotIn(("Secret", "iori-vault-request-key"), docs)
        self.assertNotIn(("Secret", KIND_RUNTIME_SECRET), docs)
        receipts = [source["configMap"] for source in sources
                    if source.get("configMap", {}).get("name", "").startswith("iori-api-oauth-")]
        self.assertEqual(receipts, [{
            "name": f"iori-api-oauth-{mode}-receipt",
            "items": [{"key": "client-id", "path": f"{mode}-client-id"}],
        } for mode in ("primary", "vault")])
        files = docs["ConfigMap", sources[0]["configMap"]["name"]]["data"]
        self.assertFalse({"tls.key", "body.key", "primary-client-id", "vault-client-id", "oauth-client-secret"} & set(files))
        config = json.loads(files["config.json"])
        self.assertEqual(config["listen"]["address"], ":13443")
        self.assertEqual(config["proof"]["bodyKeyId"], "v1")
        self.assertEqual(config["proof"]["bodyKeyFile"], f"{OPENBAO_KEY_DIR}/body.key")
        self.assertEqual(config["proof"]["cliClientBindingFiles"], {
            "primaryClientIdFile": "/var/run/iori/vault-route/primary-client-id",
            "vaultClientIdFile": "/var/run/iori/vault-route/vault-client-id",
        })
        api_deployment = docs["Deployment", "iori-api"]["spec"]
        self.assertEqual(api_deployment["replicas"], 2)
        self.assertEqual(api_deployment["strategy"]["type"], "RollingUpdate")
        api_config = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(api_config["cliLogin"]["postgres"]["keys"], {
            "active": "v1", "files": {"v1": f"{OPENBAO_KEY_DIR}/cli-session-v1.key"},
        })
        protected = api_config["platform"]["vault"]["protected"]
        self.assertEqual(protected["bodyKeyId"], "v1")
        self.assertEqual(protected["bodyKeyFile"], f"{OPENBAO_KEY_DIR}/vault-route-body.key")
        for name, account in (("reader", "iori-api"), ("opener", "iori-proxy")):
            self.assertEqual(docs["RoleBinding", f"iori-postgres-clients-{name}"]["subjects"], [
                {"kind": "ServiceAccount", "name": account, "namespace": NAMESPACE},
            ])

    def test_registration_login_shares_the_api_pod_and_serves_only_login(self):
        values = self.prepare_kind_application()
        route_ca = "-----BEGIN CERTIFICATE-----\ncm91dGUtY2E=\n-----END CERTIFICATE-----\n"
        backend_ca = "-----BEGIN CERTIFICATE-----\nYmFja2VuZC1jYQ==\n-----END CERTIFICATE-----\n"
        self.server.documents[IORI_CERTIFICATE_TRUST]["data"].update({"root.crt": route_ca, "backend-servers.ca.crt": backend_ca})
        docs = self.render(values, release="iori", base_values=VALUES)
        admin = pod(docs, "StatefulSet", "iori-admin")
        self.assertFalse(admin["automountServiceAccountToken"])
        self.assertFalse(admin.get("hostNetwork", False))
        self.assertEqual(admin.get("dnsPolicy", "ClusterFirst"), "ClusterFirst")
        self.assertEqual(admin["hostAliases"], [{"ip": "10.96.51.17", "hostnames": [
            "iori-api.prt-iori.svc.cluster.local", "iori-registration-login.prt-iori.svc.cluster.local",
            "iori-vault-portal.prt-iori.svc.cluster.local", "kaname.prt-kaname.svc.cluster.local",
        ]}])
        main, = admin["containers"]
        self.assertTrue(main["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(admin["initContainers"][0]["command"], ["/iori", "admin", "init-workspace"])
        self.assertEqual(admin["volumes"][0]["emptyDir"], {"medium": "Memory", "sizeLimit": "16Mi"})
        admin_volumes = volumes(admin)
        self.assertFalse(any("secret" in volume for volume in admin_volumes.values()))
        public_volume = admin_volumes["public"]["projected"]
        self.assertEqual(public_volume["defaultMode"], 0o444)
        self.assertCountEqual(public_volume["sources"], [
            {"configMap": {"name": "iori-admin-workload-public",
                           "items": [{"key": "workload.pem", "path": "workload.pem"}]}},
            *[{"configMap": {"name": f"trust-{authority}", "items": [{"key": "ca.crt", "path": path}]}}
              for authority, path in (("openbao-root", "managed-https-root.crt"), ("kaname-server", "kaname-ca.crt"),
                                      ("public-gateway", "public-gateway-ca.crt"))],
        ])
        self.assertEqual(admin_volumes["mailbox-ca"]["configMap"], {
            "name": "trust-kaname-server", "defaultMode": 0o444, "optional": True,
            "items": [{"key": "ca.crt", "path": "kaname-server.ca.crt"}],
        })
        self.assertIn({"name": "mailbox-ca", "mountPath": "/etc/iori-admin-mailbox", "readOnly": True},
                      main["volumeMounts"])
        env = {entry["name"]: entry["value"] for entry in main["env"] if "value" in entry}
        self.assertEqual(env["IORI_ADMIN_MAILBOX_ORIGIN"], "https://kaname-mailbox.prt-kaname.svc.cluster.local")
        self.assertEqual(env["IORI_ADMIN_MAILBOX_CA_FILE"], "/etc/iori-admin-mailbox/kaname-server.ca.crt")
        self.assertEqual(env["IORI_ADMIN_ROUTE_CA_FILE"], "/etc/iori-admin/managed-https-root.crt")
        self.assertEqual(env["IORI_ADMIN_INSTALLATION_ID"], INSTALLATION)
        self.assertIn({"name": "public", "subPath": "managed-https-root.crt",
                       "mountPath": env["IORI_ADMIN_ROUTE_CA_FILE"], "readOnly": True},
                      main["volumeMounts"])
        self.assertEqual(main["volumeMounts"][0]["subPath"], "private")
        refs = [entry["valueFrom"]["configMapKeyRef"] for entry in main["env"] if "valueFrom" in entry]
        self.assertEqual(refs, [{"name": f"iori-api-oauth-{mode}-receipt", "key": "client-id"} for mode in PURPOSES])
        public = docs["ConfigMap", "iori-admin-workload-public"]
        self.assertTrue(public["immutable"])
        self.assertEqual(set(public["data"]), {"workload.pem"})
        egress = docs["NetworkPolicy", "iori-admin"]["spec"]["egress"]
        self.assertEqual([[port["port"] for port in rule["ports"]] for rule in egress],
                         [[10443, 9096], [9097], [8025], [10443], [10443], [53, 53]])
        route_egress = {
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-envoy"}},
                "podSelector": {
                    "matchLabels": {"app.kubernetes.io/component": "proxy",
                                    "app.kubernetes.io/managed-by": "envoy-gateway",
                                    "app.kubernetes.io/name": "envoy"},
                    "matchExpressions": [
                        {"key": "gateway.envoyproxy.io/owning-gateway-namespace", "operator": "Exists"},
                        {"key": "gateway.envoyproxy.io/owning-gateway-namespace", "operator": "NotIn",
                         "values": ["prt-iori", "prt-envoy"]},
                    ],
                },
            }],
            "ports": [{"port": 10443, "protocol": "TCP"}],
        }
        self.assertEqual(egress[3], route_egress)
        self.assertIn(route_egress, docs["NetworkPolicy", "iori-controller"]["spec"]["egress"])
        self.assertEqual(egress[-1], {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
            "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}],
        })
        self.assertEqual(egress[2], {
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "kaname-mailbox",
                                                    "app.kubernetes.io/instance": "kaname-mailbox"}}}],
            "ports": [{"port": 8025, "protocol": "TCP"}],
        })
        rendered = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertEqual(rendered["runtime"]["workloadEnrollment"]["clusterId"], "iori-kind")
        login = rendered["cliLogin"]["registration"]["kaname"]
        self.assertEqual(login["clientIdFile"], "/var/run/iori/api-oauth-registration/client-id")
        self.assertEqual(login["enrollmentReceipt"], "/var/run/iori/api-oauth-registration-receipt/client-id")
        self.assertEqual([c["name"] for c in pod(docs, "Deployment", "iori-api")["initContainers"]],
                         ["openbao-agent", "iori-migrate"])
        self.assertNotIn(("BackendTLSPolicy", "iori-registration-login"), docs)
        self.assertFalse(any("registration" in name and kind in {"Deployment", "StatefulSet", "Pod"} for kind, name in docs))
        self.assertFalse(any(kind == "Gateway" and name != "internal-gw" for kind, name in docs))
        for section in ("iori-api", "iori-vault-login", "iori-registration-login"):
            public_route = docs["HTTPRoute", section]["spec"]
            self.assertEqual(public_route["parentRefs"], [{"name": "public-gw", "namespace": "prt-envoy", "sectionName": section}])
            rule, = public_route["rules"]
            self.assertEqual(rule["backendRefs"], [{"group": "", "kind": "Service", "name": GATEWAY, "port": 443}])
            prefix = "/" if section == "iori-api" else "/cli/v1"
            self.assertEqual(rule["matches"], [{"path": {"type": "PathPrefix", "value": prefix}}])
        self.assertNotIn(("BackendTLSPolicy", "iori-api"), docs)
        policy = docs["BackendTLSPolicy", GATEWAY]["spec"]
        self.assertEqual(policy["targetRefs"], [{"group": "", "kind": "Service", "name": GATEWAY, "sectionName": "public"}])
        gateway_hostname = "iori-gateway.prt-iori.svc.cluster.local"
        self.assertEqual(policy["validation"]["hostname"], gateway_hostname)
        self.assertEqual(policy["validation"]["subjectAltNames"], [{"type": "Hostname", "hostname": gateway_hostname}])
        authority, = policy["validation"]["caCertificateRefs"]
        self.assertEqual(authority, {"group": "", "kind": "ConfigMap", "name": "trust-backend-servers"})
        self.assertNotIn(("ConfigMap", authority["name"]), docs)
        self.assertNotIn(("ConfigMap", "iori-gateway-backend-ca"), docs)
        grant = docs["ReferenceGrant", "kaname-to-iori-gateway"]
        self.assertEqual(grant["metadata"]["namespace"], "prt-iori")
        self.assertEqual(grant["spec"], {
            "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "prt-kaname"}],
            "to": [{"group": "", "kind": "Service", "name": GATEWAY}],
        })
        charts = PREREQUISITES / "helm"
        gateway_values = {"listeners": {
            key: {"hostname": host, "tlsSecret": "fixture-public-cert", "port": 9096 if key == "kanameAuth" else 443}
            for key, host in (
                ("ioriApi", "iori-api.prt-iori.svc.cluster.local"),
                ("ioriVaultLogin", "iori-vault-portal.prt-iori.svc.cluster.local"),
                ("ioriRegistrationLogin", "iori-registration-login.prt-iori.svc.cluster.local"),
                ("kanameAuth", "kaname.prt-kaname.svc.cluster.local"),
            )
        }}
        public = subprocess.run([
            "helm", "template", "public-gw", str(charts / "public-gateway"), "-n", "prt-envoy", "-f", "-",
        ], input=json.dumps(gateway_values), text=True, capture_output=True, timeout=15)
        self.assertEqual(public.returncode, 0, public.stderr)
        kaname = self.render_parent_kaname()
        self.assert_kaname_gateway_routes(kaname)
        resources = list(docs.values()) + [doc for doc in yaml.safe_load_all(public.stdout) if doc] + list(kaname.values())
        self.assertEqual({
            (r["metadata"]["namespace"], r["metadata"]["name"]) for r in resources if r["kind"] == "Gateway"
        }, {("prt-envoy", "public-gw"), ("prt-iori", "internal-gw")})
        gateway = next(r for r in resources if r["kind"] == "Gateway" and r["metadata"]["name"] == "public-gw")
        listeners = {
            listener["name"]: (listener["hostname"], listener["allowedRoutes"]["namespaces"]["selector"]["matchLabels"]
                                             ["kubernetes.io/metadata.name"], listener["port"])
            for listener in gateway["spec"]["listeners"]
        }
        routes = [r for r in resources if r["kind"] == "HTTPRoute"]
        self.assertEqual(len(routes), 4)
        for public_route in routes:
            section, = public_route["spec"]["parentRefs"]
            self.assertEqual((section["namespace"], section["name"]), ("prt-envoy", "public-gw"))
            host, namespace, port = listeners[section["sectionName"]]
            self.assertEqual(port, 9096 if section["sectionName"] == "kaname-auth" else 443)
            self.assertEqual(public_route["spec"]["hostnames"], [host])
            self.assertEqual(public_route["metadata"]["namespace"], namespace)
        gateway = self.server.documents["/api/v1/namespaces/prt-envoy/services/public-gw-envoy"]["spec"]
        gateway["ports"][0]["targetPort"] = 443
        self.render(values, release="iori", base_values=VALUES, expected="installed prt-envoy/public-gw-envoy")

    def render_parent_kaname(self):
        repo = fixture.CHART.parents[1]
        parent = repo / "deploy/platform/kaname"
        packaging = runpy.run_path(str(repo / "scripts/release_namespace_charts.py"))
        release = next(item for item in packaging["installations"](repo) if item.namespace == KANAME_NAMESPACE)
        renderer = runpy.run_path(str(parent / "tests/render.py"))["KanameReleaseTest"]()
        renderer.server = self.server
        renderer.kubeconfig = self.kubeconfig
        with TemporaryDirectory(prefix="iori-parent-kaname-test.") as directory:
            renderer.chart = Path(directory) / release.archive
            renderer.chart.write_bytes(packaging["package"](repo, release))
            # The parent installation has its own discovery and public trust inputs.
            with patch.multiple(self.server, documents={}, requests=[]):
                renderer.setUp()
                return renderer.render()

    def assert_kaname_gateway_routes(self, docs):
        self.assertFalse([name for kind, name in docs if kind == "Backend"])
        route = docs["HTTPRoute", "kaname-auth-edge"]["spec"]
        served = {}
        proxied = set()
        for rule in route["rules"]:
            modifiers = [item["requestHeaderModifier"] for item in rule.get("filters", [])
                         if item["type"] == "RequestHeaderModifier"]
            paths = {match["path"]["value"] for match in rule["matches"]}
            if "backendRefs" in rule:
                proxied.update((match["method"], match["path"]["value"]) for match in rule["matches"])
                self.assertEqual(rule["backendRefs"], [
                    {"group": "", "kind": "Service", "namespace": "prt-iori", "name": GATEWAY, "port": 443},
                ])
                if all(path.startswith("/iam/v1/auth/") for path in paths):
                    modifier, = modifiers
                    self.assertEqual(modifier["set"], [
                        {"name": "X-Iori-Gateway-Client-IP",
                         "value": "%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%"},
                    ])
                    self.assertIn("Authorization", modifier["remove"])
                if "/iam/v1/token" in paths:
                    self.assertFalse(any("Authorization" in modifier.get("remove", []) for modifier in modifiers))
            else:
                extension, = rule["filters"]
                self.assertEqual(extension["type"], "ExtensionRef")
                self.assertEqual(extension["extensionRef"]["group"], "gateway.envoyproxy.io")
                self.assertEqual(extension["extensionRef"]["kind"], "HTTPRouteFilter")
                served[extension["extensionRef"]["name"]] = paths
        self.assertTrue({
            ("GET", "/iam/v1/auth/csrf"), ("POST", "/iam/v1/auth/login"), ("POST", "/iam/v1/auth/step-up"),
            ("POST", "/iam/v1/auth/recovery"), ("POST", "/iam/v1/auth/recovery/complete"),
            ("GET", "/.well-known/oauth-authorization-server"), ("GET", "/iam/v1/authorize"), ("POST", "/iam/v1/token"),
            ("GET", "/iam/v1/me"), ("GET", "/iam/v1/projects"), ("POST", "/iam/v1/projects"),
            ("GET", "^/operations/iop[0-9a-hjkmnp-tv-z]{17}$"), ("POST", "/iam/v1/memberships"),
            ("POST", "/iam/v1/accounts"), ("GET", "^/iam/v1/accounts/acc[0-9a-hjkmnp-tv-z]{17}/memberships$"),
            ("POST", "/iam/v1/childRegistrations:register"), ("POST", "/iam/v1/serviceAccounts"),
            ("GET", "^/iam/v1/childRegistrations/iori/database/db-[0-9a-f]{64}$"),
            ("POST", "/iam/v1/accessBindings"),
        }.issubset(proxied))
        self.assertEqual(served, {
            "kaname-auth-edge-form": {"/login", "/registration", "/verification"},
            "kaname-auth-edge-script": {"/kaname-auth.js"},
        })
        assets = fixture.CHART.parent / "platform/kaname/files/auth-edge"
        for name, file, media in (("form", "form.html", "text/html; charset=utf-8"),
                                  ("script", "auth.js", "application/javascript; charset=utf-8")):
            filter_doc = docs["HTTPRouteFilter", f"kaname-auth-edge-{name}"]["spec"]["directResponse"]
            self.assertEqual((filter_doc["statusCode"], filter_doc["contentType"]), (200, media))
            actual = (assets / file).read_text().removesuffix("\n")
            if name == "form":
                actual = actual.replace("KANAME_SECOND_FACTOR_ENABLED", "true")
            self.assertEqual(filter_doc["body"], {"type": "Inline", "inline": actual})

    def assert_full_assignment(self, docs, assignment, public_api):
        material_source = volumes(assignment)["material"]["projected"]["sources"][0]["configMap"]["name"]
        material = docs["ConfigMap", material_source]
        self.assertTrue(material["immutable"])
        config = json.loads(material["data"]["config.json"])
        self.assertNotIn("coldStart", config)
        account = config["accountTemplate"]
        self.assertTrue(account["installationProjects"])
        workload = account["installationWorkload"]
        self.assertEqual(workload["dormantImage"], DORMANT_IMAGE)
        self.assertEqual(workload["nativeAdmission"], {"listen": NATIVE_LISTEN, "managedHTTPS": {
            "gatewayClass": {"name": "envoy", "uid": GATEWAY_CLASS_UID},
            "observationRegistry": {"configMapUid": public_metadata("prt-observability", "iori-observation-registry")["uid"]},
            "certificateRequester": {"namespace": "prt-cert-manager", "name": "cert-manager", "uid": CERT_MANAGER_UID},
            "controllerName": "gateway.envoyproxy.io/prt-envoy", "envoyNamespace": "prt-envoy",
            "clusterDomain": "cluster.local", "vaultOrigin": "https://openbao.prt-openbao.svc.cluster.local:8200",
            "vaultPkiMount": "pki-managed-https", "vaultAuthMount": "/v1/auth/k8s-managed-https",
            "createWitness": True, "routeCaFile": "/var/run/iori/controller/managed-https-route-ca.crt",
        }})
        self.assertNotIn("managed-https-route-ca.crt", material["data"])
        self.assertIn({"configMap": {"name": "trust-openbao-root",
                                     "items": [{"key": "ca.crt", "path": "managed-https-route-ca.crt"}]}},
                      volumes(assignment)["material"]["projected"]["sources"])
        self.assertEqual(sum(len(docs[kind, NATIVE_SERVICE]["webhooks"]) for kind in
                             ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration")), 6)
        embedded = account["owners"][0]["embeddedWorkload"]
        api_profile = json.loads(public_api["data"]["config.json"])["vaultProjectionAuthority"]["nativeWorkloads"]
        self.assertEqual(embedded["localPlan"]["preparation"]["profileDigest"], api_profile["profileDigest"])
        self.assertEqual(embedded["render"]["runtimeClassName"], "iori-native-workload")
        self.assertEqual(volumes(assignment)["state"]["persistentVolumeClaim"]["claimName"], "iori-controller-state")
        self.assertTrue({
            "tls-iori-controller-to-api-client", "tls-iori-controller-to-proxy-client", "tls-iori-controller-workload-signer", "tls-iori-controller-admission-server",
        }.issubset(secret_sources(assignment, "material")))
        self.assertIn(fixture.ZOT_TOKEN, volumes(assignment)["material"]["projected"]["sources"])
        for volume in ("workload-journal", "workload-plan-journal"):
            self.assertIn(fixture.CONTROLLER_POSTGRES_CERTIFICATE, secret_sources(assignment, volume))
        connections = docs["ConfigMap", "iori-controller-postgres-connections"]["data"]
        self.assertIn("postgresql://iori_workload_fence@iori-postgres-rw.prt-iori.svc:5432/iori?", connections["dsn"])
        self.assertIn("postgresql://iori_workload_plan@iori-postgres-rw.prt-iori.svc:5432/iori?", connections["plan.dsn"])

        listener = docs["Service", NATIVE_SERVICE]["spec"]
        self.assertTrue(listener["publishNotReadyAddresses"])
        for kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
            webhook = docs[kind, NATIVE_SERVICE]
            self.assertEqual(webhook["metadata"]["annotations"]["cert-manager.io/inject-ca-from"],
                             f"{NAMESPACE}/{NATIVE_CERTIFICATE}")
            self.assertTrue(webhook["webhooks"])
            for hook in webhook["webhooks"]:
                self.assertEqual(hook["failurePolicy"], "Fail")
                self.assertEqual(set(hook["clientConfig"]), {"service"})
        network = docs["NetworkPolicy", "iori-controller"]["spec"]
        self.assertEqual(network["ingress"], [{
            "from": [{"ipBlock": {"cidr": "10.244.0.1/32"}}], "ports": [{"protocol": "TCP", "port": 9444}],
        }])
        for port, namespace, name in (
            (8443, "prt-openbao", "iori-managed-https-issuer-owner"), (10443, "prt-envoy", "envoy"),
        ):
            peer, = [rule["to"][0] for rule in network["egress"] if rule["ports"] == [{"protocol": "TCP", "port": port}]
                     and rule["to"][0].get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == namespace]
            self.assertEqual(peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"], name)
        api_routes = [rule for rule in network["egress"] if any("ipBlock" in target for target in rule["to"])]
        self.assertEqual(api_routes, [{
            "to": [{"ipBlock": {"cidr": f"{API_BACKEND}/32"}}],
            "ports": [{"protocol": "TCP", "port": 6443}],
        }])
        self.assertIn({
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-zot"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "zot", "app.kubernetes.io/instance": "zot"}}}],
            "ports": [{"protocol": "TCP", "port": 5000}],
        }, network["egress"])

    def test_kind_managed_https_requires_the_installed_mutable_observation_registry(self):
        values = self.prepare_kind_application()
        path = "/api/v1/namespaces/prt-observability/configmaps/iori-observation-registry"
        documents = self.server.documents
        original = documents.pop(path)
        reason = "Kind managed HTTPS requires the installed observation registry from iori-observability"
        self.render(values, release="iori", base_values=VALUES, expected=reason)
        for label, mutate in (
            ("foreign release", lambda r: r["metadata"]["annotations"].update({"meta.helm.sh/release-name": "other"})),
            ("not retained", lambda r: r["metadata"]["annotations"].pop("helm.sh/resource-policy")),
            ("wrong UID", lambda r: r["metadata"].update(uid="unverified")),
            ("deleting", lambda r: r["metadata"].update(deletionTimestamp="2026-01-01T00:00:00Z")),
            ("immutable", lambda r: r.update(immutable=True)),
            ("extra key", lambda r: r["data"].update(extra="unsafe")),
        ):
            with self.subTest(label=label):
                documents[path] = json.loads(json.dumps(original))
                mutate(documents[path])
                self.render(values, release="iori", base_values=VALUES, expected=reason)

    def test_kind_managed_https_rejects_missing_or_replaced_trust_and_requester(self):
        values = self.prepare_kind_application()
        bundle = self.server.documents[IORI_CERTIFICATE_TRUST]
        root = bundle["data"].pop("root.crt")
        reason = "Kind admin requires the OpenBao signing root in bao-certificates-trust/root.crt"
        self.render(values, release="iori", base_values=VALUES, expected=reason)
        for label, value in (
            ("private PEM", "-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n"),
            ("certificate bundle", root + root),
        ):
            with self.subTest(label=label):
                bundle["data"]["root.crt"] = value
                self.render(values, release="iori", base_values=VALUES, expected=reason)
        bundle["data"]["root.crt"] = root
        uid = bundle["metadata"].pop("uid")
        self.render(values, release="iori", base_values=VALUES,
                    expected="missing immutable public record prt-iori/bao-certificates-trust")
        bundle["metadata"]["uid"] = uid
        self.server.documents["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"]["metadata"]["uid"] = ""
        self.render(values, release="iori", base_values=VALUES, expected="requires the installed GatewayClass controller")

    def test_kind_rejects_api_publication_when_the_live_backend_changes(self):
        values = self.prepare_kind_application()
        self.server.documents[KUBE_SLICE]["endpoints"][0]["addresses"] = ["172.20.0.3"]
        self.render(values, release="iori", base_values=VALUES,
                    expected="unexpected Kind API service, endpoint, or federation binding")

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
        upstream_agent = OPENBAO_IMAGE.removeprefix("172.18.0.1:30555/iori/upstream/")
        for name, field, value, reason in (
            ("openbao-private-agent", None, None, "complete initial publication lifecycle"),
            ("openbao-private-agent", "restartPolicy", None, "pinned OpenBao"),
            ("openbao-private-agent", "image", upstream_agent, "pinned OpenBao"),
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


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoInstallTests(name) for name in loader.getTestCaseNames(BaoInstallTests)
                              if name in BaoInstallTests.__dict__)


if __name__ == "__main__":
    unittest.main()
