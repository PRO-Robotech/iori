#!/usr/bin/env python3
"""Render the Kind OpenBao application from the source checkout and its release fixtures."""

from base64 import b64decode, b64encode
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch
from uuid import NAMESPACE_DNS, uuid5

import yaml

import proxy as fixture
import trust_manager_fixture as trust
from proxy import KANAME, OPENBAO, PROJECTION_RECEIPT as PROFILE
from cnpg_mtls import CNPGMutualTLS, PREREQUISITES
from controller_installation_workload import (
    CERT_MANAGER_UID, GATEWAY_CLASS_UID, NATIVE_CERTIFICATE, NATIVE_LISTEN, NATIVE_SERVICE,
)


REPO = fixture.CHART.parents[1]
INSTALLATION = "iori-mvp"
NAMESPACE = "prt-iori"
OPENBAO_KEY_DIR = fixture.OPENBAO_KEY_DIR
KIND_RUNTIME_SECRET = fixture.KIND_RUNTIME_SECRET
KANAME_NAMESPACE = "prt-kaname"
OPENBAO_NAMESPACE = "prt-openbao"
OPENBAO_IMAGE = fixture.KIND_OPENBAO_IMAGE
KANAME_IMAGE = "registry.kind/iori/kaname@" + (PREREQUISITES / "kaname-runtime/native-oci.digest").read_text().strip()
KUBE_ISSUER = "https://kubernetes.default.svc.cluster.local"
KUBE_SLICE = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes"
API_BACKEND = "172.19.0.2"
DORMANT_IMAGE = "registry.k8s.io/pause@sha256:278fb9dbcca9518083ad1e11276933a2e96f23de604a3a08cc3c80002767d24c"
CONTROLLER = "openbao-platform-controller"
AUTHORIZATION = "openbao-platform-authorization"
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


def scoped_guard_observation_grant():
    return {
        "callerUri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-scoped-workload-guard",
        "spkiSha256": "d" * 64,
        "targetId": "initial-workload",
        "accountId": "acc00000000000000001",
        "applicationId": "iap-00000000000000001",
        "namespaceUid": "10a16d87-9333-4c0d-9109-e0ea4c68cb2e",
        "serviceAccountUid": "32e59ca6-301c-4fc1-9bf6-faa195bf1031",
        "podInstance": "external-workload-guard",
        "deployment": {
            "projectId": "prj00000000000000001",
            "environmentId": "ien-00000000000000001",
            "componentId": "worker",
            "deploymentName": "worker-blue",
            "deploymentUid": "352d0af5-760d-4dad-b2e8-962f10666e5c",
            "selectorLabels": {"app.kubernetes.io/component": "worker", "iori.example/slot": "blue"},
        },
    }


def vault_proof_observation_grant(service="iori-scoped-vault-proof", pin="e"):
    return {
        "callerUri": f"spiffe://iori-kind.local/ns/prt-iori/sa/{service}",
        "spkiSha256": pin * 64,
        "targetId": "initial-workload",
        "accountId": "acc00000000000000001",
        "applicationId": "iap-00000000000000001",
        "namespaceUid": "10a16d87-9333-4c0d-9109-e0ea4c68cb2e",
        "serviceAccountUid": "32e59ca6-301c-4fc1-9bf6-faa195bf1031",
        "podInstance": f"external-{service}",
        "proof": {
            "projectId": "prj00000000000000001",
            "environmentId": "ien-00000000000000001",
            "componentId": "worker",
            "serviceAccountId": "sva00000000000000001",
            "clientId": "soc00000000000000001",
            "ruleDigests": [sha256(b"[]").hexdigest()],
        },
    }


def workload_pod_audit():
    return {"claimName": "installed-pod-create-audit", "webhookName": "validate.launcher.iori.example",
            "podCreator": "system:serviceaccount:kube-system:replicaset-controller"}


class BaoInstallTests(CNPGMutualTLS):
    @classmethod
    def setUpClass(cls):
        with patch.object(sys, "path", [str(REPO / "scripts"), *sys.path]):
            namespace_charts = runpy.run_path(str(REPO / "scripts/test-namespace-charts.py"))
        chart_tests = namespace_charts["NamespaceChartTests"]
        cls.addClassCleanup(chart_tests.doClassCleanups)
        chart_tests.setUpClass()
        cls.namespace_chart = chart_tests()
        cls.kaname_fixture = namespace_charts["kaname_fixture"]
        cls.standalone_api_prerequisites = staticmethod(namespace_charts["install_fixed_slot_api_prerequisites"])
        cls.server = cls.namespace_chart.server

    def setUp(self):
        self.namespace_chart.setUp()

    def public_map(self, namespace, name, release, data, annotations=None):
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": public_metadata(namespace, name, annotations), "data": data,
        }, release)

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
        acl_selection = {"module": "iori-acl-controller-installation", "accountId": selection["accountId"],
                         "serviceAccountName": "kacho-iori-acl-controller",
                         "audience": "https://iori-api-projection.prt-iori.svc.cluster.local:11444"}
        intent = {
            **selection, "clientId": "soc0123456789abcdefg", "issuer": KUBE_ISSUER,
            "subject": "system:serviceaccount:prt-iori:iori-controller", "keyAlgorithm": "RS256",
            "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nZml4dHVyZQ==\n-----END PUBLIC KEY-----\n",
            "expiresAt": int((datetime.now(timezone.utc) + timedelta(hours=46)).timestamp()),
        }
        federation = json.dumps(intent, indent=2) + "\n"
        acl_federation = json.dumps({
            **intent, **acl_selection, "clientId": "soc10000000000000002",
            "subject": "system:serviceaccount:prt-iori:iori-vault-projection-reconcile",
        }, indent=2) + "\n"
        self.public_map(KANAME_NAMESPACE, "iori-kind-identity", "kaname", {
            "initial-federation.json": federation, "initial-federation.sha256": sha256(federation.encode()).hexdigest(),
            "acl-initial-federation.json": acl_federation, "acl-initial-federation.sha256": sha256(acl_federation.encode()).hexdigest(),
            "signer.kid": "b" * 43,
        })
        api = {"version": 1, "apiServiceIp": "10.96.0.1", "apiEndpointIp": API_BACKEND,
               "apiEndpointPort": 6443, "federation": selection, "aclFederation": acl_selection}
        self.public_map(KANAME_NAMESPACE, "iori-kind-identity-config", "kaname", {"config.json": json.dumps(api)})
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
        primary = "https://iori-api.prt-iori.svc.cluster.local"
        self.public_map(KANAME_NAMESPACE, "kaname-config", "kaname", {"config.yaml": yaml.safe_dump({
            "authn": {"interactive-client": {"allowed-audiences": [primary, KANAME, OPENBAO]}},
        })})
        self.public_map(KANAME_NAMESPACE, "kaname-server-public", "kaname", {
            "kaname-server.spki.sha256": sha256(b"Kaname server").hexdigest(),
        })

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
            if container["name"] == "iori-infrastructure-controller":
                self.assertNotIn("openbao-keys", mounts)
            else:
                self.assertTrue(mounts["openbao-keys"]["readOnly"])
        return hcl

    def assert_receipt_permissions(self, docs):
        for kind in ("Role", "RoleBinding"):
            self.assertNotIn((kind, GATEWAY_ACCOUNT), docs)
        self.assertEqual(docs["Role", AUTHORIZATION]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"],
             "resourceNames": ["iori-api-oauth-vault-receipt"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [PROFILE], "verbs": ["get", "patch"]},
        ])
        self.assertEqual(docs["RoleBinding", AUTHORIZATION]["subjects"], [
            {"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NAMESPACE},
        ])
        self.assertNotIn(("Role", "iori-admin-exec"), docs)
        self.assertEqual(docs["Role", "iori-admin-session"]["rules"], [
            {"apiGroups": [""], "resources": [resource], "resourceNames": ["iori-admin-0"], "verbs": verbs}
            for resource, verbs in (("pods", ["get"]), ("pods/portforward", ["get", "create"]))
        ])

    def prepare_kind_application(self):
        return self.namespace_chart.iori_inputs()

    def render_application(self, values, expected=None):
        return self.namespace_chart.render("iori", values=values, error=expected)

    def test_delivery_observation_readers_change_only_projection_ingress_and_grants(self):
        values = self.prepare_kind_application()
        baseline = self.render_application(values)
        caller_prefix = "spiffe://iori-kind.local/ns/prt-iori/sa/"
        readback = {
            "callerUri": caller_prefix + "iori-workload-readback",
            "spkiSha256": "a" * 64,
            "targetId": "initial-workload",
            "accountId": "acc00000000000000001",
            "applicationId": "iap-00000000000000001",
            "namespaceUid": "10a16d87-9333-4c0d-9109-e0ea4c68cb2e",
            "serviceAccountUid": "32e59ca6-301c-4fc1-9bf6-faa195bf1031",
            "podInstance": "external-workload-readback",
        }
        plan = readback | {
            "callerUri": caller_prefix + "iori-workload-plan-owner", "spkiSha256": "b" * 64,
            "podInstance": "external-workload-plan-owner", "configMaps": ["installed-delivery"],
        }
        other_application = plan | {"applicationId": "iap-00000000000000002",
                                    "serviceAccountUid": "632fadf4-d70a-4ec8-ad7e-060e2ea4075f"}
        scoped_profile = readback | {"callerUri": caller_prefix + "iori-workload-profile-owner",
                                     "spkiSha256": "c" * 64, "podInstance": "external-workload-profile-owner"}
        entries = [readback, plan, other_application, scoped_profile]
        values["api"] = {"workloadObservationReaders": entries}
        docs = self.render_application(values)

        config_key = ("ConfigMap", "iori-api-config")
        network_key = ("NetworkPolicy", "iori-api")
        self.assertEqual({key for key in baseline.keys() | docs.keys() if baseline.get(key) != docs.get(key)},
                         {config_key, network_key})
        base_config = json.loads(baseline[config_key]["data"]["config.json"])
        api_config = json.loads(docs[config_key]["data"]["config.json"])
        self.assertNotIn("materialReaders", base_config["workloadObservations"])
        self.assertEqual(api_config["workloadObservations"].pop("materialReaders"), [
            {key: value for key, value in entry.items() if key != "podInstance"} for entry in entries
        ])
        self.assertEqual(api_config, base_config)
        listener = api_config["vaultProjectionAuthority"]["listen"]
        self.assertEqual(listener["clientCAFile"], "/var/run/iori/api/candidate-client-ca.crt")
        self.assertEqual(listener["address"], ":11443")
        self.assertEqual(docs["Service", "iori-api-projection"]["spec"]["ports"], [
            {"name": "projection", "port": 11443, "targetPort": "projection", "protocol": "TCP"},
            {"name": "acl-projection", "port": 11444, "targetPort": "acl-projection", "protocol": "TCP"},
        ])
        server = docs["Certificate", "tls-iori-api-server"]["spec"]
        self.assertIn("iori-api-projection.prt-iori.svc.cluster.local", server["dnsNames"])
        self.assertEqual(server["uris"], ["spiffe://iori-kind.local/owners/iori-api"])

        base_ingress = baseline[network_key]["spec"]["ingress"]
        ingress = docs[network_key]["spec"]["ingress"]
        projection_port = [{"port": 11443, "protocol": "TCP"}]
        base_projection, = [rule for rule in base_ingress if rule["ports"] == projection_port]
        projection, = [rule for rule in ingress if rule["ports"] == projection_port]
        self.assertEqual([rule for rule in ingress if rule != projection],
                         [rule for rule in base_ingress if rule != base_projection])
        peers = [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
                  "podSelector": {"matchLabels": {
                      "app.kubernetes.io/name": entry["callerUri"].removeprefix(caller_prefix),
                      "app.kubernetes.io/instance": entry["podInstance"],
                  }}} for entry in (readback, plan, scoped_profile)]
        self.assertCountEqual(projection["from"], base_projection["from"] + peers)
        acl_ingress, = [rule for rule in ingress if rule["ports"] == [{"port": 11444, "protocol": "TCP"}]]
        acl_labels = docs["Deployment", "iori-acl-controller"]["spec"]["selector"]["matchLabels"]
        self.assertEqual(acl_labels["app.kubernetes.io/name"], "iori-acl-controller")
        self.assertEqual(acl_ingress["from"], [{"podSelector": {"matchLabels": acl_labels}}])

        api_pod = pod(docs, "Deployment", "iori-api")
        volumes = {volume["name"]: volume for volume in api_pod["volumes"]}
        for volume in ("material", "infrastructure-control-input"):
            source, = [item["configMap"] for item in volumes[volume]["projected"]["sources"]
                       if item.get("configMap", {}).get("name") == config_key[1]]
            self.assertIn({"key": "config.json", "path": "config.json"}, source["items"])

    def test_delivery_observation_readers_reject_invalid_grants(self):
        values = self.prepare_kind_application()
        caller_prefix = "spiffe://iori-kind.local/ns/prt-iori/sa/"
        readback = {
            "callerUri": caller_prefix + "iori-workload-readback",
            "spkiSha256": "a" * 64,
            "targetId": "initial-workload",
            "accountId": "acc00000000000000001",
            "applicationId": "iap-00000000000000001",
            "namespaceUid": "10a16d87-9333-4c0d-9109-e0ea4c68cb2e",
            "serviceAccountUid": "32e59ca6-301c-4fc1-9bf6-faa195bf1031",
            "podInstance": "external-workload-readback",
        }
        cases = (
            ("foreign caller", [readback | {"callerUri": caller_prefix + "another-reader"}], "exact delivery service SPIFFE URI"),
            ("empty key pin", [readback | {"spkiSha256": "0" * 64}], "exact delivery service SPIFFE URI"),
            ("wildcard source", [readback | {"podInstance": "*"}], "exact delivery service SPIFFE URI"),
            ("inline credentials", [readback | {"keyFile": "/external/private.key"}], "accepts only grant fields and podInstance"),
            ("duplicate grant", [readback, readback], "requires unique grants"),
            ("shared key", [readback, readback | {"callerUri": caller_prefix + "iori-workload-plan-owner"}], "separate SPKI"),
            ("material grant for identity reader", [readback | {"configMaps": ["delivery"]}], "configMaps must be a list for a material reader"),
            ("material grant for scoped profile reader", [readback | {"callerUri": caller_prefix + "iori-workload-profile-owner",
                                                                    "configMaps": ["delivery"]}], "configMaps must be a list for a material reader"),
            ("wrong target", [readback | {"targetId": "foreign"}], "requires the installed target"),
            ("job target without native Jobs", [readback | {"callerUri": caller_prefix + "iori-vault-projection-owner",
                                                          "targetId": "native-jobs"}], "requires the installed target"),
        )
        for name, entries, error in cases:
            with self.subTest(name=name):
                self.render_application(values | {"api": {"workloadObservationReaders": entries}}, expected=error)

    def test_vault_proof_observation_readers_change_only_projection_ingress_and_grants(self):
        values = self.prepare_kind_application()
        baseline = self.render_application(values)
        scoped = vault_proof_observation_grant()
        deployment = vault_proof_observation_grant("iori-deployment-vault-proof", "f")
        deployment["proof"]["ruleDigests"] = [f"{number:064x}" for number in range(1, 65)]
        self.assertEqual(self.render_application(values | {"api": {"workloadObservationReaders": []}}), baseline)

        config_key = ("ConfigMap", "iori-api-config")
        network_key = ("NetworkPolicy", "iori-api")
        base_config = json.loads(baseline[config_key]["data"]["config.json"])
        self.assertNotIn("materialReaders", base_config["workloadObservations"])
        projection_port = [{"port": 11443, "protocol": "TCP"}]
        base_projection, = [rule for rule in baseline[network_key]["spec"]["ingress"] if rule["ports"] == projection_port]
        proof_services = {entry["callerUri"].rsplit("/", 1)[-1] for entry in (scoped, deployment)}
        self.assertTrue(proof_services.isdisjoint(
            peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/name")
            for peer in base_projection["from"]
        ))

        for entries in ([scoped], [deployment], [scoped, deployment]):
            with self.subTest(callers=[entry["callerUri"] for entry in entries]):
                docs = self.render_application(values | {"api": {"workloadObservationReaders": entries}})
                self.assertEqual({key for key in baseline.keys() | docs.keys() if baseline.get(key) != docs.get(key)},
                                 {config_key, network_key})
                config = json.loads(docs[config_key]["data"]["config.json"])
                self.assertEqual(config["workloadObservations"].pop("materialReaders"), [
                    {key: value for key, value in entry.items() if key != "podInstance"} for entry in entries
                ])
                self.assertEqual(config, base_config)

                network = deepcopy(docs[network_key])
                projection, = [rule for rule in network["spec"]["ingress"] if rule["ports"] == projection_port]
                for entry in entries:
                    projection["from"].remove({
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
                        "podSelector": {"matchLabels": {
                            "app.kubernetes.io/name": entry["callerUri"].rsplit("/", 1)[-1],
                            "app.kubernetes.io/instance": entry["podInstance"],
                        }},
                    })
                self.assertEqual(network, baseline[network_key])

    def test_vault_proof_observation_readers_reject_invalid_grants(self):
        values = self.prepare_kind_application()
        scoped = vault_proof_observation_grant()
        deployment = vault_proof_observation_grant("iori-deployment-vault-proof", "f")
        proof = scoped["proof"]
        base = {key: value for key, value in scoped.items() if key != "proof"}
        caller_prefix = scoped["callerUri"].rsplit("/", 1)[0] + "/"
        exact = "Vault proof requires an exact"
        reserved = "proof is reserved for Vault proof readers"
        forbidden = "Vault proof requires initial-workload and forbids configMaps and deployment"
        cases = (
            ("missing proof", [base], exact + " proof object"),
            ("null proof", [scoped | {"proof": None}], exact + " proof object"),
            ("unexpected proof field", [scoped | {"proof": proof | {"selector": "worker"}}], exact + " proof object"),
            ("proof for delivery", [scoped | {"callerUri": caller_prefix + "iori-workload-plan-owner"}], reserved),
            ("proof for Guard", [scoped | {"callerUri": caller_prefix + "iori-scoped-workload-guard"}], reserved),
            ("proof for projection owner", [scoped | {"callerUri": caller_prefix + "iori-vault-projection-owner"}], reserved),
            ("proof for proxy", [scoped | {"callerUri": caller_prefix + "iori-proxy-to-api"}], "exact delivery service SPIFFE URI"),
            ("wrong target", [deployment | {"targetId": "native-jobs"}], forbidden),
            ("empty ConfigMaps", [scoped | {"configMaps": []}], forbidden),
            ("empty deployment", [deployment | {"deployment": {}}], forbidden),
            ("duplicate grant", [scoped, scoped], "requires unique grants"),
            ("shared proof key", [scoped, deployment | {"spkiSha256": scoped["spkiSha256"]}], "separate SPKI"),
            ("shared delivery key", [scoped, base | {"callerUri": caller_prefix + "iori-workload-readback"}], "separate SPKI"),
        )
        for name, grants, error in cases:
            with self.subTest(name=name):
                self.render_application(values | {"api": {"workloadObservationReaders": grants}}, expected=error)

        invalid_identity = {
            "projectId": "acc00000000000000001",
            "environmentId": "ien-*",
            "componentId": "worker/blue",
            "serviceAccountId": "soc00000000000000001",
            "clientId": "sva00000000000000001",
        }
        for field, wrong_id in invalid_identity.items():
            for value, error in ((42, exact + " " + field), (wrong_id, exact + " workload identity")):
                with self.subTest(field=field, value=value):
                    self.render_application(values | {"api": {"workloadObservationReaders": [
                        scoped | {"proof": proof | {field: value}},
                    ]}}, expected=error)

        invalid_count = "Vault proof requires 1 to 64 ruleDigests"
        invalid_digest = "Vault proof requires strictly sorted, unique, nonzero lowercase SHA-256 ruleDigests"
        for name, digests, error in (
            ("empty", [], invalid_count),
            ("too many", [f"{number:064x}" for number in range(1, 66)], invalid_count),
            ("not a list", "a" * 64, invalid_count),
            ("non-string", [123], invalid_digest),
            ("short", ["a" * 63], invalid_digest),
            ("zero", ["0" * 64], invalid_digest),
            ("uppercase", ["A" * 64], invalid_digest),
            ("non-ASCII", ["ａ" * 64], invalid_digest),
            ("duplicate", ["a" * 64, "a" * 64], invalid_digest),
            ("unsorted", ["b" * 64, "a" * 64], invalid_digest),
        ):
            with self.subTest(name=name):
                self.render_application(values | {"api": {"workloadObservationReaders": [
                    scoped | {"proof": proof | {"ruleDigests": digests}},
                ]}}, expected=error)

    def test_scoped_workload_guard_observation_mounts_audit_only_in_infrastructure_controller(self):
        values = self.prepare_kind_application()
        baseline = self.render_application(values)
        guard = scoped_guard_observation_grant()
        audit = workload_pod_audit()
        second = guard | {"deployment": guard["deployment"] | {
            "environmentId": "ien-00000000000000002", "deploymentName": "worker-green",
            "deploymentUid": "a42a208d-819f-436d-93c1-244c47c1356d",
            "selectorLabels": {"app.kubernetes.io/component": "worker", "iori.example/slot": "green"},
        }}
        grants = [guard, second]
        docs = self.render_application(values | {"api": {"workloadObservationReaders": grants, "workloadPodAudit": audit}})
        config_key = ("ConfigMap", "iori-api-config")
        network_key = ("NetworkPolicy", "iori-api")
        deployment_key = ("Deployment", "iori-api")
        self.assertEqual({key for key in baseline.keys() | docs.keys() if baseline.get(key) != docs.get(key)},
                         {config_key, network_key, deployment_key})
        base_config = json.loads(baseline[config_key]["data"]["config.json"])
        api_config = json.loads(docs[config_key]["data"]["config.json"])
        observations = api_config["workloadObservations"]
        self.assertEqual(observations.pop("materialReaders"), [
            {key: value for key, value in grant.items() if key != "podInstance"} for grant in grants
        ])
        self.assertEqual(observations.pop("podAudit"), {key: value for key, value in audit.items() if key != "claimName"})
        self.assertEqual(api_config, base_config)

        network = deepcopy(docs[network_key])
        projection, = [rule for rule in network["spec"]["ingress"] if rule["ports"] == [{"port": 11443, "protocol": "TCP"}]]
        projection["from"].remove({
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-scoped-workload-guard",
                                            "app.kubernetes.io/instance": guard["podInstance"]}},
        })
        self.assertEqual(network, baseline[network_key])

        api_pod = pod(docs, *deployment_key)
        volume = {"name": "controller-pod-audit", "persistentVolumeClaim": {"claimName": audit["claimName"], "readOnly": True}}
        mount = {"name": volume["name"], "mountPath": "/var/run/iori/controller-pod-audit", "readOnly": True}
        self.assertEqual(volumes(api_pod)[volume["name"]], volume)
        mounted_by = [(container["name"], item) for container in api_pod["containers"] + api_pod["initContainers"]
                      for item in container.get("volumeMounts", []) if item["name"] == volume["name"]]
        self.assertEqual(mounted_by, [("iori-infrastructure-controller", mount)])
        api_pod["volumes"].remove(volume)
        controller, = [container for container in api_pod["containers"] if container["name"] == "iori-infrastructure-controller"]
        controller["volumeMounts"].remove(mount)
        self.assertEqual(docs[deployment_key], baseline[deployment_key])

    def test_scoped_workload_guard_observation_rejects_invalid_grants_and_pod_audit(self):
        values = self.prepare_kind_application()
        guard = scoped_guard_observation_grant()
        deployment = guard["deployment"]
        audit = workload_pod_audit()
        no_deployment = {key: value for key, value in guard.items() if key != "deployment"}
        cases = (
            ("missing Deployment", [no_deployment], audit, "requires an exact deployment object"),
            ("Deployment for another caller", [guard | {"callerUri": guard["callerUri"].replace(
                "iori-scoped-workload-guard", "iori-workload-plan-owner")}], audit, "deployment is reserved"),
            ("Job target", [guard | {"targetId": "native-jobs"}], audit, "Guard requires initial-workload"),
            ("ConfigMaps field", [guard | {"configMaps": []}], audit, "forbids configMaps"),
            ("unknown Deployment field", [guard | {"deployment": deployment | {"tokenFile": "/other"}}], audit,
             "requires an exact deployment object"),
            ("wrong environment", [guard | {"deployment": deployment | {"environmentId": "other"}}], audit,
             "requires an exact deployment identity"),
            ("empty selector", [guard | {"deployment": deployment | {"selectorLabels": {}}}], audit,
             "requires a nonempty selectorLabels map of strings"),
            ("non-string selector", [guard | {"deployment": deployment | {"selectorLabels": {"slot": True}}}], audit,
             "requires a nonempty selectorLabels map of strings"),
            ("duplicate environment", [guard, guard | {"deployment": deployment | {"deploymentName": "worker-green"}}], audit,
             "requires unique grants"),
            ("audit without grant", [], audit, "api.workloadPodAudit requires a scoped workload Guard grant"),
            ("grant without audit", [guard], None, "api.workloadPodAudit requires exactly"),
            ("custom audit path", [guard], audit | {"path": "/some/path"}, "api.workloadPodAudit requires exactly"),
            ("invalid claim", [guard], audit | {"claimName": "path/to/pvc"}, "requires an exact PVC name"),
        )
        for name, grants, pod_audit, error in cases:
            with self.subTest(name=name):
                api = {"workloadObservationReaders": grants}
                if pod_audit is not None:
                    api["workloadPodAudit"] = pod_audit
                self.render_application(values | {"api": api}, expected=error)

    def test_unified_kind_vault_proof_projects_openbao_keys_only_into_the_infrastructure_controller(self):
        docs = self.render_application(self.prepare_kind_application())
        proof = "vault-projection-proof"
        readback = "openbao-readback"
        mount = "/run/iori/vault-projection-proof"
        readback_mount = "/run/iori/openbao-readback"
        metadata = "tls-iori-infrastructure-controller-to-openbao-metadata-client"
        profile = "tls-iori-infrastructure-controller-to-openbao-profile-client"

        api = pod(docs, "Deployment", "iori-api")
        api_config = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        self.assertIs(api_config["vaultProjectionAuthority"]["controllerProof"], True)
        self.assertNotIn("vaultProof", api_config["workloadObservations"])
        for container in [*api["containers"], *api["initContainers"]]:
            mounts = {item["name"]: item for item in container.get("volumeMounts", [])}
            with self.subTest(container=container["name"]):
                if container["name"] == "iori-infrastructure-controller":
                    self.assertEqual(mounts[proof], {"name": proof, "mountPath": mount, "readOnly": True})
                    self.assertEqual(mounts[readback], {"name": readback, "mountPath": readback_mount, "readOnly": True})
                else:
                    self.assertTrue({proof, readback}.isdisjoint(mounts))

        controller_material = volumes(api)[proof]["projected"]
        self.assertEqual(controller_material["defaultMode"], 0o440)
        files = self.projected_files(controller_material["sources"])
        self.assertEqual(set(files), {"config.json", "openbao-ca.crt", "kaname-jwks-ca.crt"})
        self.assert_projection_jwts(controller_material["sources"], "proof")
        for path, bundle in (("openbao-ca.crt", "openbao-server"), ("kaname-jwks-ca.crt", "kaname-server")):
            self.assertEqual(files[path], ("configMap", f"trust-{bundle}", "ca.crt"))
        controller_config_map = docs["ConfigMap", files["config.json"][1]]
        self.assertTrue(controller_config_map["immutable"])
        self.assertEqual(set(controller_config_map["data"]), {"config.json"})
        controller_config = json.loads(controller_config_map["data"]["config.json"])

        proxy = pod(docs, "Deployment", "iori-proxy")
        proxy_sources = volumes(proxy)[proof]["projected"]["sources"]
        proxy_files = self.projected_files(proxy_sources)
        self.assertTrue({f"{stem}.{ext}" for stem in ("metadata", "profile") for ext in ("crt", "key")}.isdisjoint(proxy_files))
        for volume in proxy["volumes"]:
            sources = [volume, *volume.get("projected", {}).get("sources", [])]
            self.assertTrue({metadata, profile}.isdisjoint(source.get("secret", {}).get("name") for source in sources))
            self.assertFalse(any(source.get("serviceAccountToken", {}).get("path") in {"metadata.jwt", "profile.jwt"}
                                 for source in sources))
        for path in ("openbao-ca.crt", "projection-client.ca.crt", "kaname-jwks-ca.crt"):
            self.assertNotIn(path, proxy_files)
        proof_config_map = docs["ConfigMap", proxy_files["config.json"][1]]
        proof_config = json.loads(proof_config_map["data"]["config.json"])
        self.assertIs(proof_config["proof"]["controllerObservation"], True)
        self.assertEqual(set(controller_config), {"version", "installationId", "timeout", "vault"})
        for key in ("version", "installationId", "timeout"):
            self.assertEqual(controller_config[key], proof_config[key])
        private = controller_config["vault"]
        self.assertEqual(proof_config["vault"], {
            **{key: private[key] for key in ("origin", "namespace", "kvMount", "databaseKvMounts", "profileDigest")
               if key in private}, "openBao": {"issuer": private["openBao"]["issuer"]},
        })
        self.assertEqual(private["caFile"], f"{mount}/openbao-ca.crt")
        self.assertEqual(private["openBaoReadbackFile"], f"{readback_mount}/profile.json")
        self.assertNotIn("openBaoCertificateAuth", private)
        self.assertEqual(private["openBaoKubernetesAuth"], {"metadataTokenFile": f"{mount}/metadata.jwt",
                                                            "profileTokenFile": f"{mount}/profile.jwt"})
        self.assertNotIn(readback, volumes(proxy))
        self.assertEqual(volumes(api)[readback]["configMap"], {
            "name": PROFILE, "optional": True, "defaultMode": 0o440,
            "items": [{"key": "profile.json", "path": "profile.json"}],
        })
        self.assert_tls_aliases(proxy_files, "tls-iori-proxy-to-api-client", "proof-to-candidate", "proof-to-runtime")
        for authority in ("candidateAuthority", "runtimeBindingAuthority"):
            self.assertEqual(proof_config[authority]["origin"], f"https://iori-api-projection.{NAMESPACE}.svc.cluster.local:11443")
        self.assertEqual(proxy_files["vault-projection-proof-signing.seed"],
                         ("secret", "tls-iori-proxy-vault-projection-signer", "tls.key"))
        self.assert_installed_postgres(proof_config_map["data"], proxy_sources, proof, "projection.dsn", mount)
        self.assertEqual(docs["NetworkPolicy", "iori-api"]["spec"]["policyTypes"], ["Ingress"])
        self.assertTrue(any(rule["ports"] == [{"protocol": "TCP", "port": 8200}]
                            for rule in docs["NetworkPolicy", "iori-proxy"]["spec"]["egress"]))

    def test_full_kind_application_projects_credentials_without_reading_or_rendering_secrets(self):
        values = self.prepare_kind_application()
        values["kindApplication"]["nodeName"] = "iori-control-plane"
        self.server.requests.clear()
        docs = self.render_application(values)

        self.assertEqual({name for kind, name in docs if kind == "Secret"}, {"iori-cnpg-owner"})
        self.assertFalse(any(name.startswith("iori-route-reference") for _, name in docs))
        owner = docs["Secret", "iori-cnpg-owner"]
        self.assertTrue(owner["immutable"])
        self.assertEqual(owner["data"], {"username": b64encode(b"iori_migrate").decode(), "password": ""})
        # Helm may check ownership of the public CNPG owner in the mock API.
        owner_path = f"/api/v1/namespaces/{NAMESPACE}/secrets/iori-cnpg-owner"
        self.assertNotIn(owner_path, self.server.documents)
        secret_requests = [path for path in self.server.requests if "secrets" in path.split("/")]
        self.assertLessEqual(set(secret_requests), {owner_path})
        self.assertLessEqual(len(secret_requests), 1)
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
        kaname_configmaps = self.kaname_fixture.PUBLIC_PATH
        expected_requests = {
            "/api/v1/namespaces/default/services/kubernetes",
            KUBE_SLICE,
            self.kaname_fixture.DEPLOYMENT_PATH,
            self.kaname_fixture.CLUSTER_PATH,
            *{kaname_configmaps + name for name in (
                "iori-kind-identity", "iori-kind-identity-config", "kaname-publication-owner",
                "kaname-publication-receipt", "kaname-model-database", "kaname-authority-delivery",
                "bao-certificates-public",
            )},
        }
        self.assertEqual(expected_requests.difference(self.server.requests), set())
        ca_role = "openbao-consumer-cas"
        self.assertEqual(docs["Role", ca_role]["rules"], [{
            "apiGroups": [""], "resources": ["secrets"], "resourceNames": ["iori-postgres-ca"],
            "verbs": ["get", "patch", "create"],
        }])
        self.assertEqual(docs["RoleBinding", ca_role]["subjects"], [
            {"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NAMESPACE},
        ])
        for (kind, name), resource in docs.items():
            if kind == "ConfigMap":
                for field, value in resource.get("data", {}).items():
                    self.assertFalse(re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", value), f"{name}/{field}")
            if kind in {"Role", "ClusterRole"} and (kind, name) != ("Role", ca_role):
                self.assertTrue(all(not {"*", "secrets"}.intersection(rule.get("resources", ()))
                                    for rule in resource["rules"]), name)

        for kind, name, image in (
            ("Deployment", "iori-api", "api"), ("Deployment", "iori-controller", "controller"),
            ("Deployment", "iori-acl-controller", "projection"), ("Deployment", "iori-proxy", "adapter"),
            ("StatefulSet", "iori-admin", "admin"), ("StatefulSet", GATEWAY, "adapter"),
        ):
            with self.subTest(workload=name):
                workload = pod(docs, kind, name)
                if name == "iori-api":
                    self.assertEqual([c["name"] for c in workload["containers"]],
                                     ["iori-api", "iori-infrastructure-controller"])
                else:
                    self.assertEqual(len(workload["containers"]), 1)
                self.assertTrue(all(c["image"] == IMAGES[image] for c in workload["containers"]))
                self.assertFalse(workload["automountServiceAccountToken"])
                self.assertEqual(docs[kind, name]["metadata"]["namespace"], NAMESPACE)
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
        receipt = json.loads(self.server.documents[kaname_configmaps + "kaname-publication-receipt"]["data"]["receipt.json"])
        registration = api_config["runtime"]["registration"]
        self.assertEqual({key: registration[key] for key in ("modelRevision", "modelDigest", "catalogRevision")}, {
            "modelRevision": str(receipt["origin"]["revision"]),
            "modelDigest": receipt["origin"]["digest"],
            "catalogRevision": receipt["origin"]["catalogId"],
        })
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
        self.assertNotIn("tls-iori-api-to-application-publisher-client", api_sources)
        pipeline = api_config["runtime"]["imagePipeline"]
        publisher = self.server.documents["/api/v1/namespaces/prt-oci-publish/configmaps/application-publisher-config"]
        self.assertEqual(pipeline, {
            "registry": json.loads(publisher["data"]["server.json"])["registry"],
            "publisherClientCaFile": "/var/run/iori/api/publisher-client-ca.crt",
        })
        claims_port, = [p for p in docs["Service", "iori-api"]["spec"]["ports"] if p["name"] == "image-imports"]
        self.assertEqual(claims_port, {"name": "image-imports", "port": 18443, "targetPort": "image-imports", "protocol": "TCP"})
        claims_ingress, = [rule for rule in docs["NetworkPolicy", "iori-api"]["spec"]["ingress"]
                           if rule["ports"] == [{"port": 18443, "protocol": "TCP"}]]
        self.assertEqual(claims_ingress["from"], [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-oci-publish"}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "application-publisher",
                                           "app.kubernetes.io/instance": "application-publisher"}},
        }, {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-openbao"}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-managed-https-issuer-owner",
                                           "app.kubernetes.io/instance": "iori-managed-https-issuer-owner"}},
        }])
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
        self.assertFalse(gateway.get("initContainers"))
        self.assertFalse(gateway["automountServiceAccountToken"])
        self.assertNotIn("serviceAccountToken", json.dumps(gateway["volumes"]))
        serve, = gateway["containers"]
        self.assertEqual(serve["args"], ["public-gateway"])
        self.assertEqual(serve["volumeMounts"], [
            {"name": "gateway", "mountPath": "/var/run/iori/gateway", "readOnly": True},
            {"name": "metrics-registry", "mountPath": "/etc/iori/observations", "readOnly": True},
        ])
        self.assertEqual(set(volumes(gateway)), {"gateway", "metrics-registry"})
        self.assertEqual(secret_sources(gateway, "gateway"), {
            f"tls-iori-gateway-{role}": [{"key": "tls.crt", "path": f"{peer}.crt"},
                                         {"key": "tls.key", "path": f"{peer}.key"}]
            for role, peer in (("server", "server"), ("to-kaname-login-client", "login"), ("to-kaname-client", "iam"))
        })

        assignment = pod(docs, "Deployment", "iori-controller")
        self.assert_full_assignment(docs, assignment, public)
        acl = pod(docs, "Deployment", "iori-acl-controller")
        acl_sources = volumes(acl)["material"]["projected"]["sources"]
        acl_config = json.loads(docs["ConfigMap", acl_sources[0]["configMap"]["name"]]["data"]["config.json"])
        self.assert_acl_federation(docs, acl, acl_sources, acl_config)
        self.assertEqual(volumes(acl)["openbao-readback"]["configMap"]["name"], PROFILE)
        self.assertFalse(docs["ConfigMap", PROFILE].get("data"))
        self.assertNotIn(("ServiceAccount", CONTROLLER), docs)
        self.assertEqual(docs["RoleBinding", "openbao-platform-oauth"]["subjects"], [
            {"kind": "ServiceAccount", "name": CONTROLLER, "namespace": OPENBAO_NAMESPACE}])

        proxy = pod(docs, "Deployment", "iori-proxy")
        self.assert_key_agent(docs, proxy, "iori-proxy-reader")
        migration, = [c for c in api["initContainers"] if c["name"] == "iori-migrate"]
        self.assertEqual(migration["image"], IMAGES["api"])
        self.assertEqual(migration["args"], [
            "migrate", "--dsn-file", "/var/run/iori/migrate/dsn", "--ca-file", "/var/run/iori/migrate/ca.crt",
        ])
        self.assertEqual(migration["volumeMounts"], [
            {"name": "migration-material", "mountPath": "/var/run/iori/migrate", "readOnly": True},
        ])
        self.assertNotIn("serviceAccountToken", json.dumps(volumes(api)["migration-material"]))
        self.assertNotIn("restartPolicy", migration)
        self.assertNotIn("database-clients", {m["name"] for c in api["containers"] for m in c["volumeMounts"]})
        self.assertFalse({"--wal-controller", "--wal-clients"}.intersection(proxy["containers"][0]["args"]))
        self.assertEqual(assignment["containers"][0]["args"].count("--wal-controller"), 1)
        self.assertNotIn("database-clients", {m["name"] for c in proxy["initContainers"] for m in c["volumeMounts"]})
        for volume in ("registry", "postgres-wal", "vault-projection-proof", "openbao-user",
                       "openbao-workload", "workload-delivery", "kubernetes", "installation-observation"):
            with self.subTest(volume=volume):
                self.assertIn("tls-iori-proxy-server", secret_sources(proxy, volume))
        observation_files = self.projected_files(volumes(proxy)["installation-observation"]["projected"]["sources"])
        self.assert_tls_aliases(observation_files, "tls-iori-proxy-server", "sampler", "readback")
        proxy_volumes = volumes(proxy)
        self.assertNotIn("wal-observer", proxy_volumes)
        configs = {}
        for mode in ("kubernetes", "openbao-workload", "workload-delivery", "installation-observation"):
            sources = proxy_volumes[mode]["projected"]["sources"]
            material = self.projected_files(sources)
            configs[mode] = json.loads(docs["ConfigMap", material["config.json"][1]]["data"]["config.json"])
            if mode != "workload-delivery":
                self.assert_no_kubernetes_credentials(sources)
        fence = configs["kubernetes"]
        fence_path = "/var/run/iori/workload-fence-readback"
        self.assertNotIn("kubernetes", fence)
        self.assertEqual(fence["controllerObservations"], {
            "nodeName": "iori-control-plane",
            "owner": {
                "origin": fixture.API, "peerUri": fixture.API_SERVER_URI,
                "tls": {"caFile": f"{fence_path}/wal-ca.crt", "certificateFile": f"{fence_path}/api-client.crt",
                        "keyFile": f"{fence_path}/api-client.key"},
            },
        })
        self.assert_tls_aliases(self.projected_files(proxy_volumes["kubernetes"]["projected"]["sources"]),
                                "tls-iori-proxy-to-api-client", "api-client")
        self.assertEqual(configs["openbao-workload"]["nativeObservation"]["workloadFenceConfigFile"], f"{fence_path}/config.json")
        self.assertNotIn("kubernetes", configs["openbao-workload"]["nativeObservation"])
        self.assertEqual(configs["installation-observation"]["fenceConfigFile"], f"{fence_path}/config.json")
        delivery_path = "/var/run/iori/workload-delivery-owner"
        self.assertEqual(configs["workload-delivery"]["tokenReview"], {
            "issuer": KUBE_ISSUER, "origin": f"https://{API_BACKEND}:6443", "caFile": f"{delivery_path}/kube-ca.crt",
            "credentialFile": f"{delivery_path}/kube-token",
        })
        delivery_sources = proxy_volumes["workload-delivery"]["projected"]["sources"]
        self.assertIn({"serviceAccountToken": {"expirationSeconds": 600, "path": "kube-token"}}, delivery_sources)
        self.assertEqual(self.projected_files(delivery_sources)["kube-ca.crt"], ("configMap", "kube-root-ca.crt", "ca.crt"))
        for role in ("iori-workload-fence-readback", "iori-workload-observer"):
            self.assertNotIn(("ClusterRole", role), docs)
        self.assertEqual(docs["ClusterRole", "iori-workload-fence-observations"]["rules"][0],
                         {"apiGroups": [""], "resources": ["nodes"], "resourceNames": ["iori-control-plane"], "verbs": ["get"]})
        self.assertEqual(docs["ClusterRoleBinding", "iori-workload-fence-observations"]["subjects"],
                         [{"kind": "ServiceAccount", "name": api["serviceAccountName"], "namespace": NAMESPACE}])
        self.assertEqual(docs["ClusterRole", "iori-workload-delivery-token-review"]["rules"],
                         [{"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]}])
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
        docs = self.render_application(values)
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
            "spkiSha256": "@iori-public:iori-controller-to-proxy-client.spki.sha256",
        })
        self.assertIn({"key": "iori-controller-to-proxy-client.spki.sha256",
                       "path": "iori-controller-to-proxy-client.spki.sha256"},
                      next(volume["configMap"]["items"] for volume in volumes if volume["name"] == "iori-public-pins"))
        route = "iori-vault-route"
        for kind in ("Deployment", "ServiceAccount", "NetworkPolicy"):
            self.assertNotIn((kind, route), docs)
        controller_kinds = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob"}
        self.assertEqual({(kind, name) for kind, name in docs if kind in controller_kinds and kind != "Job"}, {
            ("Deployment", "iori-api"), ("Deployment", "iori-controller"), ("Deployment", "iori-acl-controller"),
            ("Deployment", "iori-proxy"), ("StatefulSet", "iori-admin"), ("StatefulSet", GATEWAY),
        })
        self.assertFalse([name for kind, name in docs if kind == "Job"])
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
        self.assertNotIn(("RoleBinding", "iori-postgres-clients-reader"), docs)
        self.assertEqual(docs["RoleBinding", "iori-postgres-clients-opener"]["subjects"], [
            {"kind": "ServiceAccount", "name": "iori-controller", "namespace": NAMESPACE},
        ])

    def test_registration_login_shares_the_api_pod_and_serves_only_login(self):
        values = self.prepare_kind_application()
        self.assertNotEqual(self.namespace_chart.pki["data"]["root.crt"], self.namespace_chart.pki["data"]["backend-servers.ca.crt"])
        docs = self.render_application(values)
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
        self.assertIs(rendered["cliLogin"]["consoleEnabled"], True)
        self.assertNotIn("revisionApiCaFile", rendered["cliLogin"])
        self.assertEqual(rendered["runtime"]["workloadEnrollment"]["clusterId"], "iori-kind")
        login = rendered["cliLogin"]["registration"]["kaname"]
        self.assertEqual(login["clientIdFile"], "/var/run/iori/api-oauth-registration/client-id")
        self.assertEqual(login["enrollmentReceipt"], "/var/run/iori/api-oauth-registration-receipt/client-id")
        api = pod(docs, "Deployment", "iori-api")
        self.assertEqual([c["name"] for c in api["initContainers"]], ["openbao-agent", "iori-migrate"])
        api_material_sources = volumes(api)["material"]["projected"]["sources"]
        self.assertNotIn("trust-public-gateway", [source.get("configMap", {}).get("name")
                                                  for source in api_material_sources])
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
        kaname = self.namespace_chart.render("kaname", values={"kaname": {"image": KANAME_IMAGE}})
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
        self.render_application(values, expected="installed prt-envoy/public-gw-envoy")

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
            "observationRegistry": {"configMapUid": public_metadata("prt-observability", "iori-observation-registry")["uid"],
                                    "releaseName": "iori"},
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
        # This profile has managed HTTPS and no native Job signing. Check each
        # path so a missing CertificateRequest guard cannot be hidden by a duplicate.
        expected = [(name, "/validate/" + name) for name in (
            "native-create", "native-update", "managed-https-create", "managed-https-request",
            "native-material-create",
        )] + [("native-pod", "/validate")]
        for kind, endpoints in (("ValidatingWebhookConfiguration", expected),
                                ("MutatingWebhookConfiguration", [("native-pod", "/mutate")])):
            actual = [(hook["name"], hook["clientConfig"]["service"]["path"])
                      for hook in docs[kind, NATIVE_SERVICE]["webhooks"]]
            self.assertCountEqual(actual, [(name + ".iori.pro-robotech.io", path) for name, path in endpoints])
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
        self.assertNotIn("iori-managed-https-issuer-owner", json.dumps(network["egress"]))
        peer, = [rule["to"][0] for rule in network["egress"] if rule["ports"] == [{"protocol": "TCP", "port": 10443}]
                 and rule["to"][0].get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "prt-envoy"]
        self.assertEqual(peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"], "envoy")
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

    def test_kind_application_rejects_static_route_reference_material(self):
        values = self.prepare_kind_application()
        values["routeReference"] = fixture.provider_values()["routeReference"]
        self.render_application(values, expected="static routeReference requires a separate release")

    def test_standalone_api_victoria_requires_pinned_materials_and_isolates_kubernetes_access(self):
        self.prepare_kind_application()
        values = self.standalone_api_prerequisites(self.namespace_chart)
        documents = self.server.documents
        registry_path = "/api/v1/namespaces/prt-observability/configmaps/iori-observation-registry"
        registry_uid = "10a16d87-9333-4c0d-9109-e0ea4c68cb2e"
        documents[registry_path]["metadata"]["uid"] = registry_uid
        kind_config = yaml.safe_load((fixture.CHART / "files/kind/api.yaml").read_text())
        runtime = {
            "victoria": kind_config["runtime"]["victoria"],
            "kanameAuthorities": {"registration": kind_config["runtime"]["kanameAuthorities"]["registration"]},
            "registration": {"nativeOnly": True},
        }
        config = {"version": 1, "installationId": INSTALLATION, "runtime": runtime}
        values["api"].update(kanamePublicationImage=KANAME_IMAGE, materialFiles={"config.json": json.dumps(config)})
        docs = self.render_application(values)
        material = docs["ConfigMap", "iori-api-config"]
        self.assertTrue(material["immutable"])
        descriptor = (fixture.CHART / "files/kind/kaname-registration.pb").read_bytes()
        self.assertEqual(material["binaryData"], {"kaname-api.pb": b64encode(descriptor).decode()})
        installed = json.loads(material["data"]["config.json"])["runtime"]
        self.assertEqual(installed["victoria"], runtime["victoria"] | {"configMapUid": registry_uid})
        self.assertEqual(installed["kanameAuthorities"]["descriptorFile"], "/var/run/iori/api/kaname-api.pb")
        self.assertEqual(installed["kanameAuthorities"]["descriptorSha256"], sha256(descriptor).hexdigest())

        spec = pod(docs, "Deployment", "iori-api")
        self.assertEqual(spec["serviceAccountName"], "iori-api")
        self.assertFalse(spec["automountServiceAccountToken"])
        api, controller = spec["containers"]
        self.assertEqual(api["name"], "iori-api")
        self.assertEqual(controller["name"], "iori-infrastructure-controller")
        self.assertEqual(controller["args"], ["infrastructure-controller", "--config", "/var/run/iori/control-input/config.json"])
        self.assertEqual(controller["volumeMounts"], [
            {"name": "infrastructure-control", "mountPath": "/run/iori/control", "readOnly": True},
            {"name": "infrastructure-control-input", "mountPath": "/var/run/iori/control-input", "readOnly": True},
            {"name": "observations", "mountPath": "/var/run/iori/observations", "readOnly": True},
        ])
        self.assertIn({"name": "infrastructure-control", "mountPath": "/run/iori/control"}, api["volumeMounts"])
        for container in [api, *spec["initContainers"]]:
            self.assertTrue({"observations", "infrastructure-control-input"}
                            .isdisjoint(mount["name"] for mount in container["volumeMounts"]))
        named = volumes(spec)
        self.assertEqual(named["observations"]["projected"]["sources"], [
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "kube-ca.crt"}]}},
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}},
        ])
        self.assertEqual(named["infrastructure-control-input"]["projected"]["sources"], [
            {"configMap": {"name": "iori-api-config", "items": [{"key": "config.json", "path": "config.json"}]}},
        ])
        self.assertEqual(self.projected_files(named["material"]["projected"]["sources"])["kaname-api.pb"],
                         ("configMap", "iori-api-config", "kaname-api.pb"))
        self.assertNotIn("image-imports", {port["name"] for port in api["ports"]})
        self.assertFalse({"Pod", "Job"} & {kind for kind, _ in docs})
        baseline = deepcopy(values)
        control = deepcopy(config)
        del control["runtime"]["victoria"]
        baseline["api"]["materialFiles"]["config.json"] = json.dumps(control)
        without_victoria = self.render_application(baseline)
        # Other controllers can have their own Roles. Enabling Victoria must
        # neither change existing grants nor add a reader to this release.
        def access(resources):
            return {key: doc for key, doc in resources.items()
                    if key[0] in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "ServiceAccount"}}
        self.assertEqual(access(docs), access(without_victoria))

        for path, error in (
            (registry_path, "runtime.victoria requires the installed observation registry from iori-observability"),
            (self.kaname_fixture.PUBLIC_PATH + self.kaname_fixture.RECEIPT, "Kaname requires its sealed native model receipt"),
        ):
            with self.subTest(missing=path):
                entry = documents.pop(path)
                try:
                    self.render_application(values, expected=error)
                finally:
                    documents[path] = entry
        for profile, key, value, error in (
            ("victoria", "configMapUid", "20a16d87-9333-4c0d-9109-e0ea4c68cb2e", "differs from the installed observation registry UID"),
            ("kanameAuthorities", "descriptorSha256", "f" * 64, "must match the chart's pinned Kaname registration descriptor"),
        ):
            with self.subTest(profile=profile, key=key):
                changed = runtime | {profile: runtime[profile] | {key: value}}
                values["api"]["materialFiles"]["config.json"] = json.dumps(config | {"runtime": changed})
                self.render_application(values, expected=error)

    def test_kind_managed_https_requires_the_installed_mutable_observation_registry(self):
        values = self.prepare_kind_application()
        path = "/api/v1/namespaces/prt-observability/configmaps/iori-observation-registry"
        documents = self.server.documents
        original = documents.pop(path)
        reason = "Kind managed HTTPS requires the installed observation registry from iori-observability"
        self.render_application(values, expected=reason)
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
                self.render_application(values, expected=reason)

    def test_kind_managed_https_rejects_missing_or_replaced_trust_and_requester(self):
        values = self.prepare_kind_application()
        path = trust.TARGETS + "trust-openbao-root"
        bundle = self.server.documents.pop(path)
        self.render_application(values, expected="expected the current trust-manager Bundle target prt-openbao/trust-openbao-root")
        original = bundle["data"]["ca.crt"]
        for label, value in (
            ("private PEM", "-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n"),
            ("certificate bundle", f"{original}\n{original}"),
            ("different issuer", trust.pem("different CA")),
        ):
            with self.subTest(label=label):
                replacement = deepcopy(bundle)
                replacement["data"]["ca.crt"] = value
                replacement["metadata"]["annotations"]["trust.cert-manager.io/hash"] = sha256(value.encode()).hexdigest()
                self.server.documents[path] = replacement
                self.render_application(values, expected="Bundle trust-openbao-root does not match the single sealed CA")
        self.server.documents[path] = bundle
        self.server.documents["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"]["metadata"]["uid"] = ""
        self.render_application(values, expected="requires the installed GatewayClass controller")

    def test_kind_rejects_api_publication_when_the_live_backend_changes(self):
        values = self.prepare_kind_application()
        self.server.documents[KUBE_SLICE]["endpoints"][0]["addresses"] = ["172.20.0.3"]
        self.render_application(values, expected="unexpected Kind API service, endpoint, or federation binding")

    def test_kind_rejects_unsealed_or_inconsistent_carrier_records(self):
        values = self.prepare_kind_application()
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
                self.render_application(values, expected=reason)

    def test_kind_rejects_a_single_signer_for_platform_and_application(self):
        values = self.prepare_kind_application()
        path = "/api/v1/namespaces/prt-oci-publish/configmaps/application-publisher-public"
        self.server.documents[path]["data"]["publisher-public.pem"] = SIGNER
        self.render_application(values, expected="independent application signing key")

    def test_kind_rejects_kaname_image_or_publication_drift(self):
        values = self.prepare_kind_application()
        unapproved = KANAME_IMAGE.split("@")[0] + "@sha256:" + "b" * 64
        for image in (
            unapproved,
            KANAME_IMAGE.replace("registry.kind", "another.kind"),
        ):
            with self.subTest(image=image):
                values["kindApplication"]["kanameImage"] = image
                self.render_application(values, expected="Kaname model delivery differs from its immutable owner descriptor")

        docs = self.server.documents
        prefix = self.kaname_fixture.PUBLIC_PATH
        identity = docs[prefix + self.kaname_fixture.IDENTITY]["data"]
        bootstrap_sha = docs[prefix + "bao-certificates-public"]["data"]["bootstrap-public.sha256"]
        kaname = self.namespace_chart.render("kaname", values={"kaname": {"image": unapproved}, "adapterImage": IMAGES["adapter"]})
        model, _, _ = self.kaname_fixture.native_publication_documents(kaname, identity, bootstrap_sha)
        docs.update(model)
        values["kindApplication"]["kanameImage"] = unapproved
        self.render_application(values, expected="approved digest")

    def test_kind_pins_the_single_agent_and_complete_native_publication_sequence(self):
        values = self.prepare_kind_application()
        path = self.kaname_fixture.DEPLOYMENT_PATH
        installed = self.server.documents[path]
        upstream_agent = OPENBAO_IMAGE.removeprefix("172.18.0.1:30555/iori/upstream/")
        for name, field, value, reason in (
            ("openbao-private-agent", None, None, "pinned native publication Pod layout"),
            ("openbao-private-agent", "restartPolicy", None, "single private Agent"),
            ("openbao-private-agent", "image", upstream_agent, "single private Agent"),
            ("openbao-private-agent", "args", ["agent", "-config=/other"], "single private Agent"),
            ("migrate", "restartPolicy", "Always", "finite Goose"),
            ("publish-model", "restartPolicy", "Always", "model startup"),
            ("publish-model", "env", [], "requires the exact projected"),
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
                self.render_application(values, expected=reason)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoInstallTests(name) for name in loader.getTestCaseNames(BaoInstallTests)
                              if name in BaoInstallTests.__dict__)


if __name__ == "__main__":
    unittest.main()
