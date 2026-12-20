#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render the parent and pinned vendor chart with a read-only loopback API."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import yaml

CHART = Path(__file__).resolve().parents[1]
DEPLOY = CHART.parents[1]
sys.path.insert(0, str(DEPLOY / "iori/tests"))
import proxy as fixture  # noqa: E402

RELEASE = "openbao"
NAMESPACE = "prt-openbao"
ARCHIVE = DEPLOY / "kind-mvp/prerequisites/helm/openbao-0.30.8.tgz"
ARCHIVE_DIGEST = "a1a202d6300de36b3be9d924d52ba7dd24c6a1c7cd5b660b9bbda975f725f02b"
SERVICE_PATH = "/api/v1/namespaces/default/services/kubernetes"
ENDPOINT_PATH = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes"
CA_PATH = "/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"
POLICY = "iori-openbao-shamir-create"
CONTROLLER = "openbao-platform-controller"


class OpenBaoBootstrapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        folder = TemporaryDirectory(prefix="iori-openbao-release.")
        cls.addClassCleanup(folder.cleanup)
        cls.chart = Path(folder.name) / "openbao"
        shutil.copytree(CHART, cls.chart, ignore=shutil.ignore_patterns("tests", "__pycache__"))
        charts = cls.chart / "charts"
        charts.mkdir(exist_ok=True)
        if sha256(ARCHIVE.read_bytes()).hexdigest() != ARCHIVE_DIGEST:
            raise AssertionError("vendor dependency archive differs from the pinned input")
        shutil.copyfile(ARCHIVE, charts / ARCHIVE.name)
        platform = cls.chart / "files/platform"
        platform.mkdir(parents=True, exist_ok=True)
        for file in ("inventory.yaml", "iori-base.yaml"):
            shutil.copyfile(ARCHIVE.parent / "bao-certificates/files" / file, platform / file)
        shutil.copyfile(DEPLOY / "platform/shared/templates/_trust-manager.tpl", cls.chart / "templates/_trust-manager.tpl")

    def setUp(self):
        self.server.requests = []
        self.server.documents = fixture.kube_documents()
        self.server.documents["/api/v1/namespaces/prt-trust-manager/configmaps/openbao-trust-source"] = {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "openbao-trust-source", "namespace": "prt-trust-manager",
                         "annotations": {"meta.helm.sh/release-name": "trust-manager",
                                         "meta.helm.sh/release-namespace": "prt-trust-manager"}},
        }
        self.server.documents["/version"] = {"major": "1", "minor": "37", "gitVersion": "v1.37.0"}
        extra_groups = {
            "trust.cert-manager.io/v1alpha1": [("bundles", "Bundle", False)],
            "discovery.k8s.io/v1": [("endpointslices", "EndpointSlice", True)],
            "batch/v1": [("jobs", "Job", True)],
        }
        for group, members in extra_groups.items():
            name, _, version = group.partition("/")
            versions = {"groupVersion": group, "version": version}
            self.server.documents["/apis"]["groups"].append({
                "name": name, "preferredVersion": versions, "versions": [versions],
            })
            self.server.documents[f"/apis/{group}"] = fixture.discovery(group, members)
        self.server.documents["/apis/gateway.networking.k8s.io/v1"]["resources"].extend(
            fixture.discovery("gateway.networking.k8s.io/v1", [("gatewayclasses", "GatewayClass", False)])["resources"]
        )
        self.server.documents[SERVICE_PATH] = {
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": "kubernetes", "namespace": "default"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"name": "https", "port": 443, "protocol": "TCP"}]},
        }
        self.server.documents[ENDPOINT_PATH] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": "kubernetes", "namespace": "default", "labels": {"kubernetes.io/service-name": "kubernetes"}},
            "endpoints": [{"addresses": ["172.18.0.2"], "conditions": {"ready": True}}],
            "ports": [{"name": "https", "port": 6443, "protocol": "TCP"}],
        }
        self.server.documents["/apis/gateway.networking.k8s.io/v1/gatewayclasses/envoy"] = {
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
            "metadata": {"name": "envoy", "uid": fixture.UID, "generation": 2},
            "spec": {"controllerName": "gateway.envoyproxy.io/prt-envoy"},
            "status": {"conditions": [{"type": "Accepted", "status": "True", "observedGeneration": 2}]},
        }
        self.server.documents["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"name": "cert-manager", "namespace": "prt-cert-manager", "uid": fixture.UID},
        }

    def render(self, *args, release=RELEASE, namespace=NAMESPACE, image=fixture.IMAGE, error=None):
        result = subprocess.run([
            "helm", "template", release, str(self.chart), "-n", namespace, "--kube-version", "1.37.0",
            "--dry-run=server", "--disable-openapi-validation", "--kubeconfig", str(self.kubeconfig),
            "--set-string", f"adapterImage={image}", "--set-string", f"openbao.ioriAdapterImage={fixture.IMAGE}",
            "--set-string", f"runtime.image={fixture.IMAGE}", "--set-string", f"runtime.controllerImage={fixture.IMAGE}",
            *args,
        ], env={**os.environ, "KUBECONFIG": "/dev/null", "KACHO_REMOTE_KUBECONFIG": "/dev/null"},
            text=True, capture_output=True, timeout=40, check=False)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse("%!" in result.stdout, "Go template formatter error in the rendered release")
        docs = [doc for doc in yaml.safe_load_all(result.stdout) if doc]
        resources = {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}
        self.assertEqual(len(resources), len(docs))
        self.assertFalse([name for kind, name in resources if kind == "Secret"])
        self.assertFalse([path for path in self.server.requests if "secrets" in path.split("/")])
        return resources

    def test_separate_retained_audit_claim_without_database_or_api_access_in_installer(self):
        docs = self.render()
        stateful = docs["StatefulSet", "openbao"]["spec"]
        self.assertEqual(stateful["persistentVolumeClaimRetentionPolicy"], {"whenDeleted": "Retain", "whenScaled": "Retain"})
        claims = {claim["metadata"]["name"]: claim["spec"] for claim in stateful["volumeClaimTemplates"]}
        self.assertEqual(set(claims), {"audit", "data"})
        self.assertEqual(claims["audit"]["accessModes"], ["ReadWriteOnce"])
        self.assertEqual(claims["audit"]["storageClassName"], "standard")
        pod = stateful["template"]["spec"]
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes["no-api-token"], {"name": "no-api-token", "emptyDir": {}})
        containers = {c["name"]: c for group in ("initContainers", "containers") for c in pod[group]}
        mounts = {name: {v["name"]: v for v in c["volumeMounts"]} for name, c in containers.items()}
        self.assertEqual({name for name, m in mounts.items() if "data" in m}, {"openbao"})
        self.assertEqual({name for name, m in mounts.items() if "audit" in m}, {"openbao", "install-openbao-hook"})
        installer = mounts["install-openbao-hook"]
        self.assertEqual(set(installer), {"audit", "iori-hook", "no-api-token"})
        self.assertTrue(installer["no-api-token"]["readOnly"])
        self.assertEqual(installer["no-api-token"]["mountPath"], "/var/run/secrets/kubernetes.io/serviceaccount")
        for name in ("install-openbao-hook", "openbao"):
            self.assertEqual(mounts[name]["audit"], {"name": "audit", "mountPath": "/bao/audit"})
        self.assertEqual(mounts["openbao"]["data"]["mountPath"], "/bao/data")
        configs = [v for (kind, _), c in docs.items() if kind == "ConfigMap"
                   for v in c.get("data", {}).values() if 'audit "file" "mvp"' in v]
        config, = configs
        self.assertEqual(config.count("file_path ="), 1)
        for line in ('file_path = "/bao/audit/private/events.jsonl"', 'mode = "0600"', 'log_raw = "false"',
                     'hmac_accessor = "true"', 'path = "/bao/data/storage"'):
            self.assertIn(line, config)
        for override in ("auditStorage.enabled=false", "auditStorage.mountPath=/bao/data",
                         "dataStorage.mountPath=/bao/audit", "auditStorage.accessMode=ReadWriteMany",
                         "persistentVolumeClaimRetentionPolicy.whenDeleted=Delete",
                         "persistentVolumeClaimRetentionPolicy.whenScaled=Delete"):
            with self.subTest(override=override):
                self.render("--set", "openbao.server." + override, error="separate retained audit claim")

    def test_vendor_server_and_issuers_can_start_without_existing_certificate_secrets(self):
        docs = self.render()
        bootstrap = docs["Certificate", "tls-openbao-bootstrap-server"]["spec"]
        self.assertEqual(bootstrap["secretName"], "openbao-tls")
        self.assertEqual(bootstrap["issuerRef"]["name"], "iori-kind-openbao-ca")
        self.assertEqual(docs["Issuer", "iori-kind-openbao-ca"]["spec"]["ca"]["secretName"], "iori-kind-openbao-ca")
        stateful_set = docs["StatefulSet", "openbao"]["spec"]
        self.assertEqual(stateful_set["updateStrategy"]["type"], "RollingUpdate")
        pod = stateful_set["template"]["spec"]
        mounts = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(mounts["mvp-tls"]["secret"]["secretName"], bootstrap["secretName"])
        self.assertTrue(mounts["openbao-issued"]["secret"]["optional"])
        self.assertEqual(mounts["openbao-pki"]["projected"]["sources"], [
            {"configMap": {"name": "trust-openbao-root", "optional": True,
                           "items": [{"key": "ca.crt", "path": "root.crt"}]}},
            {"configMap": {"name": "trust-openbao-server", "optional": True,
                           "items": [{"key": "ca.crt", "path": "openbao-server.issuer.crt"}]}},
        ])
        server, = [container for container in pod["containers"] if container["name"] == "openbao"]
        self.assertEqual(server["lifecycle"]["postStart"]["exec"]["command"][-1], "openbao-post-start")
        for name, role, authority, port, trust in [
            ("tls-openbao-server", "openbao-server", "openbao-server", 8215, ("openbao-tls", "ca.crt")),
            ("tls-iori-managed-https-issuer-server", "managed-https-issuer-server", "backend-servers", 8200, ("openbao-serving-ca", "ca.crt")),
        ]:
            identity = f"bao-{role}"
            certificate = docs["Certificate", name]["spec"]
            self.assertEqual(certificate["secretName"], name)
            self.assertEqual(certificate["issuerRef"], {"name": identity, "kind": "Issuer", "group": "cert-manager.io"})
            vault = docs["Issuer", identity]["spec"]["vault"]
            self.assertEqual(vault["server"], f"https://openbao.prt-openbao.svc.cluster.local:{port}")
            self.assertEqual(vault["path"], f"pki-{authority}/sign/{role}")
            self.assertEqual(vault["caBundleSecretRef"], {"name": trust[0], "key": trust[1]})
            self.assertNotIn("caBundle", vault)
            self.assertEqual(vault["auth"], {"kubernetes": {
                "mountPath": "/v1/auth/k8s-kind", "role": identity, "serviceAccountRef": {"name": identity},
            }})
            self.assertIs(docs["ServiceAccount", identity]["automountServiceAccountToken"], False)
        role = docs["Role", "bao-certificates-tokenrequest"]
        self.assertEqual(role["rules"], [{
            "apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"],
            "resourceNames": ["bao-openbao-server", "bao-managed-https-issuer-server"],
        }])
        self.assertEqual(docs["RoleBinding", "bao-certificates-tokenrequest"]["subjects"], [
            {"kind": "ServiceAccount", "name": "cert-manager", "namespace": "prt-cert-manager"},
        ])

    def test_managed_issuer_consumes_only_the_public_ca_after_verified_tls(self):
        docs = self.render()
        ca = "openbao-serving-ca"
        controller = "openbao-platform-controller"
        self.assertEqual(docs["Role", ca]["rules"], [
            {"apiGroups": [""], "resources": ["secrets"], "resourceNames": [ca], "verbs": ["get", "patch", "create"]},
        ])
        binding = docs["RoleBinding", ca]
        self.assertEqual(binding["roleRef"], {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": ca})
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": controller, "namespace": NAMESPACE}])
        self.assertEqual(docs["ClusterRole", "openbao-public-ca-namespaces"]["rules"], [
            {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"],
             "resourceNames": ["prt-iori", "prt-kaname", "prt-kyverno", "prt-openbao"]},
        ])
        guard = docs["ValidatingAdmissionPolicy", "openbao-consumer-cas"]["spec"]
        self.assertEqual(guard["failurePolicy"], "Fail")
        self.assertIn(ca, guard["matchConditions"][0]["expression"])
        variables = {v["name"]: v["expression"] for v in guard["variables"]}
        self.assertIn("request.namespace == 'prt-openbao' && variables.name == 'openbao-serving-ca'", variables["destination"])
        self.assertEqual(variables["key"], "request.namespace == 'prt-kyverno' ? 'tls.crt' : 'ca.crt'")
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", "openbao-consumer-cas"]["spec"]["validationActions"], ["Deny"])
        volumes = docs["Job", "bao-certificates-verify"]["spec"]["template"]["spec"]["volumes"]
        sources = next(v["projected"]["sources"] for v in volumes if v["name"] == "certificates")
        for kind, name, path in (("secret", ca, "openbao-transport.ca.crt"),
                                 ("configMap", "trust-openbao-server", "openbao-server.issuer.crt")):
            self.assertIn({kind: {"name": name, "items": [{"key": "ca.crt", "path": path}]}}, sources)
        self.assertNotIn("tls.key", json.dumps(sources))

    def test_readiness_has_only_public_certificate_projections_and_named_reads(self):
        docs = self.render()
        for name in ("iori-kind-key-projection", "bao-certificates-verify"):
            job = docs["Job", name]
            self.assertEqual(job["metadata"]["annotations"]["helm.sh/hook"], "post-install")
            pod = job["spec"]["template"]["spec"]
            self.assertIs(pod["automountServiceAccountToken"], False)
            for volume in pod["volumes"]:
                for source in volume.get("projected", {}).get("sources", []):
                    for item in source.get("secret", {}).get("items", []):
                        self.assertIn(item["key"], {"ca.crt", "tls.crt"})
        role = docs["Role", "iori-kind-key-projection"]
        self.assertEqual(role["rules"], [{
            "apiGroups": ["cert-manager.io"], "resources": ["certificates"],
            "resourceNames": ["tls-openbao-bootstrap-server"], "verbs": ["get"],
        }])
        cfg = docs["ConfigMap", "iori-kind-key-projection-config"]
        self.assertEqual(json.loads(cfg["data"]["config.json"]), {
            "version": 2, "apiServiceIp": "10.96.0.1", "namespace": NAMESPACE,
        })
        proof = docs["Job", "bao-certificates-verify"]["spec"]["template"]["spec"]
        self.assertIn({"name": "IORI_OPENBAO_VERIFY_PUBLIC_TRUST", "value": "1"}, proof["containers"][0]["env"])
        controller = docs["Deployment", CONTROLLER]["spec"]["template"]["spec"]
        self.assertIs(controller["automountServiceAccountToken"], False)
        self.assertFalse([volume for volume in controller["volumes"] if "secret" in volume])
        self.assertEqual([(c["name"], c["restartPolicy"]) for c in controller["initContainers"]],
                         [("openbao-agent", "Always")])
        name, key = "trust-d5-binding-client", "d5-binding-client.ca.crt"
        self.assertEqual(docs["Bundle", name]["spec"], {
            "sources": [{"configMap": {"name": "openbao-trust-source", "key": key}}],
            "target": {"configMap": {"key": "ca.crt"}, "namespaceSelector": {"matchExpressions": [{
                "key": "kubernetes.io/metadata.name", "operator": "In", "values": ["prt-iori", "prt-openbao"],
            }]}},
        })
        sources = next(volume["projected"]["sources"] for volume in controller["volumes"] if volume["name"] == "consumer-ca")
        self.assertIn({"configMap": {"name": name, "optional": True, "items": [{"key": "ca.crt", "path": key}]}}, sources)
        guard = docs["ValidatingAdmissionPolicy", "iori-public-trust"]["spec"]
        self.assertIn(f"'{key}' in object.data", guard["validations"][0]["expression"])
        self.assertNotIn(("Issuer", "bao-d5-mount-read"), docs)

    def test_database_verifier_can_publish_pins_and_check_the_live_listener(self):
        source = self.server.documents["/api/v1/namespaces/prt-trust-manager/configmaps/openbao-trust-source"]
        source["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        docs = self.render("--set-string", "certificateProfile=iori-database",
                           "--set-string", "openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE=iori-database")
        proof = docs["Job", "bao-certificates-verify"]["spec"]["template"]
        policy = docs["NetworkPolicy", "openbao-database-v2-endpoints"]["spec"]
        self.assertEqual(policy["podSelector"], {"matchLabels": proof["metadata"]["labels"]})
        self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["ingress"], [])
        server = docs["NetworkPolicy", "openbao-iori-ingress"]["spec"]
        self.assertIn({"podSelector": policy["podSelector"]}, server["ingress"][0]["from"])
        self.assertEqual(server["ingress"][0]["ports"], [{"protocol": "TCP", "port": 8200}])
        self.assertCountEqual(policy["egress"], [
            {"to": [{"ipBlock": {"cidr": "172.18.0.2/32"}}], "ports": [{"protocol": "TCP", "port": 6443}]},
            {"to": [{"podSelector": server["podSelector"]}], "ports": [{"protocol": "TCP", "port": 8200}]},
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
        ])

    def test_migration_reader_uses_a_rotating_client_only_in_the_database_job_profile(self):
        leaf = "openbao-platform-to-iori-postgres-client"
        issuer = "bao-" + leaf
        secret = "tls-" + leaf
        jobs = ["--set-string", "openbao.server.extraEnvironmentVars.IORI_NATIVE_JOBS=true"]
        self.assertNotIn(("Certificate", secret), self.render(*jobs))
        source = self.server.documents["/api/v1/namespaces/prt-trust-manager/configmaps/openbao-trust-source"]
        source["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = "iori-database"
        database = ["--set-string", "certificateProfile=iori-database",
                    "--set-string", "openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE=iori-database"]
        inactive = self.render(*database)
        for resource, name in (("Certificate", secret), ("Issuer", issuer), ("ServiceAccount", issuer)):
            self.assertNotIn((resource, name), inactive)
        docs = self.render(*database, *jobs)
        cert = docs["Certificate", secret]["spec"]
        self.assertEqual(cert["commonName"], "openbao_platform_controller")
        self.assertEqual(cert["secretName"], secret)
        self.assertEqual(cert["usages"], ["digital signature", "client auth"])
        self.assertEqual(cert["privateKey"]["rotationPolicy"], "Always")
        self.assertEqual(cert["issuerRef"]["name"], issuer)
        self.assertFalse({"uris", "dnsNames", "ipAddresses"} & cert.keys())
        vault = docs["Issuer", issuer]["spec"]["vault"]
        self.assertEqual(vault["path"], "pki-iori-postgres/sign/" + leaf)
        self.assertEqual(vault["auth"]["kubernetes"]["serviceAccountRef"], {"name": issuer})
        self.assertIn(issuer, docs["Role", "bao-certificates-tokenrequest"]["rules"][0]["resourceNames"])
        check = docs["Job", "bao-certificates-verify"]["spec"]["template"]["spec"]
        self.assertIn({"name": "IORI_NATIVE_JOBS", "value": "true"}, check["containers"][0]["env"])
        files = next(v["projected"]["sources"] for v in check["volumes"] if v["name"] == "certificates")
        self.assertEqual([v["secret"] for v in files if v.get("secret", {}).get("name") == secret], [
            {"name": secret, "items": [{"key": "tls.crt", "path": leaf + ".crt"}]}])

    def test_database_jwts_are_projected_only_into_the_platform_controller(self):
        docs = self.render()
        pod = docs["Deployment", CONTROLLER]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], CONTROLLER)
        self.assertIs(pod["automountServiceAccountToken"], False)
        controller, = pod["containers"]
        self.assertEqual(controller["name"], "controller")
        downward_api = {
            "IORI_CONTROLLER_POD_NAME": "metadata.name",
            "IORI_CONTROLLER_POD_UID": "metadata.uid",
        }
        env = {entry["name"]: entry for entry in controller["env"]}
        for name, field in downward_api.items():
            self.assertEqual(env[name]["valueFrom"], {"fieldRef": {"fieldPath": field}})

        volumes = {entry["name"]: entry for entry in pod["volumes"]}
        mounts = {entry["name"]: entry for entry in controller["volumeMounts"]}
        profiles = {
            "database-auth": {"policy-token": "iori-database-policy-issuer", "role-token": "iori-database-role-issuer"},
            "database-pki-auth": {"reader-token": "iori-database-pki-reader", "writer-token": "iori-database-pki-writer"},
        }
        for name, tokens in profiles.items():
            self.assertEqual(mounts[name], {"name": name, "mountPath": f"/var/run/iori/bao-{name}", "readOnly": True})
            self.assertEqual(volumes[name]["projected"], {"defaultMode": 0o440, "sources": [
                {"serviceAccountToken": {"audience": f"iori://kind/{audience}", "expirationSeconds": 600, "path": path}}
                for path, audience in tokens.items()
            ]})
        for agent in pod["initContainers"]:
            self.assertTrue(profiles.keys().isdisjoint(mount["name"] for mount in agent["volumeMounts"]))
            self.assertTrue(downward_api.keys().isdisjoint(item["name"] for item in agent.get("env", ())))

    def test_managed_https_starts_without_gateway_api_and_uses_only_its_internal_mtls(self):
        group = "gateway.networking.k8s.io"
        self.server.documents["/apis"]["groups"] = [
            item for item in self.server.documents["/apis"]["groups"] if item["name"] != group
        ]
        del self.server.documents[f"/apis/{group}/v1"]
        del self.server.documents[f"/apis/{group}/v1/gatewayclasses/envoy"]
        docs = self.render()
        owner = "iori-managed-https-issuer-owner"
        self.assertFalse([path for path in self.server.requests if "gatewayclasses" in path])
        config = json.loads(docs["ConfigMap", owner]["data"]["config.json"])
        self.assertEqual(config["version"], 2)
        origin = config["kubernetes"]["origin"]
        self.assertEqual(origin, "https://172.18.0.2:6443")
        auth = docs["Job", "openbao-authorization-controller"]["spec"]["template"]["spec"]
        self.assertEqual(auth["initContainers"][0]["args"][-1], origin)
        self.assertEqual(auth["containers"][0]["args"][-1], origin)
        self.assertIn({
            "to": [{"ipBlock": {"cidr": "172.18.0.2/32"}}],
            "ports": [{"port": 6443, "protocol": "TCP"}],
        }, docs["NetworkPolicy", owner]["spec"]["egress"])
        self.assertEqual(config["profile"]["gatewayClass"], {"name": "envoy"})
        self.assertEqual(config["profile"]["controllerName"], "gateway.envoyproxy.io/prt-envoy")
        self.assertEqual(config["profile"]["certificateRequester"], {
            "name": "cert-manager", "namespace": "prt-cert-manager", "uid": fixture.UID,
        })
        self.assertEqual(config["controllerUri"], "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller")
        resource = docs["ClusterRole", owner]
        self.assertEqual([rule for rule in resource["rules"] if "gatewayclasses" in rule["resources"]], [{
            "apiGroups": ["gateway.networking.k8s.io"], "resources": ["gatewayclasses"],
            "verbs": ["get"], "resourceNames": ["envoy"],
        }])
        pod = docs["Deployment", owner]["spec"]["template"]["spec"]
        container, = pod["containers"]
        self.assertEqual(container["readinessProbe"]["tcpSocket"], {"port": "https"})
        self.assertEqual(container["ports"], [{"name": "https", "containerPort": 8443, "protocol": "TCP"}])
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes["openbao-trust"]["configMap"], {
            "name": "trust-openbao-server", "items": [{"key": "ca.crt", "path": "ca.crt"}],
        })
        self.assertEqual(volumes["state"]["persistentVolumeClaim"], {"claimName": owner + "-state"})
        self.assertFalse([name for kind, name in docs if kind == "ValidatingWebhookConfiguration"])
        self.assertEqual(docs["Service", owner]["spec"]["type"], "ClusterIP")
        self.assertEqual(docs["NetworkPolicy", owner]["spec"]["ingress"][0]["from"][0]["namespaceSelector"],
                         {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}})
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", "managed-https-issuer-status.iori.pro-robotech.io"]["spec"],
                         {"policyName": "managed-https-issuer-status.iori.pro-robotech.io", "validationActions": ["Deny"]})

    def test_shamir_create_is_guarded_and_has_exact_policy_readback_rights(self):
        docs = self.render()
        inspect = docs["ClusterRole", "iori-openbao-shamir-admission"]
        self.assertEqual(inspect["rules"], [{
            "apiGroups": ["admissionregistration.k8s.io"],
            "resources": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"],
            "verbs": ["get"], "resourceNames": [POLICY],
        }])
        self.assertEqual(docs["ClusterRoleBinding", inspect["metadata"]["name"]]["subjects"], [
            {"kind": "ServiceAccount", "name": CONTROLLER, "namespace": NAMESPACE},
        ])
        policy = docs["ValidatingAdmissionPolicy", POLICY]["spec"]
        self.assertEqual(policy["failurePolicy"], "Fail")
        self.assertEqual(policy["matchConstraints"]["resourceRules"], [{
            "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE", "DELETE"], "resources": ["secrets"], "scope": "Namespaced",
        }])
        self.assertNotIn("dryRun", json.dumps(policy))
        self.assertEqual(docs["ValidatingAdmissionPolicyBinding", POLICY]["spec"], {
            "policyName": POLICY, "validationActions": ["Deny"],
        })
        for name in ("openbao-ca", "openbao-bootstrap-ca", "openbao-pki"):
            self.assertNotIn(("ConfigMap", name), docs)
        for role, actor, verbs in (("openbao-shamir", CONTROLLER, ["get", "patch", "create"]),
                                  ("openbao-shamir-unseal", "openbao", ["get"])):
            self.assertEqual(docs["Role", role]["rules"], [{
                "apiGroups": [""], "resources": ["secrets"], "resourceNames": ["openbao-shamir"], "verbs": verbs,
            }])
            self.assertEqual(docs["RoleBinding", role]["subjects"], [
                {"kind": "ServiceAccount", "name": actor, "namespace": NAMESPACE},
            ])
        self.assertEqual(docs["RoleBinding", "openbao-login-profile"]["subjects"], [
            {"kind": "ServiceAccount", "name": CONTROLLER, "namespace": NAMESPACE},
        ])

    def test_platform_bootstrap_has_no_required_consumer_ca_or_blocking_agent(self):
        for profile in ("iori-base", "iori-database"):
            if profile == "iori-database":
                self.server.documents["/api/v1/namespaces/prt-trust-manager/configmaps/openbao-trust-source"]["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"] = profile
            docs = self.render("--set-string", f"certificateProfile={profile}",
                               "--set-string", f"openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE={profile}")
            pod = docs["Deployment", CONTROLLER]["spec"]["template"]["spec"]
            self.assertEqual(len(pod["containers"]), 1)
            agents = pod["initContainers"]
            self.assertEqual(len(agents), 1 if profile == "iori-base" else 2)
            self.assertTrue(all(agent["restartPolicy"] == "Always" for agent in agents))
            self.assertTrue(all('until test -s "$1"' in agent["args"][0] for agent in agents))
            volumes = {volume["name"]: volume for volume in pod["volumes"]}
            self.assertTrue(volumes["openbao-trust"]["configMap"]["optional"])
            self.assertTrue(all(projection["configMap"]["optional"] for projection in volumes["consumer-ca"]["projected"]["sources"]))
            self.assertEqual(volumes["openbao-bootstrap"]["projected"]["sources"], [
                {"secret": {"name": "openbao-tls", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                {"secret": {"name": "iori-kind-openbao-ca", "optional": True, "items": [{"key": "tls.crt", "path": "bootstrap-issuer.crt"}]}},
                {"secret": {"name": "openbao-serving-ca", "optional": True, "items": [{"key": "ca.crt", "path": "serving-issuer.crt"}]}},
            ])
            self.assertTrue(all("role-writer-auth" not in {mount["name"] for mount in agent["volumeMounts"]} for agent in agents))
            if profile == "iori-database":
                self.assertTrue(all(source.get("configMap", {}).get("optional", True) for source in volumes["database-v2"]["projected"]["sources"]))
                self.assertIn("role = \"iori-database-v2-platform-material\"", docs["ConfigMap", CONTROLLER + "-agent"]["data"]["database-v2.hcl"])

    def test_kaname_model_reader_is_bound_to_the_controller_and_the_primary(self):
        docs = self.render()
        identity = "openbao-platform-to-kaname-postgres-client"
        leaf = docs["Certificate", "tls-" + identity]["spec"]
        self.assertEqual(leaf["secretName"], "tls-" + identity)
        self.assertEqual(leaf["privateKey"]["rotationPolicy"], "Always")
        self.assertEqual(leaf["commonName"], "kaname_publication_reader")
        self.assertEqual(leaf["usages"], ["digital signature", "client auth"])
        self.assertEqual(leaf["issuerRef"]["name"], "bao-" + identity)
        self.assertEqual(docs["Issuer", "bao-" + identity]["spec"]["vault"]["path"],
                         "pki-kaname-postgres/sign/" + identity)
        pod = docs["Deployment", CONTROLLER]["spec"]["template"]["spec"]
        volume, = [v["projected"] for v in pod["volumes"] if v["name"] == "kaname-model-reader"]
        self.assertEqual(volume, {"defaultMode": 0o440, "sources": [{"secret": {
            "name": "tls-" + identity, "optional": True,
            "items": [{"key": key, "path": key} for key in ("tls.crt", "tls.key")],
        }}]})
        self.assertEqual([c["name"] for c in pod["initContainers"] + pod["containers"]
                          for m in c["volumeMounts"] if m["name"] == "kaname-model-reader" and m["readOnly"]],
                         ["controller"])
        egress = docs["NetworkPolicy", CONTROLLER]["spec"]["egress"]
        self.assertIn({
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
                    "podSelector": {"matchLabels": {"cnpg.io/cluster": "kaname-postgres",
                                                    "cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}}}],
            "ports": [{"protocol": "TCP", "port": 5432}],
        }, egress)

    def test_openbao_owns_authorization_job_and_waits_before_agent(self):
        docs = self.render()
        name = "openbao-authorization-controller"
        job = docs["Job", name]
        self.assertEqual(job["metadata"]["namespace"], NAMESPACE)
        self.assertNotIn("helm.sh/hook", job["metadata"].get("annotations", {}))
        self.assertNotIn("activeDeadlineSeconds", job["spec"])
        account = docs["ServiceAccount", name]
        self.assertEqual(account["metadata"]["namespace"], NAMESPACE)
        self.assertFalse(account["automountServiceAccountToken"])
        agent_config = docs["ConfigMap", name + "-agent"]
        self.assertEqual(agent_config["metadata"]["namespace"], NAMESPACE)
        self.assertTrue(agent_config["immutable"])

        template = job["spec"]["template"]
        pod = template["spec"]
        self.assertEqual(pod["serviceAccountName"], name)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("activeDeadlineSeconds", pod)
        wait, agent = pod["initContainers"]
        controller, = pod["containers"]
        self.assertEqual(wait["args"], ["wait-openbao-vault-enrollment", "https://172.18.0.2:6443"])
        self.assertEqual(wait["volumeMounts"], [
            {"name": "kube-api", "mountPath": "/var/run/iori/kind-identity/kubernetes", "readOnly": True},
        ])
        self.assertEqual(agent["name"], "openbao-agent")
        self.assertEqual(agent["restartPolicy"], "Always")
        self.assertNotIn("kube-api", {mount["name"] for mount in agent["volumeMounts"]})
        self.assertEqual(controller["args"], [name, "https://172.18.0.2:6443"])
        self.assertEqual({mount["name"] for mount in controller["volumeMounts"]},
                         {"agent-socket", "kube-api", "authorities"})
        token, = [source["serviceAccountToken"] for volume in pod["volumes"] if volume["name"] == "kube-api"
                  for source in volume["projected"]["sources"] if "serviceAccountToken" in source]
        self.assertEqual(token, {"expirationSeconds": 600, "path": "token"})

        policy = docs["NetworkPolicy", name]["spec"]
        self.assertEqual(policy["podSelector"]["matchLabels"], template["metadata"]["labels"])
        self.assertEqual(policy["ingress"], [])
        self.assertEqual(policy["egress"][0], {"to": [{"ipBlock": {"cidr": "172.18.0.2/32"}}],
                                                "ports": [{"protocol": "TCP", "port": 6443}]})
        ingress = docs["NetworkPolicy", "openbao-iori-ingress"]["spec"]["ingress"]
        self.assertIn({"podSelector": {"matchLabels": policy["podSelector"]["matchLabels"]}}, ingress[0]["from"])
        self.assertNotIn(("ConfigMap", "openbao-iori-projection-cert-profile"), docs)
        self.assertNotIn(("Role", name), docs)
        self.assertNotIn(("RoleBinding", name), docs)
        self.assertFalse([path for path in self.server.requests if "/namespaces/prt-iori/" in path])

    def test_rejects_wrong_identity_or_uncertain_bootstrap(self):
        self.render(release="foreign", error="install openbao in prt-openbao")
        self.render(namespace="default", error="prt-openbao")
        self.render(image="fixture.test/unpinned:latest", error="sha256 digest")
        requester_path = "/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"
        requester = self.server.documents.pop(requester_path)
        self.render(error="requires the installed prt-cert-manager/cert-manager ServiceAccount")
        self.server.documents[requester_path] = requester
        endpoint = deepcopy(self.server.documents[ENDPOINT_PATH])
        self.server.documents[ENDPOINT_PATH]["endpoints"][0]["conditions"]["ready"] = False
        self.render(error="EndpointSlice")
        self.server.documents[ENDPOINT_PATH] = endpoint
        self.server.documents[CA_PATH] = {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "openbao-ca", "namespace": NAMESPACE, "uid": fixture.UID, "resourceVersion": "2",
                         "annotations": {"meta.helm.sh/release-name": "foreign", "meta.helm.sh/release-namespace": NAMESPACE},
                         "labels": {"app.kubernetes.io/managed-by": "Helm"}},
        }
        self.server.requests = []
        self.render()
        self.assertNotIn(CA_PATH, self.server.requests)


if __name__ == "__main__":
    unittest.main()
