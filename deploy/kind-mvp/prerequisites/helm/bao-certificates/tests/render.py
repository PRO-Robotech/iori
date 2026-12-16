#!/usr/bin/env python3
"""Render the OpenBao-backed cert-manager profiles against public CA records."""

from base64 import b64encode
from pathlib import Path
import subprocess
import sys
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHART.parents[3] / "iori" / "tests"))
import proxy as fixture


OPENBAO_NAMESPACE = "prt-openbao"
IORI_NAMESPACE = "prt-iori"
ISSUER_NAME = "bao-native-admission-client"
CERTIFICATE_NAME = "tls-native-admission-client"
CA_KEY = "native-admission-client.ca.crt"
PUBLIC_TRUST = "iori-controller-apiserver-trust"
CALLER = "spiffe://iori-kind.local/kubernetes/kube-apiserver"
PKI_PATH = "/api/v1/namespaces/prt-openbao/configmaps/openbao-pki"


def public_pem(name):
    label = b64encode(name.encode()).decode()
    return f"-----BEGIN CERTIFICATE-----\n{label}\n-----END CERTIFICATE-----\n"


class BaoCertificateRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)

    def setUp(self):
        self.server.documents = fixture.kube_documents()
        self.server.documents["/apis/apps/v1"]["resources"].extend(
            fixture.discovery("apps/v1", [("daemonsets", "DaemonSet", True)])["resources"])
        self.server.requests = []
        inventory = yaml.safe_load((CHART / "files/inventory.yaml").read_text())
        authorities = {cert["authority"] for profile in inventory.values() for cert in profile["certificates"].values()}
        keys = {f"{authority}.ca.crt" for authority in authorities | {"operator-client"}}
        keys.update(f"{authority}.anchor.crt" for authority in authorities if authority.endswith("-postgres"))
        keys.add("root.crt")
        for name, data in (("openbao-ca", {"ca.crt": public_pem("openbao-server.ca.crt")}),
                           ("openbao-bootstrap-ca", {"ca.crt": public_pem("openbao-bootstrap")}),
                           ("openbao-pki", {key: public_pem(key) for key in keys})):
            path = f"/api/v1/namespaces/{OPENBAO_NAMESPACE}/configmaps/{name}"
            self.server.documents[path] = {
                "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "metadata": {
                    "name": name, "namespace": OPENBAO_NAMESPACE, "uid": fixture.UID, "resourceVersion": "1",
                    "labels": {"app.kubernetes.io/managed-by": "Helm"},
                    "annotations": {"meta.helm.sh/release-name": "openbao-materials",
                                    "meta.helm.sh/release-namespace": OPENBAO_NAMESPACE},
                }, "data": data,
            }

    def render(self, namespace, error=None, *, admission=False):
        result = subprocess.run([
            "helm", "template", "bao-certificates", str(CHART), "--namespace", namespace,
            "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
            "--set-string", f"adapterImage={fixture.IMAGE}",
            "--set", f"kindAdmission={str(admission).lower()}",
        ], text=True, capture_output=True, timeout=15, check=False)
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return {}
        self.assertEqual(result.returncode, 0, result.stderr)
        objects = [item for item in yaml.safe_load_all(result.stdout) if item]
        docs = {(item["kind"], item["metadata"]["name"]): item for item in objects}
        self.assertEqual(len(docs), len(objects))
        self.assertFalse([name for kind, name in docs if kind == "Secret"])
        self.assertFalse([path for path in self.server.requests if "secrets" in path.split("/")])
        return docs

    def test_postgres_leaves_share_only_their_own_openbao_authority(self):
        for app in ("iori", "kaname"):
            namespace, database = f"prt-{app}", f"{app}-postgres"
            with self.subTest(database=database):
                docs = self.render(namespace)
                trust = docs["ConfigMap", "bao-certificates-trust"]["data"]
                for key in ("root.crt", f"{database}.ca.crt", f"{database}.anchor.crt"):
                    self.assertEqual(trust[key], public_pem(key))
                for purpose, usage in (("server", "server auth"), ("replication", "client auth")):
                    role = f"{database}-{purpose}"
                    identity = f"bao-{role}"
                    leaf = docs["Certificate", f"tls-{role}"]["spec"]
                    self.assertFalse(leaf.get("isCA", False))
                    self.assertEqual(leaf["secretName"], f"tls-{role}")
                    self.assertEqual(leaf["secretTemplate"]["labels"]["cnpg.io/reload"], "true")
                    self.assertEqual(leaf["privateKey"]["rotationPolicy"], "Always")
                    self.assertEqual(leaf["usages"], ["digital signature", usage])
                    self.assertEqual(leaf["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": identity})
                    issuer = docs["Issuer", identity]["spec"]["vault"]
                    self.assertEqual(issuer["path"], f"pki-{database}/sign/{role}")
                    self.assertEqual(issuer["auth"]["kubernetes"], {
                        "mountPath": "/v1/auth/k8s-kind", "role": identity, "serviceAccountRef": {"name": identity},
                    })
                    self.assertFalse(docs["ServiceAccount", identity]["automountServiceAccountToken"])
                    if purpose == "server":
                        self.assertNotIn("commonName", leaf)
                        for service in ("rw", "ro", "r"):
                            self.assertIn(f"{database}-{service}.{namespace}.svc", leaf["dnsNames"])
                    else:
                        self.assertEqual(leaf["commonName"], "streaming_replica")
                        self.assertNotIn("dnsNames", leaf)

    def test_admission_certificate_uses_the_single_namespaced_client_role(self):
        docs = self.render(OPENBAO_NAMESPACE)
        self.assertEqual({name for kind, name in docs if kind == "Certificate"}, {"tls-openbao-server", CERTIFICATE_NAME})
        certificate = docs["Certificate", CERTIFICATE_NAME]
        self.assertEqual(certificate["metadata"]["namespace"], OPENBAO_NAMESPACE)
        spec = certificate["spec"]
        self.assertEqual(spec["secretName"], CERTIFICATE_NAME)
        self.assertEqual(spec["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": ISSUER_NAME})
        self.assertEqual(spec["uris"], [CALLER])
        self.assertEqual(spec["usages"], ["digital signature", "client auth"])
        self.assertTrue({"dnsNames", "ipAddresses", "emailAddresses", "commonName", "otherNames"}.isdisjoint(spec))
        issuer = docs["Issuer", ISSUER_NAME]
        self.assertEqual(issuer["metadata"]["namespace"], OPENBAO_NAMESPACE)
        vault = issuer["spec"]["vault"]
        self.assertEqual(vault["path"], "pki-native-admission-client/sign/native-admission-client")
        self.assertEqual(vault["auth"]["kubernetes"], {"mountPath": "/v1/auth/k8s-kind", "role": ISSUER_NAME,
                                                       "serviceAccountRef": {"name": ISSUER_NAME}})
        self.assertEqual(docs["Role", "bao-certificates-tokenrequest"]["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"],
             "resourceNames": [ISSUER_NAME, "bao-openbao-server"]},
        ])
        self.assertNotIn(("ConfigMap", PUBLIC_TRUST), docs)

    def test_only_openbao_serving_issuer_uses_independent_renewal(self):
        docs = self.render(OPENBAO_NAMESPACE)
        endpoint = "https://openbao.prt-openbao.svc.cluster.local"
        serving = docs["Issuer", "bao-openbao-server"]["spec"]["vault"]
        self.assertEqual(serving["server"], endpoint + ":8215")
        self.assertEqual(serving["path"], "pki-openbao-server/sign/openbao-server")
        self.assertEqual(serving["caBundle"], b64encode(public_pem("openbao-bootstrap").encode()).decode())
        self.assertEqual(serving["auth"]["kubernetes"]["role"], "bao-openbao-server")
        certificate = docs["Certificate", "tls-openbao-server"]["spec"]
        self.assertEqual(certificate["privateKey"]["rotationPolicy"], "Never")
        self.assertIn("openbao.prt-openbao.svc.cluster.local", certificate["dnsNames"])
        admission = docs["Issuer", ISSUER_NAME]["spec"]["vault"]
        self.assertEqual(admission["server"], endpoint + ":8200")
        self.assertEqual(admission["caBundle"], b64encode(public_pem("openbao-server.ca.crt").encode()).decode())
        job = docs["Job", "bao-certificates-verify"]["spec"]["template"]
        self.assertEqual(job["metadata"]["labels"], {
            "app.kubernetes.io/name": "bao-certificates-verify", "app.kubernetes.io/instance": "bao-certificates",
        })

    def test_kind_exposes_only_the_issued_pair_to_the_named_service(self):
        name = "iori-kind-admission-client"
        self.assertNotIn(("DaemonSet", name), self.render(OPENBAO_NAMESPACE))
        docs = self.render(OPENBAO_NAMESPACE, admission=True)
        pod = docs["DaemonSet", name]["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["nodeSelector"], {"node-role.kubernetes.io/control-plane": ""})
        container, = pod["containers"]
        self.assertEqual(container["args"], ["kind-admission-cert", "sync"])
        self.assertEqual(container["readinessProbe"]["exec"]["command"], ["/iori-adapter", "kind-admission-cert", "ready"])
        self.assertEqual(container["securityContext"]["capabilities"], {"drop": ["ALL"]})
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes["certificate"]["secret"]["secretName"], CERTIFICATE_NAME)
        self.assertEqual(volumes["issuer"]["configMap"]["items"], [{"key": CA_KEY, "path": "ca.crt"}])
        output = "/run/iori-native-admission"
        self.assertEqual(volumes["publication"]["hostPath"], {"path": output, "type": "Directory"})
        self.assertEqual([v["mountPath"] for v in container["volumeMounts"] if not v.get("readOnly")], [output])
        self.assertEqual(docs["NetworkPolicy", name]["spec"]["egress"], [])
        site = CHART.parents[1]
        config = yaml.safe_load((site / "kind-openbao.yaml").read_text())
        node, = config["nodes"]
        patches = {item["kind"]: item for item in map(yaml.safe_load, node["kubeadmConfigPatches"])}
        self.assertEqual(patches["KubeletConfiguration"]["imagePullCredentialsVerificationPolicy"], "AlwaysVerify")
        self.assertEqual(patches["InitConfiguration"]["nodeRegistration"]["kubeletExtraArgs"], [
            {"name": "image-credential-provider-bin-dir", "value": "/opt/iori/bin"},
            {"name": "image-credential-provider-config", "value": "/etc/kubernetes/iori-registry/credentials.json"},
        ])
        api = patches["ClusterConfiguration"]["apiServer"]
        self.assertTrue(all(mount["readOnly"] for mount in node["extraMounts"] + api["extraVolumes"]))
        self.assertFalse(any(output in str(mount) for mount in node["extraMounts"]))
        self.assertEqual(api["extraVolumes"][1]["mountPath"], output)
        admission = yaml.safe_load((site / "admission/admission.yaml").read_text())
        self.assertEqual({plugin["name"] for plugin in admission["plugins"]},
                         {"MutatingAdmissionWebhook", "ValidatingAdmissionWebhook"})
        user, = yaml.safe_load((site / "admission/webhook.kubeconfig").read_text())["users"]
        self.assertEqual(user, {"name": "iori-controller-native-create.prt-iori.svc", "user": {
            "client-certificate": output + "/current/tls.crt", "client-key": output + "/current/tls.key",
        }})

    def test_only_iori_receives_the_exact_immutable_client_trust(self):
        docs = self.render(IORI_NAMESPACE)
        self.assertNotIn(("Certificate", CERTIFICATE_NAME), docs)
        trust = docs["ConfigMap", PUBLIC_TRUST]
        self.assertEqual(trust["metadata"]["namespace"], IORI_NAMESPACE)
        self.assertIs(trust["immutable"], True)
        self.assertEqual(trust["data"], {"ca.crt": public_pem(CA_KEY), "callerUri": CALLER})
        self.assertEqual(docs["ConfigMap", "bao-certificates-trust"]["data"][CA_KEY], public_pem(CA_KEY))
        self.assertNotIn(PUBLIC_TRUST, docs["Role", "bao-certificates-verify"]["rules"][0]["resourceNames"])
        kaname = self.render("prt-kaname")
        self.assertNotIn(("ConfigMap", PUBLIC_TRUST), kaname)
        self.assertNotIn(CA_KEY, kaname["ConfigMap", "bao-certificates-trust"]["data"])

    def test_trust_configmap_refuses_more_than_the_client_intermediate(self):
        self.server.documents[PKI_PATH]["data"][CA_KEY] += public_pem("root.crt")
        self.render(IORI_NAMESPACE, error="requires a single native-admission-client CA certificate")

    def test_wal_listener_uses_the_openbao_server_issuer_and_public_client_ca(self):
        docs = self.render(IORI_NAMESPACE)
        certificate = docs["Certificate", "tls-wal-owner"]["spec"]
        self.assertEqual(certificate["secretName"], "tls-wal-owner")
        self.assertEqual(certificate["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": "bao-wal-owner"})
        self.assertEqual(certificate["dnsNames"], ["iori-wal-owner.prt-iori.svc.cluster.local"])
        self.assertEqual(certificate["uris"], ["spiffe://iori-kind.local/owners/iori-wal-owner"])
        self.assertEqual(certificate["usages"], ["digital signature", "server auth"])
        issuer = docs["Issuer", "bao-wal-owner"]["spec"]["vault"]
        self.assertEqual(issuer["path"], "pki-backend-servers/sign/wal-owner")
        self.assertEqual(issuer["auth"]["kubernetes"]["role"], "bao-wal-owner")
        trust = docs["ConfigMap", "bao-certificates-trust"]
        self.assertTrue(trust["immutable"])
        self.assertEqual(trust["data"]["wal-client.ca.crt"], public_pem("wal-client.ca.crt"))

    def test_remote_controller_peers_have_separate_issuers_and_identities(self):
        docs = self.render(IORI_NAMESPACE)
        for name, authority in (("controller-plan-owner", "plan-owner-client"), ("controller-owner-control", "owner-control-client")):
            with self.subTest(name=name):
                identity = "bao-" + name
                certificate = docs["Certificate", "tls-" + name]["spec"]
                self.assertEqual(certificate["secretName"], "tls-" + name)
                self.assertEqual(certificate["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": identity})
                self.assertEqual(certificate["usages"], ["digital signature", "client auth"])
                self.assertEqual(certificate["uris"], [f"spiffe://iori-kind.local/ns/prt-iori/sa/iori-{name}"])
                self.assertNotIn("dnsNames", certificate)
                issuer = docs["Issuer", identity]["spec"]["vault"]
                self.assertEqual(issuer["path"], f"pki-{authority}/sign/{name}")
                self.assertEqual(issuer["auth"]["kubernetes"]["role"], identity)

    def test_launch_publisher_gets_only_its_code_signing_identity(self):
        docs = self.render("prt-zot")
        self.assertEqual({name for kind, name in docs if kind == "Certificate"}, {"tls-zot-server", "tls-launch-publisher"})
        cert = docs["Certificate", "tls-launch-publisher"]["spec"]
        self.assertEqual(cert["secretName"], "tls-launch-publisher")
        self.assertEqual(cert["commonName"], "iori-launch-publisher-signer")
        self.assertEqual(cert["usages"], ["digital signature", "code signing"])
        self.assertEqual(cert["privateKey"], {"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Never"})
        self.assertTrue({"dnsNames", "ipAddresses", "uris", "emailAddresses", "otherNames"}.isdisjoint(cert))
        self.assertEqual(cert["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": "bao-launch-publisher"})
        issuer = docs["Issuer", "bao-launch-publisher"]["spec"]["vault"]
        self.assertEqual(issuer["path"], "pki-image-signing/sign/launch-publisher")
        self.assertEqual(issuer["auth"]["kubernetes"], {"mountPath": "/v1/auth/k8s-kind", "role": "bao-launch-publisher",
                                                        "serviceAccountRef": {"name": "bao-launch-publisher"}})
        self.assertEqual(docs["ConfigMap", "bao-certificates-trust"]["data"]["image-signing.ca.crt"], public_pem("image-signing.ca.crt"))

    def test_application_publisher_signer_and_server_have_separate_profiles(self):
        namespace = "prt-oci-publish"
        docs = self.render(namespace)
        roles = ("application-publisher", "application-publisher-server")
        self.assertEqual({name for kind, name in docs if kind == "Certificate"}, {f"tls-{role}" for role in roles})
        for role, authority, usage, rotation in zip(roles,
                ("image-signing", "application-publisher-server"), ("code signing", "server auth"), ("Never", "Always")):
            certificate = docs["Certificate", f"tls-{role}"]
            self.assertEqual(certificate["metadata"]["namespace"], namespace)
            issuer_name = f"bao-{role}"
            spec = certificate["spec"]
            self.assertEqual(spec["secretName"], f"tls-{role}")
            self.assertEqual(spec["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": issuer_name})
            self.assertEqual(spec["usages"], ["digital signature", usage])
            self.assertEqual(spec["privateKey"],
                             {"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": rotation})
            self.assertTrue({"ipAddresses", "emailAddresses", "otherNames"}.isdisjoint(spec))
            vault = docs["Issuer", issuer_name]["spec"]["vault"]
            self.assertEqual(vault["path"], f"pki-{authority}/sign/{role}")
            self.assertEqual(vault["auth"]["kubernetes"], {"mountPath": "/v1/auth/k8s-kind", "role": issuer_name,
                                                           "serviceAccountRef": {"name": issuer_name}})
        signer = docs["Certificate", "tls-application-publisher"]["spec"]
        server = docs["Certificate", "tls-application-publisher-server"]["spec"]
        self.assertEqual(signer["commonName"], "iori-application-publisher-signer")
        self.assertTrue({"uris", "dnsNames"}.isdisjoint(signer))
        self.assertNotIn("commonName", server)
        self.assertEqual(server["dnsNames"], ["application-publisher.prt-oci-publish.svc.cluster.local"])
        self.assertEqual(server["uris"], ["spiffe://iori-kind.local/owners/application-publisher"])
        self.assertEqual(docs["Role", "bao-certificates-tokenrequest"]["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"],
             "resourceNames": [f"bao-{role}" for role in roles]},
        ])
        trust = docs["ConfigMap", "bao-certificates-trust"]
        self.assertIs(trust["immutable"], True)
        self.assertEqual(trust["data"], {key: public_pem(key) for key in (
            "root.crt", "zot-server.ca.crt", "image-signing.ca.crt", "application-publisher-server.ca.crt",
            "application-publisher-client.ca.crt",
        )})

    def test_application_publisher_publication_is_reserved_for_the_certificate_verifier(self):
        namespace = "prt-oci-publish"
        pin = "application-publisher-public"
        verifier = "bao-certificates-verify"
        docs = self.render(namespace)
        self.assertEqual(docs["ConfigMap", pin], {"apiVersion": "v1", "kind": "ConfigMap",
                                                 "metadata": {"name": pin, "namespace": namespace}})
        self.assertEqual(docs["Role", verifier]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"], "resourceNames": [pin]},
        ])
        self.assertEqual(docs["RoleBinding", verifier]["subjects"],
                         [{"name": verifier, "kind": "ServiceAccount", "namespace": namespace}])
        job = docs["Job", verifier]
        self.assertEqual(job["metadata"]["annotations"]["helm.sh/hook"], "post-install")
        pod = job["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], verifier)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["containers"][0]["args"], ["verify-bao-certificates", namespace])
        volumes = {volume["name"]: volume["projected"]["sources"] for volume in pod["volumes"]}
        self.assertEqual(volumes["certificates"][0], {"configMap": {
            "name": "bao-certificates-trust", "items": [
                {"key": "root.crt", "path": "root.crt"},
                {"key": "image-signing.ca.crt", "path": "application-publisher.issuer.crt"},
                {"key": "application-publisher-server.ca.crt", "path": "application-publisher-server.issuer.crt"},
            ],
        }})
        self.assertEqual(volumes["certificates"][1:], [{"secret": {
            "name": f"tls-{role}", "items": [{"key": "tls.crt", "path": f"{role}.crt"}],
        }} for role in ("application-publisher", "application-publisher-server")])
        self.assertEqual(volumes["publisher-api"][0],
                         {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}})
        self.assertNotIn(("ConfigMap", pin), self.render("prt-zot"))

    def test_application_publisher_client_uses_its_dedicated_mtls_issuer(self):
        docs = self.render(IORI_NAMESPACE)
        client = docs["Certificate", "tls-application-publisher-client"]
        self.assertEqual(client["metadata"]["namespace"], IORI_NAMESPACE)
        spec = client["spec"]
        self.assertEqual(spec["secretName"], "tls-application-publisher-client")
        self.assertEqual(spec["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer",
                                            "name": "bao-application-publisher-client"})
        self.assertEqual(spec["uris"], ["spiffe://iori-kind.local/owners/application-publication-client"])
        self.assertEqual(spec["usages"], ["digital signature", "client auth"])
        self.assertTrue({"commonName", "ipAddresses", "emailAddresses", "otherNames", "dnsNames"}.isdisjoint(spec))
        self.assertEqual(docs["Issuer", "bao-application-publisher-client"]["spec"]["vault"]["path"],
                         "pki-application-publisher-client/sign/application-publisher-client")
        trust = docs["ConfigMap", "bao-certificates-trust"]["data"]
        self.assertEqual(trust["application-publisher-server.ca.crt"], public_pem("application-publisher-server.ca.crt"))
        self.assertEqual(trust["application-publisher-client.ca.crt"], public_pem("application-publisher-client.ca.crt"))


    def render_operator(self, name, archive, namespace, values, *extra):
        prereqs = CHART.parents[1]
        output = subprocess.run([
            "helm", "template", name, str(CHART.parent / archive), "--namespace", namespace,
            "--values", str(prereqs / values), *extra,
        ], text=True, capture_output=True, timeout=30, check=False)
        self.assertEqual(output.returncode, 0, output.stderr)
        objects = [obj for obj in yaml.safe_load_all(output.stdout) if obj]
        self.assertFalse([obj["metadata"]["name"] for obj in objects if obj["kind"] == "Secret"])
        self.assertNotIn("PRIVATE KEY-----", output.stdout)
        return objects

    def test_operator_webhooks_use_only_their_namespaced_openbao_issuers(self):
        inventory = yaml.safe_load((CHART / "files/inventory.yaml").read_text())
        for ns in ("prt-kyverno", "prt-cnpg", "prt-observability"):
            with self.subTest(namespace=ns):
                profile = self.render(ns)
                requests = inventory[ns]["certificates"]
                self.assertEqual({name for kind, name in profile if kind == "Issuer"},
                                 {"bao-" + role for role in requests})
                for role, request in requests.items():
                    issuer = profile["Issuer", "bao-" + role]["spec"]["vault"]
                    self.assertEqual(issuer["path"], "pki-" + role + "/sign/" + role)
                    identity = issuer["auth"]["kubernetes"]
                    self.assertEqual(identity["serviceAccountRef"]["name"], "bao-" + role)
                    self.assertEqual(identity["role"], "bao-" + role)
                    if ns == "prt-observability":
                        self.assertFalse(any(k in ("Job", "Certificate") for k, _ in profile))
                        continue
                    leaf = profile["Certificate", "tls-" + role]["spec"]
                    self.assertEqual(leaf["secretName"], request["secretName"])
                    self.assertEqual(leaf["issuerRef"]["name"], "bao-" + role)
                    self.assertEqual(leaf["usages"], ["digital signature", "server auth"])
                    self.assertEqual(leaf["dnsNames"], request["dnsNames"])

    def test_signed_webhook_key_and_ca_are_wired_to_the_pinned_operator(self):
        objects = self.render_operator("cnpg", "cloudnative-pg-0.30.0.tgz", "prt-cnpg", "cloudnative-pg.yaml")
        docs = {doc["kind"]: doc for doc in objects}
        profile = self.render("prt-cnpg")
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        manager, = pod["containers"]
        env = {var["name"]: var.get("value") for var in manager["env"]}
        self.assertEqual(env["MANAGE_WEBHOOK_CONFIGURATIONS"], "false")
        mount, = (item for item in manager["volumeMounts"] if item["mountPath"] == env["WEBHOOK_CERT_DIR"])
        self.assertTrue(mount["readOnly"])
        volume, = (item["secret"] for item in pod["volumes"] if item["name"] == mount["name"])
        self.assertEqual(volume["defaultMode"], 0o440)
        self.assertFalse(volume.get("optional", False))
        self.assertEqual(volume["items"], [{"key": "tls.crt", "path": "apiserver.crt"},
                                           {"key": "tls.key", "path": "apiserver.key"}])
        inject = "cert-manager.io/inject-ca-from"
        for kind in ("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"):
            config = docs[kind]
            self.assertEqual(config["metadata"]["annotations"][inject], "prt-cnpg/tls-cnpg-webhook")
            self.assertTrue(config["webhooks"])
            for webhook in config["webhooks"]:
                self.assertEqual(webhook["failurePolicy"], "Fail")
                service = webhook["clientConfig"]["service"]
                self.assertEqual(service["name"], "cnpg-webhook-service")
                self.assertEqual(service["namespace"], "prt-cnpg")

        issuer_namespace, cert_name = config["metadata"]["annotations"][inject].split("/")
        certificate = profile["Certificate", cert_name]["spec"]
        self.assertEqual(issuer_namespace, "prt-cnpg")
        self.assertEqual(certificate["issuerRef"]["name"], "bao-cnpg-webhook")
        self.assertEqual(profile["Issuer", "bao-cnpg-webhook"]["spec"]["vault"]["path"],
                         "pki-cnpg-webhook/sign/cnpg-webhook")
        self.assertEqual(certificate["secretName"], volume["secretName"])
        self.assertIn("server auth", certificate["usages"])
        self.assertIn("cnpg-webhook-service.prt-cnpg.svc", certificate["dnsNames"])

    def test_stock_kyverno_consumes_the_preissued_pairs_and_public_authorities(self):
        docs = self.render_operator("iori-kyverno", "kyverno-3.10.0.tgz", "prt-kyverno", "kyverno.yaml",
                                    "--set", "crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false")
        self.assertFalse(any(d["kind"] in ("Issuer", "ClusterIssuer", "Certificate") for d in docs))
        pairs = set()
        for d in docs:
            if d["kind"] != "Deployment":
                continue
            for c in d["spec"]["template"]["spec"]["containers"]:
                args = c.get("args", [])
                for arg in args:
                    if arg.startswith("--tlsSecretName="):
                        name = arg.split("=", 1)[1]
                        self.assertIn("--disableCertManagerController=true", args)
                        self.assertIn("--caSecretName=" + name.removesuffix("pair") + "ca", args)
                        pairs.add(name)
        certs = self.render("prt-kyverno")
        self.assertEqual(len(pairs), 2)
        self.assertEqual(pairs, {d["spec"]["secretName"] for (kind, _), d in certs.items() if kind == "Certificate"})

    def test_stock_victoria_has_one_leaf_for_the_pinned_sans_without_a_local_issuer(self):
        docs = self.render_operator("iori-victoria-operator", "victoria-metrics-operator-0.69.0.tgz",
                                    "prt-observability", "victoria-operator.yaml")
        self.assertFalse(any(d["kind"] in ("Issuer", "ClusterIssuer") for d in docs))
        leaf, = [d["spec"] for d in docs if d["kind"] == "Certificate"]
        profile = yaml.safe_load((CHART / "files/inventory.yaml").read_text())["prt-observability"]
        self.assertEqual(leaf["dnsNames"], profile["certificates"]["victoria-webhook"]["dnsNames"])
        self.assertEqual(leaf["duration"], "24h")
        self.assertEqual(leaf["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer",
                                             "name": "bao-victoria-webhook"})
        self.assertEqual(leaf["secretName"], "iori-victoria-operator-validation")
        settings = yaml.safe_load((CHART.parents[1] / "victoria-operator.yaml").read_text())["admissionWebhooks"]
        unused = "unused-with-cert-manager"
        self.assertEqual(settings["tls"], dict.fromkeys(("caCert", "cert", "key"), unused))
        for marker in (unused, b64encode(unused.encode()).decode()):
            self.assertNotIn(marker, str(docs))


if __name__ == "__main__":
    unittest.main()
