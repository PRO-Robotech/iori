#!/usr/bin/env python3
"""Render the OpenBao-backed cert-manager profiles against public CA records."""

from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHART.parents[3] / "iori" / "tests"))
import proxy as fixture


OPENBAO_NAMESPACE = "prt-openbao"
IORI_NAMESPACE = "prt-iori"
CA_KEY = "native-admission-client.ca.crt"
PUBLIC_TRUST = "iori-controller-apiserver-trust"
CONSUMER_NODE_IMAGE = (
    "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
)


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
        self.inventory = yaml.safe_load((CHART / "files/inventory.yaml").read_text())
        authorities = {cert["authority"] for profile in self.inventory.values() for cert in profile["certificates"].values()}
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

    def render(self, namespace, error=None, *, chart=CHART, server=True, profile="full", upgrade=False):
        result = subprocess.run([
            "helm", "template", "bao-certificates", str(chart), "--namespace", namespace,
            "--kubeconfig", str(self.kubeconfig), f"--dry-run={'server' if server else 'client'}", "--disable-openapi-validation",
            "--set-string", f"adapterImage={fixture.IMAGE}",
            "--set-string", f"certificateProfile={profile}",
            *(["--is-upgrade"] if upgrade else []),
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

    def test_certificate_names_and_secret_references_match_the_inventory(self):
        for namespace, profile in self.inventory.items():
            with self.subTest(namespace=namespace):
                docs = self.render(namespace)
                certificates = {name: doc["spec"] for (kind, name), doc in docs.items() if kind == "Certificate"}
                managed = {cert["certificateName"]: (role, cert) for role, cert in profile["certificates"].items()}
                self.assertEqual(set(certificates), set(managed))
                for name, (role, cert) in managed.items():
                    spec = certificates[name]
                    expected_secret = name if namespace == IORI_NAMESPACE else cert.get("secretName", f"tls-{role}")
                    self.assertEqual(spec["secretName"], expected_secret)
                    self.assertEqual(spec["issuerRef"]["name"], f"bao-{role}")
                    usages = ["digital signature"]
                    if cert.get("usage"):
                        usages.append(cert["usage"])
                    if cert.get("controlPlane"):
                        usages.append("client auth")
                    self.assertEqual(spec["usages"], usages)
                pod = docs["Job", "bao-certificates-verify"]["spec"]["template"]["spec"]
                volumes = {volume["name"]: volume for volume in pod["volumes"]}
                secrets = [source["secret"] for source in volumes["certificates"]["projected"]["sources"] if "secret" in source]
                self.assertEqual(secrets, [
                    {"name": certificates[entry["certificateName"]]["secretName"],
                     "items": [{"key": "tls.crt", "path": f"{role}.crt"}]}
                    for role, entry in sorted(profile["certificates"].items())
                ])

    def test_iori_consumer_secret_names_match_every_inventory_role(self):
        expected = {role: entry["certificateName"]
                    for role, entry in self.inventory[IORI_NAMESPACE]["certificates"].items()}
        with TemporaryDirectory() as temporary:
            chart = Path(temporary)
            templates = chart / "templates"
            templates.mkdir()
            (chart / "Chart.yaml").write_text("apiVersion: v2\nname: certificate-names\nversion: 0.1.0\n")
            (chart / "values.yaml").write_text(yaml.safe_dump({"roles": list(expected)}))
            shutil.copyfile(fixture.CHART / "templates/_bao-proxy.tpl", templates / "_bao-proxy.tpl")
            (templates / "names.yaml").write_text("""
apiVersion: v1
kind: ConfigMap
metadata:
  name: certificate-names
data:
  {{- range .Values.roles }}
  {{ . }}: {{ include "iori.baoCertificateSecret" . }}
  {{- end }}
""")
            result = subprocess.run([
                "helm", "template", "certificate-names", str(chart), "--namespace", IORI_NAMESPACE,
                "--dry-run=client",
            ], text=True, capture_output=True, timeout=15, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(yaml.safe_load(result.stdout)["data"], expected)

    def test_managed_certificate_names_and_usages_are_validated(self):
        cases = (
            ("missing", "prt-cnpg", "cnpg-webhook", {"certificateName": None}, "requires certificateName"),
            ("dns", "prt-cnpg", "cnpg-webhook", {"certificateName": "tls-CNPG-server"}, "lowercase DNS name"),
            ("server", "prt-cnpg", "cnpg-webhook", {"certificateName": "tls-cnpg-webhook-client"}, "must end in -server"),
            ("client", "prt-kaname", "kaname-client", {"certificateName": "tls-kaname-client-server"}, "must end in -client"),
            ("peer", "prt-envoy", "envoy", {"certificateName": "tls-envoy-server"}, "must end in -peer"),
            ("signer", "prt-oci-publish", "launch-publisher", {"certificateName": "tls-iori-launch-publisher-server"}, "must end in -signer"),
            ("digital-signature", "prt-kaname", "kaname-bootstrap-signer", {"certificateName": "tls-kaname-bootstrap-server"},
             "must end in -signer"),
            ("duplicate", "prt-cnpg", "cnpg-webhook", {"certificateName": "tls-openbao-server"}, "is also used by"),
            ("control-plane-usage", "prt-envoy", "envoy", {"usage": "client auth"}, "controlPlane requires server auth"),
            ("control-plane-type", "prt-envoy", "envoy", {"controlPlane": "true"}, "controlPlane must be a boolean"),
            ("usage", "prt-zot", "zot-server", {"usage": "email protection"}, "usage must be client auth"),
        )
        with TemporaryDirectory() as temporary:
            chart = Path(temporary) / "chart"
            shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("tests"))
            path = chart / "files/inventory.yaml"
            inventory = path.read_text()
            for name, namespace, role, changes, error in cases:
                with self.subTest(name=name):
                    profiles = yaml.safe_load(inventory)
                    cert = profiles[namespace]["certificates"][role]
                    cert.update(changes)
                    path.write_text(yaml.safe_dump(profiles))
                    self.render(namespace, error=error, chart=chart, server=False)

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
                    entry = self.inventory[namespace]["certificates"][role]
                    leaf = docs["Certificate", entry["certificateName"]]["spec"]
                    self.assertFalse(leaf.get("isCA", False))
                    expected_secret = entry["certificateName"] if namespace == IORI_NAMESPACE else f"tls-{role}"
                    self.assertEqual(leaf["secretName"], expected_secret)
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

    def test_openbao_profile_issues_pinned_servers_and_kaname_readback_client(self):
        docs = self.render(OPENBAO_NAMESPACE)
        certificate_name = "tls-iori-managed-https-issuer-server"
        issuer = "bao-managed-https-issuer-server"
        reader = "openbao-platform-to-kaname-postgres-client"
        reader_issuer = f"bao-{reader}"
        self.assertEqual({name for kind, name in docs if kind == "Certificate"},
                         {"tls-openbao-server", certificate_name, f"tls-{reader}"})
        self.assertEqual({name for kind, name in docs if kind == "Issuer"}, {"bao-openbao-server", issuer, reader_issuer})
        certificate = docs["Certificate", certificate_name]["spec"]
        self.assertEqual(certificate["secretName"], certificate_name)
        self.assertEqual(certificate["dnsNames"], ["iori-managed-https-issuer-owner.prt-openbao.svc.cluster.local"])
        self.assertEqual(certificate["uris"], ["spiffe://iori-kind.local/owners/iori-managed-https-issuer"])
        self.assertEqual(certificate["usages"], ["digital signature", "server auth"])
        vault = docs["Issuer", issuer]["spec"]["vault"]
        self.assertEqual(vault["path"], "pki-backend-servers/sign/managed-https-issuer-server")
        self.assertEqual(vault["server"], "https://openbao.prt-openbao.svc.cluster.local:8200")
        self.assertEqual(vault["auth"]["kubernetes"]["serviceAccountRef"], {"name": issuer})
        client = docs["Certificate", f"tls-{reader}"]["spec"]
        self.assertEqual(client["secretName"], f"tls-{reader}")
        self.assertEqual(client["commonName"], "kaname_publication_reader")
        self.assertEqual(client["usages"], ["digital signature", "client auth"])
        self.assertTrue({"dnsNames", "ipAddresses", "uris"}.isdisjoint(client))
        self.assertEqual(client["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": reader_issuer})
        reader_vault = docs["Issuer", reader_issuer]["spec"]["vault"]
        self.assertEqual(reader_vault["path"], f"pki-kaname-postgres/sign/{reader}")
        self.assertEqual(reader_vault["auth"]["kubernetes"], {
            "mountPath": "/v1/auth/k8s-kind", "role": reader_issuer, "serviceAccountRef": {"name": reader_issuer},
        })
        self.assertEqual(docs["Role", "bao-certificates-tokenrequest"]["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"],
             "resourceNames": [issuer, reader_issuer, "bao-openbao-server"]},
        ])
        self.assertNotIn(("ConfigMap", PUBLIC_TRUST), docs)
        self.assertFalse({name for kind, name in docs if kind == "DaemonSet"})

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
        job = docs["Job", "bao-certificates-verify"]["spec"]["template"]
        self.assertEqual(job["metadata"]["labels"], {
            "app.kubernetes.io/name": "bao-certificates-verify", "app.kubernetes.io/instance": "bao-certificates",
        })

    def test_kind_uses_the_pinned_bootstrap_images_and_credential_provider(self):
        site = CHART.parents[1]
        config = yaml.safe_load((site / "kind-openbao.yaml").read_text())
        node, = config["nodes"]
        self.assertEqual(node["image"], CONSUMER_NODE_IMAGE)
        patches = {item["kind"]: item for item in map(yaml.safe_load, node["kubeadmConfigPatches"])}
        self.assertEqual(set(patches), {"InitConfiguration", "ClusterConfiguration", "KubeletConfiguration"})
        self.assertEqual(len(patches), len(node["kubeadmConfigPatches"]))
        audit = patches["ClusterConfiguration"]
        self.assertEqual(set(audit), {"apiVersion", "kind", "apiServer"})
        self.assertEqual(audit["apiVersion"], "kubeadm.k8s.io/v1beta4")
        self.assertEqual(set(audit["apiServer"]), {"extraArgs", "extraVolumes"})
        args = audit["apiServer"]["extraArgs"]
        self.assertEqual(len(args), len({item["name"] for item in args}))
        self.assertEqual({item["name"]: item["value"] for item in args}, {
            "audit-policy-file": "/etc/kubernetes/iori-cnpg-audit.yaml",
            "audit-log-path": "/var/log/iori-cnpg-audit/private/events.jsonl",
            "audit-log-format": "json", "audit-log-version": "audit.k8s.io/v1",
            "audit-log-mode": "blocking-strict", "audit-log-truncate-enabled": "false",
            "audit-log-maxsize": "32", "audit-log-maxbackup": "2", "audit-log-maxage": "1",
        })
        self.assertEqual(audit["apiServer"]["extraVolumes"], [
            {"name": "iori-cnpg-policy", "hostPath": "/etc/kubernetes/iori-registry/cnpg-audit-policy.yaml",
             "mountPath": "/etc/kubernetes/iori-cnpg-audit.yaml", "readOnly": True, "pathType": "File"},
            {"name": "iori-cnpg-events", "hostPath": "/var/log/iori-cnpg-audit",
             "mountPath": "/var/log/iori-cnpg-audit", "readOnly": False, "pathType": "DirectoryOrCreate"},
        ])
        policy = yaml.safe_load((site / "node/cnpg-audit-policy.yaml").read_text())
        self.assertEqual(policy, {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": [
            {"level": "Metadata", "verbs": ["create", "update", "patch"], "namespaces": ["prt-cnpg"], "resources": [
                {"group": "", "resources": ["secrets"]}]},
            {"level": "RequestResponse", "verbs": ["create"], "namespaces": ["prt-cnpg"], "resources": [
                {"group": "postgresql.cnpg.io", "resources": ["clusters", "databases", "databaseroles"]}]},
            {"level": "None"},
        ]})
        self.assertFalse(any("admission" in mount["containerPath"] for mount in node["extraMounts"]))
        kubelet = patches["KubeletConfiguration"]
        self.assertEqual(kubelet["imagePullCredentialsVerificationPolicy"], "AlwaysVerify")
        self.assertIs(kubelet["serializeImagePulls"], False)
        self.assertEqual(kubelet["maxParallelImagePulls"], 3)
        self.assertEqual(patches["InitConfiguration"]["timeouts"], {"kubernetesAPICall": "4m0s"})
        self.assertEqual(patches["InitConfiguration"]["patches"],
                         {"directory": "/etc/kubernetes/iori-registry/bootstrap"})
        self.assertIn({"hostPath": "./node", "containerPath": "/etc/kubernetes/iori-registry", "readOnly": True},
                      node["extraMounts"])
        bootstrap = site / "node/bootstrap"
        static_image_path = "/spec/containers/0/image"
        addon_image_path = "/spec/template/spec/containers/0/image"
        bootstrap_images = {
            "etcd": ("etcd:3.7.0-0", static_image_path),
            "kube-apiserver": ("kube-apiserver:v1.37.0", static_image_path),
            "kube-controller-manager": ("kube-controller-manager:v1.37.0", static_image_path),
            "kube-scheduler": ("kube-scheduler:v1.37.0", static_image_path),
            "kubeproxydaemonset": ("kube-proxy:v1.37.0", addon_image_path),
            "corednsdeployment": ("coredns/coredns:v1.14.6", addon_image_path),
        }
        self.assertEqual({p.name for p in bootstrap.iterdir()},
                         {f"{target}+json.json" for target in bootstrap_images})
        for target, (image, path) in bootstrap_images.items():
            with self.subTest(target=target):
                source = f"registry.k8s.io/{image}"
                component = image.rsplit("/", 1)[-1].split(":", 1)[0]
                manifest = (site / "upstream" / f"{component}.oci.json").read_bytes()
                mirror = f"172.18.0.1:30555/iori/upstream/{source}@sha256:{sha256(manifest).hexdigest()}"
                self.assertEqual(json.loads((bootstrap / f"{target}+json.json").read_bytes()), [
                    {"op": "test", "path": path, "value": source},
                    {"op": "replace", "path": path, "value": mirror},
                ])
        self.assertEqual(patches["InitConfiguration"]["nodeRegistration"]["kubeletExtraArgs"], [
            {"name": "image-credential-provider-bin-dir", "value": "/opt/iori/bin"},
            {"name": "image-credential-provider-config", "value": "/etc/kubernetes/iori-registry/credentials.json"},
        ])
        self.assertTrue(all(mount["readOnly"] for mount in node["extraMounts"]))

    def test_admission_server_uses_the_same_cert_manager_certificate_and_secret(self):
        for profile in ("iori-base", "full"):
            with self.subTest(profile=profile):
                docs = self.render(IORI_NAMESPACE, profile=profile)
                name = "tls-iori-controller-admission-server"
                certificate = docs["Certificate", name]
                self.assertEqual(certificate["metadata"]["namespace"], IORI_NAMESPACE)
                spec = certificate["spec"]
                self.assertEqual(spec["secretName"], name)
                self.assertEqual(spec["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer",
                                                     "name": "bao-native-admission"})
                self.assertEqual(spec["usages"], ["digital signature", "server auth"])
                self.assertEqual(spec["dnsNames"], ["iori-controller-native-create.prt-iori.svc",
                                                    "iori-controller-native-create.prt-iori.svc.cluster.local"])
                self.assertNotIn("uris", spec)
                vault = docs["Issuer", "bao-native-admission"]["spec"]["vault"]
                self.assertEqual(vault["server"], "https://openbao.prt-openbao.svc.cluster.local:8200")
                self.assertEqual(vault["caBundle"], b64encode(public_pem("openbao-server.ca.crt").encode()).decode())
                self.assertEqual(vault["path"], "pki-native-admission-server/sign/native-admission")
                self.assertNotIn(("ConfigMap", PUBLIC_TRUST), docs)
                self.assertNotIn(CA_KEY, docs["ConfigMap", "bao-certificates-trust"]["data"])

    def test_iori_proxy_uses_the_openbao_server_issuer_and_public_client_ca(self):
        docs = self.render(IORI_NAMESPACE)
        server = docs["Certificate", "tls-iori-proxy-server"]["spec"]
        self.assertEqual(server["secretName"], "tls-iori-proxy-server")
        self.assertEqual(server["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer",
                                               "name": "bao-iori-proxy-server"})
        self.assertIn("iori-wal-owner.prt-iori.svc.cluster.local", server["dnsNames"])
        self.assertEqual(server["uris"], ["spiffe://iori-kind.local/owners/iori-proxy"])
        self.assertEqual(server["usages"], ["digital signature", "server auth"])
        issuer = docs["Issuer", "bao-iori-proxy-server"]["spec"]["vault"]
        self.assertEqual(issuer["path"], "pki-backend-servers/sign/iori-proxy-server")
        self.assertEqual(issuer["auth"]["kubernetes"]["role"], "bao-iori-proxy-server")
        client = docs["Certificate", "tls-iori-api-to-proxy-client"]["spec"]
        self.assertEqual(client["usages"], ["digital signature", "client auth"])
        issuer = docs["Issuer", "bao-iori-api-to-proxy-client"]["spec"]["vault"]
        self.assertEqual(issuer["path"], "pki-proxy-client/sign/iori-api-to-proxy-client")
        trust = docs["ConfigMap", "bao-certificates-trust"]
        self.assertTrue(trust["immutable"])
        self.assertEqual(trust["data"]["proxy-client.ca.crt"], public_pem("proxy-client.ca.crt"))

    def test_iori_base_issues_and_verifies_exactly_its_iori_roles(self):
        docs = self.render(IORI_NAMESPACE, profile="iori-base")
        inventory = self.inventory[IORI_NAMESPACE]["certificates"]
        omitted = {name for name in inventory if name.startswith(("d5-", "iori-postgres-db-order-"))}
        omitted.update(("controller-owner-control", "controller-plan-owner", "iori-postgres-vault-projection-proof"))
        omitted.update(("iori-proxy-to-database-metadata-client", "iori-proxy-to-database-target-client",
                        "iori-proxy-to-kaname-registration-client", "iori-controller-database-provider-server"))
        omitted.update(("iori-proxy-to-database-binding-lease-client", "iori-proxy-to-database-data-lease-client"))
        # Database qualification has two independent audit readers. Neither
        # identity may be issued by the standalone base profile.
        audit_roles = {"iori-controller-cnpg-audit-reader-client", "iori-controller-openbao-audit-client"}
        self.assertTrue(audit_roles <= inventory.keys())
        omitted.update(audit_roles)
        roles = sorted(inventory.keys() - omitted)
        self.assertEqual(len(roles), 37)
        for name in audit_roles:
            self.assertNotIn(("Certificate", inventory[name]["certificateName"]), docs)
            self.assertNotIn(("Issuer", f"bao-{name}"), docs)
            self.assertNotIn(("ServiceAccount", f"bao-{name}"), docs)
        identities = [f"bao-{role}" for role in roles]
        certificates = {name: doc["spec"]["secretName"] for (kind, name), doc in docs.items() if kind == "Certificate"}
        self.assertEqual(set(certificates), {inventory[role]["certificateName"] for role in roles})
        self.assertEqual(certificates, {name: name for name in certificates})
        self.assertEqual({name for kind, name in docs if kind == "Issuer"}, set(identities))
        verifier = "bao-certificates-verify"
        self.assertEqual({name for kind, name in docs if kind == "ServiceAccount"}, set(identities) | {verifier})
        self.assertEqual(docs["Role", "bao-certificates-tokenrequest"]["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"], "resourceNames": identities},
        ])
        publications = ["iori-certificates-public", "iori-projection-public"]
        self.assertEqual(docs["Role", verifier]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "patch"], "resourceNames": publications},
        ])
        self.assertNotIn(("ConfigMap", "iori-d5-certificates-public"), docs)
        trust = docs["ConfigMap", "bao-certificates-trust"]
        self.assertTrue(trust["immutable"])
        self.assertEqual(trust["metadata"]["annotations"]["iori.pro-robotech.io/certificate-profile"], "iori-base")
        self.assertEqual(trust["data"]["d5-binding-client.ca.crt"], public_pem("d5-binding-client.ca.crt"))
        for authority in ("d5-reference-client", "d5-lease-client", "plan-owner-client", "owner-control-client"):
            self.assertNotIn(f"{authority}.ca.crt", trust["data"])
        pod = docs["Job", verifier]["spec"]["template"]["spec"]
        job_arguments = ["verify-bao-certificates", IORI_NAMESPACE, "iori-base", sha256("\n".join(roles).encode()).hexdigest()]
        self.assertEqual(pod["containers"][0]["args"], job_arguments)
        volumes = {volume["name"]: volume["projected"]["sources"] for volume in pod["volumes"]}
        self.assertEqual(volumes["certificates"], [{"configMap": {"name": "bao-certificates-trust", "items": [
            {"key": "root.crt", "path": "root.crt"},
            *[{"key": f'{inventory[role]["authority"]}.ca.crt', "path": f"{role}.issuer.crt"} for role in roles],
        ]}}, *[{"secret": {"name": inventory[role]["certificateName"],
                          "items": [{"key": "tls.crt", "path": f"{role}.crt"}]}} for role in roles]])

    def test_iori_base_requires_a_fresh_prt_iori_installation(self):
        self.render("prt-openbao", profile="iori-base", error="certificateProfile=iori-base requires prt-iori")
        self.render(IORI_NAMESPACE, profile="unknown", error="certificateProfile must be full or iori-base")
        self.render(IORI_NAMESPACE, profile="iori-base", upgrade=True, error="certificateProfile=iori-base is install-only")
        self.render(IORI_NAMESPACE, upgrade=True)
        trust = self.render(IORI_NAMESPACE, profile="iori-base")["ConfigMap", "bao-certificates-trust"]
        self.server.documents[f"/api/v1/namespaces/{IORI_NAMESPACE}/configmaps/bao-certificates-trust"] = trust
        self.render(IORI_NAMESPACE, upgrade=True, error="certificateProfile=iori-base is install-only")

    def test_oauth_bootstrap_keeps_one_mint_certificate_and_a_separate_edge_identity(self):
        mint_uri = "spiffe://kaname.local/ns/prt-kaname/sa/kacho-bootstrap-seeder"
        kaname = self.render("prt-kaname")
        self.assertNotIn(("Certificate", "tls-kaname-bootstrap-seeder-client"), kaname)
        self.assertNotIn(("Issuer", "bao-kaname-bootstrap-seeder"), kaname)
        self.assertNotIn(("ServiceAccount", "bao-kaname-bootstrap-seeder"), kaname)
        self.assertEqual(sum(kind == "Certificate" for kind, _ in kaname), 10)

        for profile in ("full", "iori-base"):
            with self.subTest(profile=profile):
                iori = self.render(IORI_NAMESPACE, profile=profile)
                mint_certificates = {
                    (doc["metadata"]["namespace"], name)
                    for docs in (kaname, iori)
                    for (kind, name), doc in docs.items()
                    if kind == "Certificate" and mint_uri in doc["spec"].get("uris", ())
                }
                self.assertEqual(mint_certificates, {(IORI_NAMESPACE, "tls-iori-oauth-bootstrap-to-kaname-client")})
                for role, name, uri in (
                    ("iori-oauth-mint", "tls-iori-oauth-bootstrap-to-kaname-client", mint_uri),
                    ("kaname-internal", "tls-iori-bootstrap-to-kaname-client",
                     "spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway"),
                ):
                    certificate = iori["Certificate", name]["spec"]
                    self.assertEqual(certificate["secretName"], name)
                    self.assertEqual(certificate["uris"], [uri])
                    self.assertEqual(certificate["issuerRef"]["name"], f"bao-{role}")
                    issuer = iori["Issuer", f"bao-{role}"]["spec"]["vault"]
                    self.assertEqual(issuer["path"], f"pki-kaname-internal/sign/{role}")

    def test_gateway_certificates_and_kaname_login_trust(self):
        kaname = self.render("prt-kaname")
        self.assertNotIn(("Certificate", "tls-envoy-to-kaname-client"), kaname)
        self.assertNotIn(("Issuer", "bao-kaname-login-edge"), kaname)
        self.assertNotIn(("ServiceAccount", "bao-kaname-login-edge"), kaname)
        trust = kaname["ConfigMap", "bao-certificates-trust"]["data"]
        self.assertEqual(trust["kaname-login-edge.ca.crt"], public_pem("kaname-login-edge.ca.crt"))

        for profile in ("full", "iori-base"):
            iori = self.render(IORI_NAMESPACE, profile=profile)
            for role, authority, usage, dns, uri in (
                ("iori-gateway-server", "backend-servers", "server auth",
                 "iori-gateway.prt-iori.svc.cluster.local", None),
                ("iori-gateway-to-kaname-client", "kaname-internal", "client auth",
                 None, "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway"),
                ("iori-gateway-to-kaname-login-client", "kaname-login-edge", "client auth",
                 None, "spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"),
            ):
                with self.subTest(profile=profile, role=role):
                    name = f"tls-{role}"
                    certificate = iori["Certificate", name]
                    self.assertEqual(certificate["metadata"]["namespace"], IORI_NAMESPACE)
                    spec = certificate["spec"]
                    self.assertEqual(spec["secretName"], name)
                    self.assertEqual(spec["usages"], ["digital signature", usage])
                    self.assertEqual(spec.get("dnsNames", []), [dns] if dns else [])
                    self.assertEqual(spec.get("uris", []), [uri] if uri else [])
                    identity = f"bao-{role}"
                    self.assertEqual(spec["issuerRef"]["name"], identity)
                    issuer = iori["Issuer", identity]["spec"]["vault"]
                    self.assertEqual(issuer["path"], f"pki-{authority}/sign/{role}")
                    self.assertEqual(issuer["auth"]["kubernetes"]["role"], identity)

    def test_remote_controller_peers_have_separate_issuers_and_identities(self):
        docs = self.render(IORI_NAMESPACE)
        for name, authority in (("controller-plan-owner", "plan-owner-client"), ("controller-owner-control", "owner-control-client")):
            with self.subTest(name=name):
                identity = "bao-" + name
                entry = self.inventory[IORI_NAMESPACE]["certificates"][name]
                certificate = docs["Certificate", entry["certificateName"]]["spec"]
                self.assertEqual(certificate["secretName"], entry["certificateName"])
                self.assertEqual(certificate["issuerRef"], {"group": "cert-manager.io", "kind": "Issuer", "name": identity})
                self.assertEqual(certificate["usages"], ["digital signature", "client auth"])
                self.assertEqual(certificate["uris"], [f"spiffe://iori-kind.local/ns/prt-iori/sa/iori-{name}"])
                self.assertNotIn("dnsNames", certificate)
                issuer = docs["Issuer", identity]["spec"]["vault"]
                self.assertEqual(issuer["path"], f"pki-{authority}/sign/{name}")
                self.assertEqual(issuer["auth"]["kubernetes"]["role"], identity)

    def test_launch_publisher_gets_only_its_code_signing_identity(self):
        zot = self.render("prt-zot")
        self.assertEqual({name for kind, name in zot if kind == "Certificate"}, {"tls-zot-server"})
        self.assertNotIn(("Issuer", "bao-launch-publisher"), zot)
        docs = self.render("prt-oci-publish")
        cert = docs["Certificate", "tls-iori-launch-publisher-signer"]["spec"]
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
        names = ("tls-iori-application-publisher-signer", "tls-application-publisher-server")
        self.assertEqual({name for kind, name in docs if kind == "Certificate"},
                         {*names, "tls-iori-launch-publisher-signer"})
        for role, name, authority, usage, rotation in zip(roles, names,
                ("image-signing", "application-publisher-server"), ("code signing", "server auth"), ("Never", "Always")):
            certificate = docs["Certificate", name]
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
        signer = docs["Certificate", "tls-iori-application-publisher-signer"]["spec"]
        server = docs["Certificate", "tls-application-publisher-server"]["spec"]
        self.assertEqual(signer["commonName"], "iori-application-publisher-signer")
        self.assertTrue({"uris", "dnsNames"}.isdisjoint(signer))
        self.assertNotIn("commonName", server)
        self.assertEqual(server["dnsNames"], ["application-publisher.prt-oci-publish.svc.cluster.local"])
        self.assertEqual(server["uris"], ["spiffe://iori-kind.local/owners/application-publisher"])
        self.assertEqual(docs["Role", "bao-certificates-tokenrequest"]["rules"], [
            {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"],
             "resourceNames": [f"bao-{role}" for role in (*roles, "launch-publisher")]},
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
                {"key": "image-signing.ca.crt", "path": "launch-publisher.issuer.crt"},
            ],
        }})
        self.assertEqual(volumes["certificates"][1:], [{"secret": {
            "name": f"tls-{role}", "items": [{"key": "tls.crt", "path": f"{role}.crt"}],
        }} for role in ("application-publisher", "application-publisher-server", "launch-publisher")])
        self.assertEqual(volumes["publisher-api"][0],
                         {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}})
        self.assertNotIn(("ConfigMap", pin), self.render("prt-zot"))

    def test_application_publisher_client_uses_its_dedicated_mtls_issuer(self):
        docs = self.render(IORI_NAMESPACE)
        entry = self.inventory[IORI_NAMESPACE]["certificates"]["application-publisher-client"]
        client = docs["Certificate", entry["certificateName"]]
        self.assertEqual(client["metadata"]["namespace"], IORI_NAMESPACE)
        spec = client["spec"]
        self.assertEqual(spec["secretName"], entry["certificateName"])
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

    def test_staging_certificate_names_preserve_consumer_secret_names(self):
        objects = self.render_operator("iori-release-authority", "release-authority", "prt-iori-release",
                                       "helm/release-authority/values.yaml", "--set-string", "registryAddress=172.18.0.2")
        certs = {o["metadata"]["name"]: o["spec"] for o in objects if o["kind"] == "Certificate"}
        self.assertEqual(len(certs), 7)
        for role in ("staging", "artifacts", "build-client"):
            ca = certs[f"tls-iori-release-{role}-ca"]
            self.assertTrue(ca["isCA"])
            self.assertEqual(ca["secretName"], f"iori-{role}-ca")
        for name, (secret, usage) in {
            "tls-iori-release-zot-server": ("zot-tls", "server auth"),
            "tls-iori-build-to-zot-client": ("iori-build-client", "client auth"),
            "tls-iori-build-signer": ("iori-build-signing", "code signing"),
            "tls-iori-release-signer": ("iori-release-signing", "code signing"),
        }.items():
            self.assertEqual(certs[name]["secretName"], secret)
            self.assertEqual(set(certs[name]["usages"]), {"digital signature", usage})

    def test_operator_webhooks_use_only_their_namespaced_openbao_issuers(self):
        roles = {
            "prt-kyverno": {"kyverno-admission", "kyverno-cleanup"},
            "prt-cnpg": {"cnpg-webhook"},
            "prt-observability": {"victoria-webhook", "iori-observability-query-server"},
        }
        for ns, expected in roles.items():
            with self.subTest(namespace=ns):
                profile = self.render(ns)
                requests = self.inventory[ns]["certificates"]
                self.assertEqual(set(requests), expected)
                self.assertEqual({name for kind, name in profile if kind == "Issuer"},
                                 {"bao-" + role for role in requests})
                for role, request in requests.items():
                    issuer = profile["Issuer", "bao-" + role]["spec"]["vault"]
                    # The query service is a backend, independent of the operator webhook CA.
                    query = role == "iori-observability-query-server"
                    authority = "backend-servers" if query else role
                    self.assertEqual(request["authority"], authority)
                    self.assertEqual(issuer["path"], f"pki-{authority}/sign/{role}")
                    identity = issuer["auth"]["kubernetes"]
                    self.assertEqual(identity["serviceAccountRef"]["name"], "bao-" + role)
                    self.assertEqual(identity["role"], "bao-" + role)
                    leaf = profile["Certificate", request["certificateName"]]["spec"]
                    self.assertEqual(leaf["secretName"], "tls-" + role if query else request["secretName"])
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
            self.assertEqual(config["metadata"]["annotations"][inject], "prt-cnpg/tls-cnpg-webhook-server")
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

    def test_victoria_admission_matches_the_pinned_chart_with_a_named_server_certificate(self):
        ns = "prt-observability"
        name = "tls-victoria-operator-webhook-server"
        args = ("iori-victoria-operator", "victoria-metrics-operator-0.69.0.tgz", ns)
        docs = self.render_operator(*args, "victoria-operator.yaml")
        self.assertFalse(any(d["kind"] in ("Issuer", "ClusterIssuer", "Certificate") for d in docs))
        certs = self.render(ns)
        leaf = certs["Certificate", name]["spec"]
        self.assertEqual(leaf["privateKey"]["algorithm"], "RSA")
        self.assertEqual(leaf["privateKey"]["size"], 2048)
        self.assertEqual(leaf["secretName"], "iori-victoria-operator-validation")
        self.assertEqual(leaf["duration"], "24h")
        self.assertTrue(any(kind == "Job" for kind, _ in certs))

        # Reference the built-in webhook rules from this exact chart version.
        # Public placeholders keep the upstream helper from minting a key in the test.
        values = yaml.safe_load((CHART.parents[1] / "victoria-operator.yaml").read_text())
        for key in ("extraArgs", "extraVolumes", "extraVolumeMounts", "extraObjects"):
            del values[key]
        values["admissionWebhooks"] = {
            "enabled": True, "certManager": {
                "enabled": True, "issuer": leaf["issuerRef"], "cert": {"duration": "24h"},
            },
            "keepTLSSecret": False, "tls": dict.fromkeys(("caCert", "cert", "key"), "unused-with-cert-manager"),
        }
        with TemporaryDirectory() as directory:
            baseline = Path(directory) / "stock.yaml"
            baseline.write_text(yaml.safe_dump(values))
            stock = self.render_operator(*args, baseline)
        certificate, = [d for d in stock if d["kind"] == "Certificate"]
        for field in ("dnsNames", "duration", "issuerRef", "secretName"):
            self.assertEqual(certificate["spec"][field], leaf[field])
        stock.remove(certificate)
        webhook, = [d for d in stock if d["kind"] == "ValidatingWebhookConfiguration"]
        self.assertEqual(len(webhook["webhooks"]), 27)
        for key in ("cert-manager.io/inject-ca-from", "certmanager.k8s.io/inject-ca-from"):
            webhook["metadata"]["annotations"][key] = f"{ns}/{name}"
        def indexed(objects):
            result = {(obj["kind"], obj["metadata"]["name"]): obj for obj in objects}
            self.assertEqual(len(result), len(objects))
            return result
        self.assertEqual(indexed(docs), indexed(stock))


if __name__ == "__main__":
    unittest.main()
