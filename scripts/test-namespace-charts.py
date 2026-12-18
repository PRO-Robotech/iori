# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Check the distributable archives against an isolated, read-only Helm discovery fixture."""

import base64
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

import yaml

import release_namespace_charts as charts

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "deploy/iori/tests"))
import proxy as fixture
import bao_install as applications
import accept_openbao_kind as acceptance

PLAN = {item.domain: item for item in charts.installations(SOURCE)}
VENDOR = SOURCE / charts.VENDOR
IMAGE = fixture.IMAGE
REGISTRY = "172.18.0.1:30555"


def pem(authority):
    data = base64.b64encode(authority.encode()).decode()
    return f"-----BEGIN CERTIFICATE-----\n{data}\n-----END CERTIFICATE-----\n"


def publication(namespace, release, name, data):
    return {
        "kind": "ConfigMap", "apiVersion": "v1", "immutable": True, "data": data,
        "metadata": {
            "name": name, "namespace": namespace, "uid": fixture.UID, "resourceVersion": "123",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace},
        },
    }


def service(namespace, name, vip, port, port_name, target):
    return {
        "apiVersion": "v1", "kind": "Service", "metadata": {"namespace": namespace, "name": name},
        "spec": {"type": "ClusterIP", "clusterIP": vip,
                 "ports": [{"name": port_name, "protocol": "TCP", "port": port, "targetPort": target}]},
    }


class NamespaceChartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.ProxyRenderTests.setUpClass.__func__(cls)
        cls.inventory = yaml.safe_load((VENDOR / "bao-certificates/files/inventory.yaml").read_text())

    def setUp(self):
        self.server.requests = []
        docs = self.server.documents = fixture.kube_documents()
        docs.pop(fixture.ZOT_CA_PATH)
        docs["/version"] = {"major": "1", "minor": "37", "gitVersion": "v1.37.0"}
        for group, resources in {
            "apps/v1": [("daemonsets", "DaemonSet", True)],
            "admissionregistration.k8s.io/v1": [
                ("mutatingwebhookconfigurations", "MutatingWebhookConfiguration", False),
                ("validatingwebhookconfigurations", "ValidatingWebhookConfiguration", False)],
            "gateway.networking.k8s.io/v1": [("gatewayclasses", "GatewayClass", False)],
            "postgresql.cnpg.io/v1": [("databases", "Database", True), ("databaseroles", "DatabaseRole", True)],
            "gateway.envoyproxy.io/v1alpha1": [
                ("backends", "Backend", True), ("backendtrafficpolicies", "BackendTrafficPolicy", True),
                ("httproutefilters", "HTTPRouteFilter", True)],
            "batch/v1": [("jobs", "Job", True)],
            "apiextensions.k8s.io/v1": [("customresourcedefinitions", "CustomResourceDefinition", False)],
            "operator.victoriametrics.com/v1": [("vlsingles", "VLSingle", True)],
            "operator.victoriametrics.com/v1beta1": [("vmsingles", "VMSingle", True)],
        }.items():
            path = "/apis/" + group
            if path in docs:
                docs[path]["resources"].extend(fixture.discovery(group, resources)["resources"])
                continue
            name, version = group.split("/")
            api = {"groupVersion": group, "version": version}
            groups = docs["/apis"]["groups"]
            existing = next((g for g in groups if g["name"] == name), None)
            if existing is None:
                groups.append({"name": name, "versions": [api], "preferredVersion": api})
            else:
                existing["versions"].append(api)
            docs[path] = fixture.discovery(group, resources)
        issuers = {c["authority"] for p in self.inventory.values() for c in p["certificates"].values()}
        keys = {"root.crt", "operator-client.ca.crt"} | {s + ".ca.crt" for s in issuers}
        keys |= {s + ".anchor.crt" for s in issuers if s.endswith("-postgres")}
        prefix = "/api/v1/namespaces/prt-openbao/configmaps/"
        self.pki = docs[prefix + "openbao-pki"] = publication(
            "prt-openbao", "openbao", "openbao-pki", {k: pem(k) for k in keys})
        docs[prefix + "openbao-ca"] = publication(
            "prt-openbao", "openbao", "openbao-ca", {"ca.crt": pem("openbao-server.ca.crt")})
        docs["/api/v1/namespaces/default/services/kubernetes"] = service(
            "default", "kubernetes", "10.96.0.1", 443, "https", 6443)
        group = {"groupVersion": "discovery.k8s.io/v1", "version": "v1"}
        docs["/apis"]["groups"].append({"name": "discovery.k8s.io", "versions": [group], "preferredVersion": group})
        docs["/apis/discovery.k8s.io/v1"] = fixture.discovery("discovery.k8s.io/v1", [("endpointslices", "EndpointSlice", True)])
        slices = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices"
        endpoint = docs[slices + "/kubernetes"] = {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": "kubernetes", "namespace": "default", "labels": {"kubernetes.io/service-name": "kubernetes"}},
            "ports": [{"name": "https", "protocol": "TCP", "port": 6443}],
            "endpoints": [{"addresses": ["172.19.0.2"], "conditions": {"ready": True}}],
        }
        docs[slices] = {"kind": "EndpointSliceList", "apiVersion": "discovery.k8s.io/v1", "items": [endpoint]}

    def render(self, domain, *, error=None, values=None, release=None, flags=()):
        item = PLAN[domain]
        path = Path(self.work.name) / item.archive
        path.write_bytes(charts.package(SOURCE, item))
        args = ["helm", "template", release or item.release, str(path), "--namespace", item.namespace,
                "--kubeconfig", str(self.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
                "--kube-version", "1.37.0"]
        if domain == "envoy":
            args.append("--no-hooks")
        if domain != "cert-manager" and "adapterImage" not in (values or {}):
            args.extend(["--set-string", f"adapterImage={IMAGE}"])
        if values:
            inputs = Path(self.work.name) / "overrides.json"
            inputs.write_text(json.dumps(values))
            args.extend(["--values", str(inputs)])
        result = subprocess.run([*args, *flags], text=True, capture_output=True, timeout=30)
        self.assertFalse([p for p in self.server.requests if "secrets" in p.split("/")])
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse("%!" in result.stdout, f"Go template formatting error in {item.archive}")
        resources = {}
        for doc in yaml.load_all(result.stdout, Loader=yaml.CSafeLoader):
            if not doc:
                continue
            meta = doc["metadata"]
            self.assertEqual(meta.get("namespace", item.namespace), item.namespace, doc["kind"])
            self.assertNotEqual(doc["kind"], "Secret", meta["name"])
            annotations = meta.get("annotations") or {}
            self.assertEqual(annotations.get("meta.helm.sh/release-name", item.release), item.release)
            key = doc["kind"], meta["name"]
            self.assertNotIn(key, resources)
            resources[key] = doc
        if domain in ("cnpg", "zot", "envoy", "observability", "kyverno", "oci-publish"):
            expected = self.inventory[item.namespace]["certificates"]
            self.assertEqual({name for kind, name in resources if kind == "Certificate"},
                             {c["certificateName"] for c in expected.values()})
            self.assertIn(("Job", "bao-certificates-verify"), resources)
            self.assertNotIn("helm.sh/hook", resources["Job", "bao-certificates-verify"]["metadata"].get("annotations", {}))
        jobs = {(name, doc["spec"].get("completions", 1)) for (kind, name), doc in resources.items()
                if kind == "Job" and "helm.sh/hook" not in doc["metadata"].get("annotations", {})}
        expected_jobs = {(name, count) for ns, name, owner_ns, owner, count in acceptance.INSTALL_JOBS
                         if ns == owner_ns == item.namespace and owner == item.release}
        self.assertEqual(jobs, expected_jobs, domain)
        return resources

    def test_ten_releases_use_only_the_pinned_archives(self):
        self.assertEqual(len(PLAN), 10)
        self.assertEqual({item.namespace: (item.release,) for item in PLAN.values()}, acceptance.RELEASES)
        self.assertEqual(len(acceptance.INSTALL_JOBS), len(set(acceptance.INSTALL_JOBS)))
        for domain, item in PLAN.items():
            with self.subTest(domain=domain):
                meta = yaml.safe_load((SOURCE / charts.PLATFORM / domain / "Chart.yaml").read_bytes())
                self.assertEqual(meta["name"], item.chart)
                self.assertEqual(meta["version"], charts.CHART_VERSION)
                self.assertEqual(meta.get("dependencies", []), [
                    {"name": "kaname", "version": "0.1.0", "repository": ""}
                ] if domain == "kaname" else [
                    {"name": archive.rsplit("-", 1)[0], "version": archive.rsplit("-", 1)[1][:-4], "repository": ""}
                    for archive in item.dependencies])
                for name, pin in item.dependencies.items():
                    self.assertEqual(sha256((VENDOR / name).read_bytes()).hexdigest(), pin)

    def test_reproducible_package_and_unmodified_vendor_bytes(self):
        item = PLAN["cnpg"]
        data = charts.package(SOURCE, item)
        self.assertEqual(data, charts.package(SOURCE, item))
        name, = item.dependencies
        with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
            self.assertEqual(archive.extractfile(f"{item.chart}/charts/{name}").read(), (VENDOR / name).read_bytes())
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            charts.package(SOURCE, replace(item, dependencies={name: "0" * 64}))

    def test_kaname_keeps_exact_patched_dependency_and_three_manifests(self):
        item = PLAN["kaname"]
        name, = item.dependencies
        files = charts.members(SOURCE, item)
        prefix = "kaname-installation/"
        with tarfile.open(VENDOR / name, mode="r:gz") as archive:
            expected = {f.name.removeprefix(prefix): archive.extractfile(f).read()
                        for f in archive if f.name.startswith(prefix + "charts/kaname/")}
            self.assertEqual(files["files/kaname/PROVENANCE"], archive.extractfile(prefix + "PROVENANCE").read())
        self.assertEqual({k: v for k, v in files.items() if k.startswith("charts/")}, expected)
        self.assertEqual(yaml.safe_load(expected["charts/kaname/Chart.yaml"])["version"], "0.1.0")
        old = yaml.safe_load((VENDOR / "kind-identity/kaname-publication.yaml").read_bytes())
        self.assertEqual(files["files/authority/iori-controller.iam.yaml"],
                         old["publication"]["manifests"]["iori-controller.iam.yaml"].encode())
        for key in old["kaname"]["moduleManifests"]["configMaps"][0]["keys"]:
            self.assertEqual(files["files/authority/" + key], (SOURCE / "deploy/kaname" / key).read_bytes())
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            charts.package(SOURCE, replace(item, dependencies={name: "0" * 64}))

    def test_kaname(self):
        docs = self.render("kaname", values={"kaname": {"image": IMAGE}})
        self.assertIn(("Deployment", "kaname"), docs)
        self.assertIn(("Cluster", "kaname-postgres"), docs)
        self.assertIn(("Job", "bao-agent-keys"), docs)
        self.assertIn(("ConfigMap", "kaname-authority-delivery"), docs)

    def iori_inputs(self):
        docs = self.server.documents
        installed = applications.BaoInstallTests()
        installed.server = self.server
        kaname = self.render("kaname", values={"kaname": {"image": applications.KANAME_IMAGE},
                                               "adapterImage": applications.IMAGES["adapter"]})
        installed.kaname_deployment = kaname["Deployment", "kaname"]
        installed.install_public_identity()
        installed.install_kaname()
        kaname_prefix = "/api/v1/namespaces/prt-kaname/configmaps/"
        for name in ("iori-kind-identity", "iori-kind-identity-config", "kaname-server-public"):
            docs[kaname_prefix + name]["metadata"]["annotations"]["meta.helm.sh/release-name"] = "kaname"
        identity = docs[kaname_prefix + "iori-kind-identity"]["data"]
        identity["signer.kid"] = "b" * 43
        docs[kaname_prefix + "kaname-publication-owner"]["data"] = kaname["ConfigMap", "kaname-publication-owner"]["data"]
        bootstrap = "3" * 64
        installed.public_map("prt-kaname", "bao-certificates-public", "kaname", {"bootstrap-public.sha256": bootstrap})
        receipt = docs[kaname_prefix + "kaname-publication-receipt"]
        annotations = kaname["ConfigMap", "kaname-publication-receipt"]["metadata"]["annotations"]
        receipt["metadata"]["annotations"].update(annotations)
        values = (annotations["kaname.cloud/publication-profile"], annotations["kaname.cloud/publication-delivery-fingerprint"],
                  bootstrap, identity["initial-federation.sha256"])
        receipt["data"]["deliveryFingerprint"] = "sha256:" + sha256("\n".join(values).encode()).hexdigest()
        installed.public_map("prt-zot", "zot-ca", "zot", {"ca.crt": applications.OPENBAO_CA})
        installed.public_map("prt-zot", "iori-launch-publisher", "zot", applications.carrier_record())
        installed.public_map("prt-oci-publish", "application-publisher-public", "application-publisher",
                             {"publisher-public.pem": applications.APPLICATION_SIGNER})
        jwt, annotations = fixture.projection_jwt_inputs(applications.INSTALLATION)
        jwt["openbao-pki.uid"] = self.pki["metadata"]["uid"]
        self.pki["data"]["kaname-server.ca.crt"] = jwt["kaname-ca.crt"]
        installed.public_map("prt-openbao", "openbao-iori-jwt-bootstrap", "openbao", jwt, annotations)
        self.assertFalse([path for path in docs if "/namespaces/prt-iori/" in path])
        self.server.requests = []
        return {"adapterImage": applications.IMAGES["adapter"],
                "kindApplication": {"sourceRevision": fixture.REVISION, "images": applications.IMAGES,
                                    "kanameImage": applications.KANAME_IMAGE}}

    def test_kind_control_plane_resolves_service_names_before_search_suffixes(self):
        docs = self.render("iori", values=self.iori_inputs())
        for name in ("iori-api", "iori-controller", "iori-acl-controller", "iori-proxy"):
            with self.subTest(deployment=name):
                pod = docs["Deployment", name]["spec"]["template"]["spec"]
                self.assertEqual(pod.get("dnsPolicy", "ClusterFirst"), "ClusterFirst")
                self.assertEqual(pod.get("dnsConfig"), {"options": [
                    {"name": "ndots", "value": "4"},
                    {"name": "timeout", "value": "1"},
                    {"name": "attempts", "value": "2"},
                    {"name": "use-vc"},
                ]})

    def test_iori(self):
        docs = self.render("iori", values=self.iori_inputs())
        self.assertEqual([name for kind, name in docs if kind == "Cluster"], ["iori-postgres"])
        self.assertEqual([name for kind, name in docs if kind == "WALAdmission"], ["iori-mvp"])
        cluster = docs["Cluster", "iori-postgres"]["spec"]
        self.assertEqual(cluster["instances"], 2)
        expected_refs = [
            ("iori-db-order-bootstrap", "application.sql"),
            ("iori-wal-observation-sql", "observation.sql"),
            ("iori-wal-genesis-sql", "genesis.sql"),
            ("iori-vault-route-ledger-init", "attempts.sql"),
            ("iori-vault-projection-ledger-init", "journal.sql"),
            ("iori-workload-fence-init", "contract.sql"),
            ("iori-workload-plan-init", "contract.sql"),
            ("iori-workload-readback-init", "contract.sql"),
        ]
        self.assertEqual(cluster["bootstrap"]["initdb"]["postInitApplicationSQLRefs"], {
            "configMapRefs": [{"name": name, "key": key} for name, key in expected_refs],
        })
        for name, key in expected_refs:
            with self.subTest(bootstrap=name):
                cm = docs.get(("ConfigMap", name))
                self.assertIsNotNone(cm, f"CNPG bootstrap cannot mount {name}/{key}")
                self.assertIs(cm["immutable"], True)
                self.assertTrue(cm["data"][key].strip())
                self.assertNotIn("helm.sh/hook", cm["metadata"].get("annotations", {}))
        self.assertEqual(cluster["postgresql"]["synchronous"], {
            "method": "first", "number": 1, "dataDurability": "required", "maxStandbyNamesFromCluster": 1})
        self.assertEqual(docs["WALAdmission", "iori-mvp"]["spec"], {
            "version": 1, "installationId": "iori-mvp", "profile": "kind-single-node",
            "generation": "0", "active": False})
        self.assertEqual(docs["NetworkPolicy", "iori-postgres-clients"]["spec"]["ingress"], [])
        api = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual([init["name"] for init in api["initContainers"]],
                         ["openbao-agent", "wait-database-clients", "iori-migrate"])
        self.assertEqual(api["initContainers"][-1]["args"][0], "migrate")
        self.assertEqual(api["initContainers"][-1]["image"], api["containers"][0]["image"])
        self.assertFalse(any("migrat" in name for kind, name in docs if kind == "Job"))
        self.assertIn(("Job", "bao-agent-keys"), docs)
        for name in ("iori-api", "iori-controller", "iori-proxy"):
            pod = docs["Deployment", name]["spec"]["template"]["spec"]
            pins, = [v["configMap"] for v in pod["volumes"] if v["name"] == "iori-public-pins"]
            self.assertEqual(pins["name"], "iori-certificates-public")
            self.assertFalse(pins["optional"])
            self.assertEqual(len(pins["items"]), 8)
            self.assertTrue(all(i["key"] == i["path"] for i in pins["items"]))
            self.assertIn({"name": "iori-public-pins", "mountPath": "/var/run/iori/public-pins", "readOnly": True},
                          pod["containers"][0]["volumeMounts"])

    def test_openbao(self):
        docs = self.server.documents
        for name in ("openbao-ca", "openbao-pki"):
            del docs["/api/v1/namespaces/prt-openbao/configmaps/" + name]
        docs["/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"] = {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"namespace": "prt-cert-manager", "name": "cert-manager", "uid": fixture.UID}}
        docs = self.render("openbao", values={"openbao": {"ioriAdapterImage": IMAGE},
                                             "runtime": {"image": IMAGE, "controllerImage": IMAGE}})
        self.assertIn(("StatefulSet", "openbao"), docs)
        for name in ("openbao-ca", "openbao-pki", "openbao-iori-jwt-bootstrap"):
            self.assertFalse(docs["ConfigMap", name].get("data"))
        self.assertIn(("Deployment", "openbao-platform-controller"), docs)
        self.assertIn(("Job", "openbao-authorization-controller"), docs)
        policies = {name: acceptance.managed_https_issuer_admission_digest(obj["spec"])
                    for (kind, name), obj in docs.items()
                    if kind == "ValidatingAdmissionPolicy" and name.startswith("managed-https-issuer-")}
        self.assertEqual(policies, acceptance.MANAGED_HTTPS_ISSUER_POLICY_DIGESTS)
        for name in policies:
            self.assertEqual(docs["ValidatingAdmissionPolicyBinding", name]["spec"],
                             {"policyName": name, "validationActions": ["Deny"]})

    def test_cert_manager(self):
        docs = self.render("cert-manager")
        self.assertIn(("Deployment", "cert-manager"), docs)
        self.assertIn(("Deployment", "cert-manager-cainjector"), docs)

    def test_cnpg(self):
        docs = self.render("cnpg")
        self.assertIn(("Deployment", "cnpg"), docs)
        self.assertIn(("Certificate", "tls-cnpg-webhook-server"), docs)

    def test_public_trust_rejects_foreign_owner_and_issuer(self):
        annotations = self.pki["metadata"]["annotations"]
        annotations["meta.helm.sh/release-name"] = "openbao-materials"
        self.render("cnpg", error="owned by Helm release openbao")
        annotations["meta.helm.sh/release-name"] = "openbao"
        self.pki["data"]["openbao-server.ca.crt"] = pem("wrong")
        self.render("cnpg", error="OpenBao service trust must match")
        self.render("cert-manager", release="second", error="install cert-manager in prt-cert-manager")

    def test_observability(self):
        docs = self.render("observability")
        self.assertIn(("Deployment", "iori-victoria-operator"), docs)
        for kind in ("VMSingle", "VLSingle"):
            self.assertEqual(sum(1 for resource, _ in docs if resource == kind), 1)

    def test_envoy(self):
        docs = self.render("envoy", values={"gateway-helm": {"global": {"images": {"envoyGateway": {"image": IMAGE}}}}})
        self.assertIn(("GatewayClass", "envoy"), docs)
        self.assertIn(("Gateway", "public-gw"), docs)
        self.assertEqual(docs["Job", "bao-agent-keys"]["spec"]["completions"], 2)
        self.assertIn(("Deployment", "envoy-gateway"), docs)
        self.assertFalse([n for k, n in docs if "certgen" in n])

    def test_kyverno(self):
        self.server.documents["/api/v1/namespaces/prt-zot/configmaps/bao-certificates-trust"] = publication(
            "prt-zot", "zot", "bao-certificates-trust", {"zot-server.ca.crt": pem("zot-server.ca.crt")})
        item = PLAN["kyverno"]
        helper = SOURCE / charts.PLATFORM / item.domain / "registry-helper.yaml"
        image = f"kyverno.admissionController.extraInitContainers[0].image={IMAGE}"
        docs = self.render(item.domain, flags=["-f", str(helper), "--set-string", image])
        self.render(item.domain, error="Kyverno requires the pinned Iori registry helper", flags=["--set-string", image])
        self.assertIn(("Job", "bao-kyverno-profile"), docs)
        self.assertEqual(sum(1 for kind, _ in docs if kind == "Deployment"), 4)

    def test_zot(self):
        carrier = REGISTRY + "/iori/iori-launch-init@sha256:" + "c" * 64
        docs = self.render("zot", values={
            "source": {"ip": REGISTRY.split(":")[0], "image": carrier, "caPEM": pem("registry")},
            "toolingImage": IMAGE, "zot": {"ioriAdapterImage": IMAGE, "ioriCarrierImage": carrier}})
        self.assertIn(("Service", "zot"), docs)
        self.assertIn(("Job", "iori-launch-publisher"), docs)
        self.assertIn(("DaemonSet", "iori-kind-zot-trust"), docs)
        self.assertIn(("ConfigMap", "zot-ca"), docs)

    def test_application_publisher(self):
        docs = self.server.documents
        docs["/api/v1/namespaces/prt-zot/services/zot"] = service("prt-zot", "zot", "10.96.0.50", 5000, "zot", "zot")
        docs["/api/v1/namespaces/prt-kaname/configmaps/iori-kind-identity-config"] = publication(
            "prt-kaname", "kaname", "iori-kind-identity-config", {"config.json": json.dumps({
                "version": 1, "apiServiceIp": "10.96.0.1", "apiEndpointIp": "172.19.0.2", "apiEndpointPort": 6443})})
        docs = self.render("oci-publish", values={"toolingImage": IMAGE, "source": {"registry": REGISTRY, "caPEM": pem("registry")}})
        self.assertIn(("Deployment", "application-publisher"), docs)


if __name__ == "__main__":
    unittest.main()
