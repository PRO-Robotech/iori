"""Offline Helm and pinned Envoy CRD checks for the bounded authentication edge."""

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import re
import shutil
import subprocess
import tarfile
from shlex import split
from tempfile import TemporaryDirectory
import unittest

from jsonschema import Draft202012Validator
import yaml


CHART = Path(__file__).resolve().parents[1]
MAILBOX_CHART = CHART.parent / "kaname-test-mailbox"
RELEASE = "kaname-auth-edge"
NAMESPACE = "prt-kaname"
HOST = "auth.kaname-helm.test"
CA_NAME = RELEASE + "-ca"
CA = "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n"
LOGIN_CERT = "tls-envoy-to-kaname-client"
LOGIN_SECRET = "tls-kaname-login-edge"
LOGIN_URI = "spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"
SERVER_CERT = "tls-kaname-server"
SERVICE_DNS_NAMES = ["kaname-internal.prt-kaname.svc.cluster.local", "kaname.prt-kaname.svc.cluster.local"]
MAILBOX_HOST = "kaname-mailbox.prt-kaname.svc.cluster.local"
PROTECTED = {
    ("GET", "/iam/v1/auth/csrf"),
    ("POST", "/iam/v1/auth/register"),
    ("POST", "/iam/v1/auth/login"),
    ("POST", "/iam/v1/auth/verify-email"),
    ("POST", "/iam/v1/auth/verify-email/confirm"),
    ("POST", "/iam/v1/auth/recovery"),
    ("POST", "/iam/v1/auth/recovery/complete"),
    ("POST", "/iam/v1/auth/logout"),
}
ISSUING = {
    ("GET", "/.well-known/oauth-authorization-server"),
    ("GET", "/iam/v1/authorize"),
    ("POST", "/iam/v1/token"),
}
CATALOG = {("GET", "/iam/v1/me"), ("GET", "/iam/v1/projects")}
STEP_UP = {
    ("GET", "/iam/v1/auth/second-factor"),
    ("POST", "/iam/v1/auth/second-factor/enroll"),
    ("POST", "/iam/v1/auth/second-factor/confirm"),
    ("POST", "/iam/v1/auth/step-up"),
}
IAM_OPERATION_PATH = r"^/operations/iop[0-9a-hjkmnp-tv-z]{17}$"
SERVICE_ACCOUNT_PATH = r"^/iam/v1/serviceAccounts/sva[0-9a-hjkmnp-tv-z]{17}$"
SERVICE_ACCOUNT_KEY_PATH = r"^/iam/v1/serviceAccounts/sva[0-9a-hjkmnp-tv-z]{17}/keys$"
REGISTRATION = {
    ("POST", "/iam/v1/childRegistrations:register"),
    ("POST", "/iam/v1/serviceAccounts"),
    ("GET", SERVICE_ACCOUNT_PATH),
    ("GET", SERVICE_ACCOUNT_KEY_PATH),
    ("POST", SERVICE_ACCOUNT_KEY_PATH),
}
MEMBERSHIP = {("POST", "/iam/v1/memberships"), ("GET", IAM_OPERATION_PATH)}
GRANT_REVOKE_PATH = r"^/iam/v1/accessBindings/acb[0-9a-hjkmnp-tv-z]{17}:revoke$"
GRANT_READ_PATH = r"^/iam/v1/accessBindings/acb[0-9a-hjkmnp-tv-z]{17}$"
PROJECT_GRANTS = {("POST", "/iam/v1/accessBindings"), ("POST", GRANT_REVOKE_PATH), ("GET", GRANT_READ_PATH)}


def timestamp(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def metadata(name):
    return {"name": name, "namespace": NAMESPACE, "uid": "fixture-" + name,
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": "bao-certificates",
                            "meta.helm.sh/release-namespace": NAMESPACE}}


def certificate(name, now, *, secret_name=None, **spec):
    secret_name = secret_name or name
    return {"metadata": {**metadata(name), "generation": 2},
            "spec": {"secretName": secret_name, "issuerRef": {"name": secret_name.replace("tls-", "bao-", 1),
                                                       "kind": "Issuer", "group": "cert-manager.io"}, **spec},
            "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
                       "notBefore": timestamp(now - timedelta(days=1)), "notAfter": timestamp(now + timedelta(days=1))}}


def trust_fixture():
    now = datetime.now(timezone.utc)
    return {
        "trust": {"immutable": True, "metadata": metadata("bao-certificates-trust"),
                  "data": {"kaname-server.ca.crt": CA, "root.crt": "unrelated fixture"}},
        "server": certificate(SERVER_CERT, now, dnsNames=SERVICE_DNS_NAMES, usages=["digital signature", "server auth"]),
        "login": certificate(LOGIN_CERT, now, secret_name=LOGIN_SECRET, uris=[LOGIN_URI], usages=["digital signature", "client auth"]),
    }


@contextmanager
def fixture_chart(fixture):
    with TemporaryDirectory() as temporary:
        chart = Path(temporary) / "chart"
        shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("tests"))
        helper = chart / "templates" / "_trust.tpl"
        source = helper.read_text()
        trust_lookup = 'lookup "v1" "ConfigMap" "prt-kaname" "bao-certificates-trust"'
        certificate_lookup = 'lookup "cert-manager.io/v1" "Certificate" "prt-kaname" $name'
        if source.count(trust_lookup) != 1 or source.count(certificate_lookup) != 1:
            raise RuntimeError("The chart must read the Helm-owned public trust and Certificate metadata")
        source = source.replace(trust_lookup, '(.Files.Get "fixture.json" | fromJson).trust')
        source = source.replace(certificate_lookup, '(get .certificates $name)')
        helper.write_text(source)
        edge = chart / "templates" / "edge.yaml"
        source = edge.read_text().replace('(dict "role"', '(dict "certificates" $certificates "role"')
        source = source.replace('{{- $serverCA :=', '''{{- $fixture := .Files.Get "fixture.json" | fromJson }}
{{- $certificates := dict "tls-kaname-server" $fixture.server "tls-envoy-to-kaname-client" $fixture.login }}
{{- $serverCA :=''')
        edge.write_text(source)
        (chart / "fixture.json").write_text(json.dumps(fixture))
        yield chart


def template(*args, chart=CHART, namespace=NAMESPACE, release=RELEASE):
    return subprocess.run(
        ["helm", "template", release, str(chart), "--namespace", namespace, *args],
        check=False,
        capture_output=True,
        text=True,
    )


def enabled(*args, namespace=NAMESPACE, release=RELEASE, fixture=None):
    with fixture_chart(trust_fixture() if fixture is None else fixture) as chart:
        return template("--set", "enabled=true", "--set-string", f"hostname={HOST}", *args,
                        chart=chart, namespace=namespace, release=release)


def validate_pinned_crds(resources):
    schemas = {}
    for archive, member in (
        ("envoy-crds-1.10.1.tgz", "envoy-crds/crds/envoy-gateway-crds-v1.10.1.yaml"),
        ("gateway-api-crds-1.6.1.tgz", "gateway-api-crds/crds/gateway-api-standard-v1.6.1.yaml"),
    ):
        with tarfile.open(CHART.parent / archive, "r:gz") as crds:
            for crd in yaml.safe_load_all(crds.extractfile(member)):
                if crd and crd["kind"] == "CustomResourceDefinition":
                    for version in crd["spec"]["versions"]:
                        key = (crd["spec"]["group"] + "/" + version["name"], crd["spec"]["names"]["kind"])
                        schemas[key] = version["schema"]["openAPIV3Schema"]
    for resource in resources:
        if resource["apiVersion"] == "v1":
            continue
        Draft202012Validator(schemas[(resource["apiVersion"], resource["kind"])]).validate(resource)


class AuthenticationEdgeRender(unittest.TestCase):
    def test_bao_trust_requires_the_exact_current_namespaced_certificates(self):
        changes = {
            "absent": lambda f: f.pop("login"),
            "stale": lambda f: f["login"]["status"]["conditions"][0].update(observedGeneration=1),
            "expired": lambda f: f["login"]["status"].update(notAfter="2020-01-01T00:00:00Z"),
            "different-secret": lambda f: f["login"]["spec"].update(secretName="foreign"),
            "different-issuer": lambda f: f["login"]["spec"]["issuerRef"].update(name="foreign"),
            "different-owner": lambda f: f["login"]["metadata"]["annotations"].update({"meta.helm.sh/release-name": "foreign"}),
            "different-namespace": lambda f: f["login"]["metadata"].update(namespace="foreign"),
            "foreign-identity": lambda f: f["login"]["spec"].update(uris=[LOGIN_URI, "spiffe://foreign.test/edge"]),
            "different-usage": lambda f: f["login"]["spec"].update(usages=["server auth"]),
            "public-service-san": lambda f: f["server"]["spec"].update(dnsNames=SERVICE_DNS_NAMES[:1]),
            "internal-service-san": lambda f: f["server"]["spec"].update(dnsNames=SERVICE_DNS_NAMES[1:]),
        }
        for fault, change in changes.items():
            with self.subTest(fault=fault):
                fixture = trust_fixture()
                change(fixture)
                result = enabled(fixture=fixture)
                self.assertNotEqual(result.returncode, 0)
                certificate_name = SERVER_CERT if fault.endswith("service-san") else LOGIN_CERT
                self.assertIn(f"Certificate prt-kaname/{certificate_name}", result.stderr)
                self.assertNotIn("ZmFrZQ==", result.stderr)

    def test_bao_trust_requires_an_immutable_public_configmap(self):
        changes = {
            "absent": lambda f: f.pop("trust"),
            "mutable": lambda f: f["trust"].update(immutable=False),
            "binary-data": lambda f: f["trust"].update(binaryData={"unrelated": "ZmFrZQ=="}),
            "different-owner": lambda f: f["trust"]["metadata"]["annotations"].update({"meta.helm.sh/release-name": "foreign"}),
            "different-release-namespace": lambda f: f["trust"]["metadata"]["annotations"].update({"meta.helm.sh/release-namespace": "foreign"}),
            "deleting": lambda f: f["trust"]["metadata"].update(deletionTimestamp="2020-01-01T00:00:00Z"),
            "missing-ca": lambda f: f["trust"]["data"].pop("kaname-server.ca.crt"),
            "invalid-ca": lambda f: f["trust"]["data"].update({"kaname-server.ca.crt": "ZmFrZQ=="}),
            "mixed-ca": lambda f: f["trust"]["data"].update({"kaname-server.ca.crt": CA + "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----"}),
        }
        for fault, change in changes.items():
            with self.subTest(fault=fault):
                fixture = trust_fixture()
                change(fixture)
                result = enabled(fixture=fixture)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("bao-certificates-trust", result.stderr)
                self.assertNotIn("ZmFrZQ==", result.stderr)

    def test_mailbox_uses_only_the_exact_ready_certificate(self):
        name = "tls-kaname-mailbox-server"
        with TemporaryDirectory() as temporary:
            chart = Path(temporary) / "chart"
            shutil.copytree(MAILBOX_CHART, chart, ignore=shutil.ignore_patterns("tests"))
            path = chart / "templates" / "mailbox.yaml"
            source = path.read_text()
            certificate_lookup = 'lookup "cert-manager.io/v1" "Certificate" "prt-kaname" $name'
            self.assertIn(certificate_lookup, source)
            self.assertNotIn('lookup "v1" "Secret"', source)
            path.write_text(source.replace(certificate_lookup, '(.Files.Get "fixture.json" | fromJson)'))
            now = datetime.now(timezone.utc)
            fixture = certificate(name, now, secret_name="tls-kaname-mailbox", dnsNames=[MAILBOX_HOST])

            def render(data):
                (chart / "fixture.json").write_text(json.dumps(data))
                return template("--set", "enabled=true", chart=chart, release="kaname-mailbox")

            result = render(fixture)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_mailbox_resources(list(yaml.safe_load_all(result.stdout)))
            for fault, change in {
                "absent": lambda c: c.clear(),
                "stale": lambda c: c["status"]["conditions"][0].update(observedGeneration=1),
                "expired": lambda c: c["status"].update(notAfter=timestamp(now - timedelta(seconds=1))),
                "different-secret": lambda c: c["spec"].update(secretName="foreign"),
                "different-issuer": lambda c: c["spec"]["issuerRef"].update(name="foreign"),
                "different-owner": lambda c: c["metadata"]["annotations"].update({"meta.helm.sh/release-name": "foreign"}),
                "different-dns": lambda c: c["spec"].update(dnsNames=["foreign.test"]),
            }.items():
                with self.subTest(fault=fault):
                    invalid = deepcopy(fixture)
                    change(invalid)
                    failed = render(invalid)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertIn("Mailbox TLS", failed.stderr)

    def assert_mailbox_resources(self, resources):
        indexed = {(r["kind"], r["metadata"]["name"]): r["spec"] for r in resources}
        self.assertEqual(set(indexed), {("Service", "kaname-mailbox"), ("Service", "kaname-mailbox-pods"),
                                        ("StatefulSet", "kaname-mailbox"), ("NetworkPolicy", "kaname-mailbox")})
        endpoints = indexed["Service", "kaname-mailbox"]
        self.assertEqual(endpoints["type"], "ClusterIP")
        self.assertEqual(endpoints["ports"], [
            {"name": "smtps", "protocol": "TCP", "port": 2465, "targetPort": "smtps"},
            {"name": "https", "protocol": "TCP", "port": 443, "targetPort": "https"},
        ])
        stateful = indexed["StatefulSet", "kaname-mailbox"]
        self.assertEqual(stateful["serviceName"], "kaname-mailbox-pods")
        self.assertEqual(indexed["Service", stateful["serviceName"]]["clusterIP"], "None")
        self.assertEqual(endpoints["selector"], stateful["selector"]["matchLabels"])
        pod = stateful["template"]["spec"]
        self.assertEqual({v["name"]: v["emptyDir"] for v in pod["volumes"] if "emptyDir" in v}, {
            "data": {"medium": "Memory", "sizeLimit": "64Mi"},
            "tmp": {"medium": "Memory", "sizeLimit": "8Mi"},
        })
        volume = next(v for v in pod["volumes"] if v["name"] == "tls")
        self.assertEqual(volume["secret"], {"secretName": "tls-kaname-mailbox", "defaultMode": 0o440, "items": [
            {"key": "tls.crt", "path": "tls.crt"}, {"key": "tls.key", "path": "tls.key"},
        ]})
        container, = pod["containers"]
        self.assertEqual(container["readinessProbe"]["httpGet"], {"path": "/readyz", "port": "https", "scheme": "HTTPS"})
        env = {entry["name"]: entry.get("value") for entry in container["env"]}
        self.assertEqual(env["MP_ALLOWED_HOSTS"], MAILBOX_HOST)
        self.assertEqual(env["MP_DEMO_MODE"], "true")
        self.assertEqual(env["MP_SMTP_REQUIRE_TLS"], "true")
        for mode in ("SMTP", "UI"):
            self.assertEqual(env[f"MP_{mode}_TLS_CERT"], "/etc/mailbox/tls/tls.crt")
            self.assertEqual(env[f"MP_{mode}_TLS_KEY"], "/etc/mailbox/tls/tls.key")
        self.assertFalse(any("AUTH" in name for name in env))
        policy = indexed["NetworkPolicy", "kaname-mailbox"]
        self.assertEqual(policy["podSelector"]["matchLabels"], endpoints["selector"])
        self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["ingress"], [
            {"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kaname"}},
                       "podSelector": {"matchLabels": {"app": "kaname"}}}],
             "ports": [{"protocol": "TCP", "port": 2465}]},
            {"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
                       "podSelector": {"matchLabels": {"app.kubernetes.io/name": "iori-admin",
                                                       "app.kubernetes.io/instance": "iori-admin",
                                                       "statefulset.kubernetes.io/pod-name": "iori-admin-0"}}}],
             "ports": [{"protocol": "TCP", "port": 8025}]},
        ])
        self.assertEqual(policy["egress"], [])

    def test_mailbox_rejects_old_secret_values_and_requires_certificate(self):
        command = ["helm", "template", "kaname-mailbox", str(MAILBOX_CHART), "-n", NAMESPACE]
        disabled = subprocess.run(command, check=False, capture_output=True, text=True)
        self.assertEqual(disabled.returncode, 0, disabled.stderr)
        self.assertEqual(disabled.stdout.strip(), "")
        for value in ("tls.privateKey=fixture-not-a-key", "kindMaterials=true", "portForwardUser=old-reader"):
            with self.subTest(value=value):
                result = subprocess.run([*command, "--set", "enabled=true", "--set", value],
                                        check=False, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(value.split("=")[0].split(".")[0], result.stderr)
                self.assertNotIn("fixture-not-a-key", result.stderr)
        missing_certificate = subprocess.run([*command, "--set", "enabled=true"],
                                             check=False, capture_output=True, text=True)
        self.assertNotEqual(missing_certificate.returncode, 0)
        self.assertIn("Mailbox TLS requires the bao-certificates Certificate", missing_certificate.stderr)

    def test_disabled_has_no_resources(self):
        result = template()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "")

    def test_browser_totp_uses_the_existing_second_factor_profiles(self):
        for profile in (None, "membership", "projectGrants"):
            with self.subTest(profile=profile):
                args = () if profile is None else (
                    "--set", f"{profile}.enabled=true", "--set-string",
                    f"{profile}.audience=https://{HOST}:9096,{profile}.requiredAcr=2",
                )
                result = enabled(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                resources = list(yaml.safe_load_all(result.stdout))
                form = next(r for r in resources if r["metadata"]["name"] == RELEASE + "-form")
                reply = form["spec"]["directResponse"]
                self.assertIn(f'data-second-factor="{str(profile is not None).lower()}"', reply["body"]["inline"])
                headers = {header["name"]: header["value"] for header in reply["header"]["set"]}
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertIn("form-action 'none'", headers["Content-Security-Policy"])
                self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
                route = next(r for r in resources if r["kind"] == "HTTPRoute")
                matches = {(match["method"], match["path"]["value"])
                           for rule in route["spec"]["rules"] for match in rule["matches"]}
                self.assertEqual(matches & STEP_UP, STEP_UP if profile is not None else set())

    def test_rejects_ambiguous_exposure(self):
        for args in (
            ("--set-string", "hostname=*.kaname-helm.test"),
            ("--set-string", "hostname=" + "a" * 64 + ".kaname-helm.test"),
            ("--set", "port=80"),
            ("--set-string", "loginClientTLSSecret=kaname-client-tls"),
            ("--set-string", "materials.loginClientTLS.certificate=certificate"),
            ("--set-string", "catalogReadsEnabled=true"),
        ):
            with self.subTest(args=args):
                self.assertNotEqual(enabled(*args).returncode, 0)
        self.assertNotEqual(enabled(namespace="elsewhere").returncode, 0)
        self.assertNotEqual(enabled(release="elsewhere").returncode, 0)

    def test_routes_keep_the_login_key_on_its_exact_backend(self):
        result = enabled()
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        self.assertEqual(len(resources), 6)
        self.assertTrue(all(resource["metadata"]["namespace"] == NAMESPACE for resource in resources))
        by_kind = {resource["kind"]: resource for resource in resources}
        self.assertNotIn("Gateway", by_kind)
        self.assertNotIn("EnvoyProxy", by_kind)
        route = by_kind["HTTPRoute"]["spec"]
        self.assertEqual(route["parentRefs"], [{"name": "public-gw", "namespace": "prt-envoy", "sectionName": "kaname-auth"}])
        self.assertEqual(route["hostnames"], [HOST])

        backends = {resource["metadata"]["name"]: resource["spec"] for resource in resources if resource["kind"] == "Backend"}
        login, issuer = backends[RELEASE + "-login"], backends[RELEASE + "-issuer"]
        self.assertEqual(login["kubernetesService"], {"name": "kaname-internal", "port": 9100})
        self.assertEqual(login["tls"]["clientCertificateRef"], {"group": "", "kind": "Secret", "name": LOGIN_SECRET})
        self.assertEqual(issuer["kubernetesService"], {"name": "kaname", "port": 9096})
        self.assertNotIn("clientCertificateRef", issuer["tls"])
        for backend in backends.values():
            self.assertEqual(backend["tls"]["caCertificateRefs"], [{"group": "", "kind": "ConfigMap", "name": CA_NAME}])
            self.assertEqual(backend["tls"]["sni"], backend["kubernetesService"]["name"] + ".prt-kaname.svc.cluster.local")

        for rule in by_kind["HTTPRoute"]["spec"]["rules"]:
            matches = {(m["method"], m["path"]["value"]) for m in rule["matches"]}
            self.assertTrue(all(m["path"]["type"] == "Exact" for m in rule["matches"]))
            if "backendRefs" not in rule:
                self.assertTrue(matches <= {("GET", p) for p in ("/login", "/registration", "/verification", "/kaname-auth.js")})
                continue
            self.assertEqual(len(rule["backendRefs"]), 1)
            ref = rule["backendRefs"][0]
            self.assertEqual(ref["kind"], "Backend")
            if ref["name"].endswith("-login"):
                self.assertEqual(matches, PROTECTED)
                header = rule["filters"][0]["requestHeaderModifier"]
                self.assertEqual(header["set"], [
                    {"name": "X-Forwarded-For", "value": "%DOWNSTREAM_DIRECT_REMOTE_ADDRESS_WITHOUT_PORT%"},
                ])
                self.assertIn("Authorization", header["remove"])
            else:
                self.assertEqual(matches, ISSUING)

        validate_pinned_crds(resources)

    def test_catalog_uses_public_rest_and_preserves_only_the_original_bearer(self):
        result = enabled("--set", "catalogReadsEnabled=true")
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        self.assertEqual(len(resources), 7)
        validate_pinned_crds(resources)
        catalog_name = RELEASE + "-catalog"
        catalog = next(r["spec"] for r in resources if r["metadata"]["name"] == catalog_name)
        self.assertEqual(catalog["kubernetesService"], {"name": "kaname", "port": 9098})
        self.assertEqual(catalog["tls"], {
            "sni": "kaname.prt-kaname.svc.cluster.local",
            "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": CA_NAME}],
        })
        routes = next(r["spec"]["rules"] for r in resources if r["kind"] == "HTTPRoute")
        catalog_rules = [r for r in routes if any(ref["name"] == catalog_name for ref in r.get("backendRefs", []))]
        self.assertEqual(len(catalog_rules), 1)
        rule, = catalog_rules
        self.assertEqual(len(rule["matches"]), len(CATALOG))
        self.assertEqual({(m["method"], m["path"]["value"]) for m in rule["matches"]}, CATALOG)
        self.assertTrue(all(m["path"]["type"] == "Exact" for m in rule["matches"]))
        self.assertEqual(rule["filters"], [
            {"type": "RequestHeaderModifier", "requestHeaderModifier": {
                "remove": ["Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Client-Cert",
                           "X-Kacho-Principal-Type", "X-Kacho-Principal-Id", "X-Kacho-Principal-Display-Name",
                           "X-Kacho-Token-Acr", "X-Kacho-Token-Session-Id"],
            }},
            {"type": "ResponseHeaderModifier", "responseHeaderModifier": {
                "set": [{"name": "Cache-Control", "value": "no-store"}],
            }},
        ])

    def test_membership_requires_explicit_native_audience_and_acr(self):
        for args in (
            (),
            ("--set-string", f"membership.audience=https://{HOST}:9096"),
            ("--set-string", f"membership.audience=https://{HOST},membership.requiredAcr=2"),
            ("--set-string", f"membership.audience=https://{HOST}:9096/,membership.requiredAcr=2"),
            ("--set-string", f"membership.audience=https://{HOST}:9096,membership.requiredAcr=1"),
            ("--set-string", f"membership.audience=https://{HOST}:9096", "--set", "membership.requiredAcr=2"),
        ):
            with self.subTest(args=args):
                result = enabled("--set", "membership.enabled=true", *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("requires the exact native REST audience and requiredAcr string 2", result.stderr)
        self.assertNotEqual(template("--set", "membership.enabled=true").returncode, 0)
        self.assertNotEqual(enabled("--set-string", "membership.enabled=true").returncode, 0)

    def test_membership_and_step_up_keep_the_native_lanes_separate(self):
        def rules_by_match(resources):
            rules = next(r["spec"]["rules"] for r in resources if r["kind"] == "HTTPRoute")
            by_match = {}
            for rule in rules:
                for match in rule["matches"]:
                    key = (match["method"], match["path"]["value"])
                    self.assertEqual(match["path"]["type"],
                                     "RegularExpression" if key == ("GET", IAM_OPERATION_PATH) else "Exact")
                    self.assertNotIn(key, by_match)
                    by_match[key] = (match, rule)
            return by_match

        baseline = enabled("--set", "catalogReadsEnabled=true")
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        old = rules_by_match(yaml.safe_load_all(baseline.stdout))
        for port, origin, catalog in ((9096, f"https://{HOST}:9096", True), (443, f"https://{HOST}", False)):
            with self.subTest(port=port, catalog=catalog):
                result = enabled(
                    "--set", f"port={port},catalogReadsEnabled={str(catalog).lower()},membership.enabled=true",
                    "--set-string", f"membership.audience={origin},membership.requiredAcr=2",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                resources = list(yaml.safe_load_all(result.stdout))
                validate_pinned_crds(resources)
                actual = rules_by_match(resources)
                baseline_matches = set(old) if catalog else set(old) - CATALOG
                self.assertNotIn(("GET", "/iam/v1/me/memberships"), actual)
                self.assertEqual(set(actual), baseline_matches | STEP_UP | MEMBERSHIP)
                backends = {r["metadata"]["name"]: r["spec"] for r in resources if r["kind"] == "Backend"}
                self.assertEqual(backends[RELEASE + "-login"]["kubernetesService"], {"name": "kaname-internal", "port": 9100})
                self.assertEqual(backends[RELEASE + "-login"]["tls"]["clientCertificateRef"]["name"], LOGIN_SECRET)
                self.assertEqual(backends[RELEASE + "-catalog"]["kubernetesService"], {"name": "kaname", "port": 9098})
                self.assertNotIn("clientCertificateRef", backends[RELEASE + "-catalog"]["tls"])

                no_store = {"type": "ResponseHeaderModifier", "responseHeaderModifier": {
                    "set": [{"name": "Cache-Control", "value": "no-store"}],
                }}
                _, base_login = old[("POST", "/iam/v1/auth/login")]
                _, base_catalog = old[("GET", "/iam/v1/me")]
                for key in baseline_matches:
                    old_match, previous = old[key]
                    match, rule = actual[key]
                    self.assertEqual(match, old_match)
                    self.assertEqual(rule.get("filters", []), previous.get("filters", []))
                    self.assertEqual(rule.get("backendRefs"), previous.get("backendRefs"))
                for method, path in STEP_UP:
                    match, rule = actual[(method, path)]
                    self.assertEqual(rule["backendRefs"], base_login["backendRefs"])
                    self.assertEqual(rule["filters"], [*base_login["filters"], no_store])
                    if method == "POST":
                        self.assertEqual(match["headers"], [{"type": "Exact", "name": "Origin", "value": origin}])
                    else:
                        self.assertNotIn("headers", match)
                for key in MEMBERSHIP:
                    match, rule = actual[key]
                    self.assertEqual(rule["backendRefs"], base_catalog["backendRefs"])
                    self.assertEqual(rule["filters"], base_catalog["filters"])
                    self.assertNotIn("headers", match)
                operation = actual[("GET", IAM_OPERATION_PATH)][0]["path"]["value"]
                self.assertIsNotNone(re.fullmatch(operation, "/operations/iop00000000000000001"))
                for path in ("/operations", "/operations/iop00000000000000001:cancel",
                             "/operations/iop00000000000000001/next", "/operations/ior00000000000000001"):
                    self.assertIsNone(re.fullmatch(operation, path))

    def test_project_grants_require_the_native_audience_and_acr(self):
        audience = f"https://{HOST}:9096"
        for flags in ((), ("--set-string", f"projectGrants.audience={audience}"),
                      ("--set-string", f"projectGrants.audience={audience}/,projectGrants.requiredAcr=2"),
                      ("--set-string", f"projectGrants.audience={audience},projectGrants.requiredAcr=1"),
                      ("--set", f"projectGrants.audience={audience},projectGrants.requiredAcr=2")):
            with self.subTest(flags=flags):
                result = enabled("--set", "projectGrants.enabled=true", *flags)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("projectGrants requires the exact native REST audience and requiredAcr string 2", result.stderr)
        self.assertNotEqual(template("--set", "projectGrants.enabled=true").returncode, 0)
        self.assertNotEqual(enabled("--set-string", "projectGrants.enabled=true").returncode, 0)

    def test_child_registration_only_opens_the_native_registration_lifecycle(self):
        self.assertNotEqual(template("--set", "childRegistrationEnabled=true").returncode, 0)
        self.assertNotEqual(enabled("--set-string", "childRegistrationEnabled=true").returncode, 0)
        result = enabled("--set", "childRegistrationEnabled=true")
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        validate_pinned_crds(resources)
        route = next(r["spec"] for r in resources if r["kind"] == "HTTPRoute")
        catalog_name = RELEASE + "-catalog"
        rule, = [r for r in route["rules"] if any(ref["name"] == catalog_name for ref in r.get("backendRefs", []))]
        self.assertEqual(rule["backendRefs"], [{"group": "gateway.envoyproxy.io", "kind": "Backend", "name": catalog_name}])
        backend = next(r["spec"] for r in resources if r["metadata"]["name"] == catalog_name)
        self.assertEqual(backend, {"type": "KubernetesService", "kubernetesService": {"name": "kaname", "port": 9098},
                                   "tls": {"sni": "kaname.prt-kaname.svc.cluster.local",
                                           "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": CA_NAME}]}})
        self.assertCountEqual([(m["method"], m["path"]["value"]) for m in rule["matches"]],
                              REGISTRATION | {("GET", IAM_OPERATION_PATH)})
        regex_paths = (SERVICE_ACCOUNT_PATH, SERVICE_ACCOUNT_KEY_PATH, IAM_OPERATION_PATH)
        for match in rule["matches"]:
            path = match["path"]
            self.assertEqual(path["type"], "RegularExpression" if path["value"] in regex_paths else "Exact")
            if path["value"] == IAM_OPERATION_PATH:
                self.assertNotIn("headers", match)
                continue
            headers = {h["name"]: (h["type"], h["value"]) for h in match["headers"]}
            if match["method"] == "POST":
                self.assertEqual(headers.pop("Content-Type"), ("Exact", "application/json"))
            self.assertEqual(set(headers), {"Authorization"})
            match_type, bearer = headers["Authorization"]
            self.assertEqual(match_type, "RegularExpression")
            self.assertIsNotNone(re.fullmatch(bearer, "Bearer a.b.c"))
            self.assertIsNone(re.fullmatch(bearer, "Basic a.b.c"))
        removed = rule["filters"][0]["requestHeaderModifier"]["remove"]
        self.assertIn("Cookie", removed)
        self.assertIn("X-Kacho-Principal-Id", removed)
        self.assertNotIn("Authorization", removed)
        self.assertEqual(rule["filters"][1], {"type": "ResponseHeaderModifier", "responseHeaderModifier": {
            "set": [{"name": "Cache-Control", "value": "no-store"}],
        }})

        def allows(method, path):
            for match in rule["matches"]:
                if match["method"] != method:
                    continue
                rule_path = match["path"]
                if rule_path["type"] == "Exact" and path == rule_path["value"]:
                    return True
                if rule_path["type"] == "RegularExpression" and re.fullmatch(rule_path["value"], path):
                    return True
            return False

        collection = "/iam/v1/serviceAccounts"
        service_account = f"{collection}/sva0123456789abcdefg"
        key = service_account + "/keys"
        operation = "/operations/iop0123456789abcdefg"
        for method, path in (("POST", collection), ("GET", service_account), ("POST", key),
                             ("GET", key), ("GET", operation)):
            self.assertTrue(allows(method, path), (method, path))
        for method, path in (("GET", collection), ("GET", key + "/"), ("PATCH", service_account),
                             ("GET", collection + "/sva-invalid/keys"), ("GET", key + "/soc00000000000000001"),
                             ("DELETE", key + "/soc00000000000000001"), ("POST", operation),
                             ("POST", service_account), ("POST", key + "/"), ("GET", operation + ":cancel")):
            self.assertFalse(allows(method, path), (method, path))
        for invalid_id in ("sva0123456789abcdefi", "sva0123456789abcdefU", "soc0123456789abcdefg",
                           "sva0123456789abcdef", "sva0123456789abcdefgh"):
            self.assertFalse(allows("GET", f"{collection}/{invalid_id}"), invalid_id)
            self.assertFalse(allows("POST", f"{collection}/{invalid_id}/keys"), invalid_id)
        for invalid_operation in ("iop0123456789abcdefl", "IOP0123456789abcdefg", "sva0123456789abcdefg",
                                  "iop0123456789abcdef", "iop0123456789abcdefgh"):
            self.assertFalse(allows("GET", f"/operations/{invalid_operation}"), invalid_operation)

    def test_child_registration_preserves_existing_routes_with_step_up(self):
        audience = f"https://{HOST}:9096"
        args = ("--set", "membership.enabled=true,projectGrants.enabled=true",
                "--set-string", f"membership.audience={audience},membership.requiredAcr=2,"
                                f"projectGrants.audience={audience},projectGrants.requiredAcr=2")
        baseline = enabled(*args)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        result = enabled(*args, "--set", "childRegistrationEnabled=true")
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        validate_pinned_crds(resources)
        route = next(r["spec"] for r in resources if r["kind"] == "HTTPRoute")
        for rule in route["rules"]:
            rule["matches"] = [m for m in rule["matches"] if (m["method"], m["path"]["value"]) not in REGISTRATION]
        self.assertEqual(resources, list(yaml.safe_load_all(baseline.stdout)))

    def test_project_grants_open_only_the_native_grant_lifecycle(self):
        for port, origin, membership in ((9096, f"https://{HOST}:9096", False), (443, f"https://{HOST}", True)):
            with self.subTest(port=port, membership=membership):
                args = ["--set", f"port={port},projectGrants.enabled=true",
                        "--set-string", f"projectGrants.audience={origin},projectGrants.requiredAcr=2"]
                if membership:
                    args += ["--set", "membership.enabled=true", "--set-string", f"membership.audience={origin},membership.requiredAcr=2"]
                result = enabled(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                resources = list(yaml.safe_load_all(result.stdout))
                validate_pinned_crds(resources)
                rules = next(r["spec"]["rules"] for r in resources if r["kind"] == "HTTPRoute")
                matches = [(m["method"], m["path"]["value"]) for r in rules for m in r["matches"]]
                allowed = PROTECTED | ISSUING | CATALOG | STEP_UP | PROJECT_GRANTS | {("GET", IAM_OPERATION_PATH)}
                allowed |= {("GET", p) for p in ("/login", "/registration", "/verification", "/kaname-auth.js")}
                self.assertCountEqual(matches, allowed | (MEMBERSHIP if membership else set()))
                for rule in rules:
                    for match in rule["matches"]:
                        path = match["path"]
                        regex_paths = (IAM_OPERATION_PATH, GRANT_REVOKE_PATH, GRANT_READ_PATH)
                        self.assertEqual(path["type"], "RegularExpression" if path["value"] in regex_paths else "Exact")
                grant, = [r for r in rules if r.get("name") == "project-grants"]
                catalog, = [r for r in rules if any(m["path"]["value"] == "/iam/v1/me" for m in r["matches"])]
                self.assertEqual(grant["backendRefs"], catalog["backendRefs"])
                self.assertEqual(grant["filters"], catalog["filters"])
                self.assertEqual(grant["backendRefs"], [{"group": "gateway.envoyproxy.io", "kind": "Backend", "name": RELEASE + "-catalog"}])
                backend = next(r["spec"] for r in resources if r["metadata"]["name"] == RELEASE + "-catalog")
                self.assertEqual(backend, {"type": "KubernetesService", "kubernetesService": {"name": "kaname", "port": 9098},
                                           "tls": {"sni": "kaname.prt-kaname.svc.cluster.local",
                                                   "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": CA_NAME}]}})
                for match in grant["matches"]:
                    headers = {h["name"]: (h["type"], h["value"]) for h in match["headers"]}
                    expected = {"Origin", "Authorization"}
                    if match["method"] == "POST":
                        expected.add("Content-Type")
                        self.assertEqual(headers["Content-Type"], ("Exact", "application/json"))
                    self.assertEqual(set(headers), expected)
                    self.assertEqual(headers["Origin"], ("Exact", origin))
                    self.assertEqual(headers["Authorization"][0], "RegularExpression")
                    bearer = headers["Authorization"][1]
                    self.assertIsNotNone(re.fullmatch(bearer, "Bearer abc.def_1.gh-i"))
                    for invalid in ("", "Basic abc", "Bearer abc,Bearer def", "Bearer abc def"):
                        self.assertIsNone(re.fullmatch(bearer, invalid))
                self.assertIsNotNone(re.fullmatch(GRANT_REVOKE_PATH, "/iam/v1/accessBindings/acb00000000000000001:revoke"))
                self.assertIsNotNone(re.fullmatch(GRANT_READ_PATH, "/iam/v1/accessBindings/acb00000000000000001"))
                self.assertIsNone(re.fullmatch(GRANT_READ_PATH, "/iam/v1/accessBindings"))
                self.assertIsNone(re.fullmatch(GRANT_READ_PATH, "/iam/v1/accessBindings/acb00000000000000001/operations"))
                for suffix in ("", ":revoke/", ":delete", ":revokeNext"):
                    self.assertIsNone(re.fullmatch(GRANT_REVOKE_PATH, "/iam/v1/accessBindings/acb00000000000000001" + suffix))
                policy, = [r for r in resources if r["kind"] == "BackendTrafficPolicy"]
                self.assertEqual(policy["spec"], {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": RELEASE,
                                    "sectionName": "project-grants"}],
                    "requestBuffer": {"mode": "BufferAndLimit", "limit": "8Ki"},
                })

    def test_removed_values_cannot_be_stored_in_the_release(self):
        for value in ("kindMaterials=true", "kanameServerCAConfigMap=other", "loginClientTLSSecret=other",
                      "materials.loginClientTLS.privateKey=fixture", "materials.kanameServerCA=fixture",
                      "password=fixture"):
            with self.subTest(value=value):
                result = template("--set-string", value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("accepts only hostname, port and route profile settings", result.stderr)
                self.assertNotIn(value, result.stderr)

    def test_unsupported_profile_values_are_always_rejected(self):
        for profile in ("membership", "projectGrants"):
            for state in ("true", "false"):
                with self.subTest(profile=profile, enabled=state):
                    result = template("--set", f"enabled={state}", "--set-string", f"{profile}.password=fixture-not-a-password")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"{profile} accepts only enabled, audience and requiredAcr", result.stderr)
                    self.assertNotIn("fixture-not-a-password", result.stderr)

    def test_documented_kind_install_enables_all_admin_routes(self):
        readme = (CHART / "README.md").read_text()
        command = next(script for script in readme.split("```") if script.startswith("sh\nhelm install kaname-auth-edge"))
        args = split(command.removeprefix("sh\n").replace("\\\n", " "))
        self.assertEqual(args[:7], ["helm", "install", RELEASE, "./deploy/kind-mvp/prerequisites/helm/kaname-auth-edge",
                                    "--namespace", NAMESPACE, "--create-namespace"])
        self.assertEqual(args[7], "--wait")
        with fixture_chart(trust_fixture()) as chart:
            result = template(*args[8:], chart=chart)
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        validate_pinned_crds(resources)
        self.assertNotIn("Secret", {r["kind"] for r in resources})
        ca, = (r for r in resources if r["kind"] == "ConfigMap")
        self.assertEqual(ca["metadata"], {"namespace": NAMESPACE, "name": CA_NAME})
        self.assertIs(ca["immutable"], True)
        self.assertEqual(ca["data"], {"ca.crt": CA})
        route = next(r for r in resources if r["kind"] == "HTTPRoute")
        self.assertEqual(route["spec"]["hostnames"], ["kaname.prt-kaname.svc.cluster.local"])
        matches = {(match["method"], match["path"]["value"])
                   for rule in route["spec"]["rules"] for match in rule["matches"]}
        self.assertEqual(matches, PROTECTED | ISSUING | CATALOG | STEP_UP | MEMBERSHIP | PROJECT_GRANTS | REGISTRATION |
                         {("GET", path) for path in ("/login", "/registration", "/verification", "/kaname-auth.js")})

    def test_live_lookups_never_fetch_a_secret(self):
        source = "\n".join(path.read_text() for path in (CHART / "templates").iterdir())
        self.assertNotIn('lookup "v1" "Secret"', source)
        self.assertNotIn("kind: Secret\nmetadata:", source)
        result = template("--set", "enabled=true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("immutable ConfigMap prt-kaname/bao-certificates-trust", result.stderr)


if __name__ == "__main__":
    if not unittest.main(verbosity=2, exit=False).result.wasSuccessful():
        raise SystemExit(1)
    subprocess.run(["node", "--test", str(CHART / "tests" / "browser.cjs")], check=True)
