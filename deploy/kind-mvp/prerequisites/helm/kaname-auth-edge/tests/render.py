"""Offline Helm and pinned Envoy CRD checks for the bounded authentication edge."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest

from jsonschema import Draft202012Validator
import yaml


CHART = Path(__file__).resolve().parents[1]
MAILBOX_CHART = CHART.parent / "kaname-test-mailbox"
RELEASE = "kaname-auth-edge"
NAMESPACE = "prt-kaname"
HOST = "auth.kaname-helm.test"
MAILBOX_HOST = "kaname-mailbox.prt-kaname.svc.cluster.local"
PROTECTED = {
    ("GET", "/iam/v1/auth/csrf"),
    ("POST", "/iam/v1/auth/register"),
    ("POST", "/iam/v1/auth/login"),
    ("POST", "/iam/v1/auth/verify-email"),
    ("POST", "/iam/v1/auth/verify-email/confirm"),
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
    ("POST", SERVICE_ACCOUNT_KEY_PATH),
}
MEMBERSHIP = {("POST", "/iam/v1/memberships"), ("GET", "/iam/v1/me/memberships"),
              ("GET", IAM_OPERATION_PATH)}
GRANT_REVOKE_PATH = r"^/iam/v1/accessBindings/acb[0-9a-hjkmnp-tv-z]{17}:revoke$"
GRANT_READ_PATH = r"^/iam/v1/accessBindings/acb[0-9a-hjkmnp-tv-z]{17}$"
PROJECT_GRANTS = {("POST", "/iam/v1/accessBindings"), ("POST", GRANT_REVOKE_PATH), ("GET", GRANT_READ_PATH)}


def template(*args, namespace=NAMESPACE):
    return subprocess.run(
        ["helm", "template", RELEASE, str(CHART), "--namespace", namespace, *args],
        check=False,
        capture_output=True,
        text=True,
    )


def enabled(*args, namespace=NAMESPACE):
    return template(
        "--set", "enabled=true",
        "--set-string", f"hostname={HOST}",
        "--set-string", "kanameServerCAConfigMap=kaname-ca,loginClientTLSSecret=edge-login",
        *args,
        namespace=namespace,
    )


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
        Draft202012Validator(schemas[(resource["apiVersion"], resource["kind"])]).validate(resource)


class AuthenticationEdgeRender(unittest.TestCase):
    def test_kind_cert_manager_uses_only_the_exact_ready_tls_secrets(self):
        for chart, template_path, names in (
            (CHART, "materials.yaml", {"iori-kind-kaname-server": "iori-kind-kaname-server-ca",
                                        "iori-kind-kaname-gateway-login": "iori-kind-kaname-login-edge-ca"}),
            (MAILBOX_CHART, "mailbox.yaml", {"tls-kaname-mailbox": "bao-kaname-mailbox"}),
        ):
            with self.subTest(chart=chart.name), TemporaryDirectory() as temporary:
                is_mailbox = chart == MAILBOX_CHART
                fixture_chart = Path(temporary) / "chart"
                shutil.copytree(chart, fixture_chart, ignore=shutil.ignore_patterns("tests"))
                path = fixture_chart / "templates" / template_path
                source = path.read_text()
                certificate_lookup = 'lookup "cert-manager.io/v1" "Certificate" "prt-kaname" $name'
                secret_lookup = 'lookup "v1" "Secret" "prt-kaname" $name'
                if is_mailbox:
                    self.assertNotIn(secret_lookup, source)
                    replacements = ((certificate_lookup, 'get ((.Files.Get "fixture.json" | fromJson).certificates) $name'),)
                else:
                    replacements = ((certificate_lookup, 'get .fixture.certificates $name'),
                                    (secret_lookup, 'get .fixture.secrets $name'),
                                    ('(dict "name"', '(dict "fixture" $.Values.certificateFixture "name"'))
                for lookup, replacement in replacements:
                    self.assertIn(lookup, source)
                    source = source.replace(lookup, replacement)
                path.write_text(source)
                fixture = {"certificates": {}, "secrets": {}}
                now = datetime.now(timezone.utc)
                timestamp = lambda value: value.strftime("%Y-%m-%dT%H:%M:%SZ")
                for name, issuer in names.items():
                    fixture["certificates"][name] = {
                        "metadata": {"name": name, "namespace": NAMESPACE, "uid": "fixture-certificate-uid", "generation": 2},
                        "spec": {"secretName": name, "issuerRef": {"name": issuer, "kind": "Issuer", "group": "cert-manager.io"}},
                        "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
                                   "notBefore": timestamp(now - timedelta(days=1)), "notAfter": timestamp(now + timedelta(days=1))},
                    }
                    if is_mailbox:
                        metadata = fixture["certificates"][name]["metadata"]
                        metadata["labels"] = {"app.kubernetes.io/managed-by": "Helm"}
                        metadata["annotations"] = {"meta.helm.sh/release-name": "bao-certificates",
                                                   "meta.helm.sh/release-namespace": NAMESPACE}
                        fixture["certificates"][name]["spec"]["dnsNames"] = [MAILBOX_HOST]
                        continue
                    fixture["secrets"][name] = {
                        "metadata": {"name": name, "namespace": NAMESPACE, "uid": "fixture-secret-uid",
                                     "annotations": {"cert-manager.io/certificate-name": name, "cert-manager.io/issuer-name": issuer,
                                                     "cert-manager.io/issuer-kind": "Issuer", "cert-manager.io/issuer-group": "cert-manager.io"}},
                        "type": "kubernetes.io/tls", "data": {"tls.crt": "ZmFrZQ==", "tls.key": "ZmFrZQ==", "ca.crt": "ZmFrZQ=="},
                    }
                release = "kaname-mailbox" if is_mailbox else RELEASE
                args = ["helm", "template", release, str(fixture_chart), "-n", NAMESPACE, "--set", "enabled=true"]
                values = Path(temporary) / "fixture.json"

                def render(data):
                    if is_mailbox:
                        (fixture_chart / "fixture.json").write_text(json.dumps(data))
                        return subprocess.run(args, check=False, capture_output=True, text=True)
                    values.write_text(json.dumps({"certificateFixture": data}))
                    return subprocess.run([*args, "--set", "kindMaterials=true", "-f", str(values)],
                                          check=False, capture_output=True, text=True)

                ok = render(fixture)
                self.assertEqual(ok.returncode, 0, ok.stderr)
                resources = list(yaml.safe_load_all(ok.stdout))
                if is_mailbox:
                    self.assert_mailbox_resources(resources)
                else:
                    backends = {resource["metadata"]["name"]: resource["spec"] for resource in resources if resource["kind"] == "Backend"}
                    for backend in backends.values():
                        self.assertEqual(backend["tls"]["caCertificateRefs"],
                                         [{"group": "", "kind": "Secret", "name": "iori-kind-kaname-server"}])
                    self.assertEqual(backends[RELEASE + "-login"]["tls"]["clientCertificateRef"],
                                     {"group": "", "kind": "Secret", "name": "iori-kind-kaname-gateway-login"})
                    self.assertFalse(any(resource["kind"] in {"Secret", "ConfigMap"} for resource in resources))
                    validate_pinned_crds(resources)
                name = next(iter(names))
                faults = ("absent", "stale", "expired", "different-secret", "different-issuer")
                faults += ("different-owner", "different-dns") if is_mailbox else ("foreign-secret", "no-ca", "immutable")
                for fault in faults:
                    with self.subTest(fault=fault):
                        invalid = deepcopy(fixture)
                        certificate = invalid["certificates"][name]
                        if fault == "absent":
                            del invalid["certificates"][name]
                        elif fault == "stale":
                            certificate["status"]["conditions"][0]["observedGeneration"] = 1
                        elif fault == "expired":
                            certificate["status"]["notAfter"] = timestamp(now - timedelta(seconds=1))
                        elif fault == "different-secret":
                            certificate["spec"]["secretName"] = "foreign"
                        elif fault == "different-issuer":
                            certificate["spec"]["issuerRef"]["name"] = "foreign"
                        elif fault == "different-owner":
                            certificate["metadata"]["annotations"]["meta.helm.sh/release-name"] = "foreign"
                        elif fault == "different-dns":
                            certificate["spec"]["dnsNames"] = ["foreign.test"]
                        elif fault == "foreign-secret":
                            invalid["secrets"][name]["metadata"]["annotations"]["cert-manager.io/certificate-name"] = "foreign"
                        elif fault == "no-ca":
                            del invalid["secrets"][name]["data"]["ca.crt"]
                        else:
                            invalid["secrets"][name]["immutable"] = True
                        failed = render(invalid)
                        self.assertNotEqual(failed.returncode, 0)
                        self.assertIn("Mailbox TLS" if is_mailbox else "Kind TLS", failed.stderr)
                        self.assertNotIn("ZmFrZQ==", failed.stderr)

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

    def test_routes_keep_the_login_key_on_its_exact_backend(self):
        result = enabled()
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        self.assertEqual(len(resources), 5)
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
        self.assertEqual(login["tls"]["clientCertificateRef"], {"group": "", "kind": "Secret", "name": "edge-login"})
        self.assertEqual(issuer["kubernetesService"], {"name": "kaname", "port": 9096})
        self.assertNotIn("clientCertificateRef", issuer["tls"])
        for backend in backends.values():
            self.assertEqual(backend["tls"]["caCertificateRefs"], [{"group": "", "kind": "ConfigMap", "name": "kaname-ca"}])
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
        self.assertEqual(len(resources), 6)
        validate_pinned_crds(resources)
        catalog_name = RELEASE + "-catalog"
        catalog = next(r["spec"] for r in resources if r["metadata"]["name"] == catalog_name)
        self.assertEqual(catalog["kubernetesService"], {"name": "kaname", "port": 9098})
        self.assertEqual(catalog["tls"], {
            "sni": "kaname.prt-kaname.svc.cluster.local",
            "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "kaname-ca"}],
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
            ("--set-string", f"membership.audience=https://{HOST}:9096,membership.requiredAcr=2,membership.extra=x"),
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
                self.assertEqual(set(actual), baseline_matches | STEP_UP | MEMBERSHIP)
                backends = {r["metadata"]["name"]: r["spec"] for r in resources if r["kind"] == "Backend"}
                self.assertEqual(backends[RELEASE + "-login"]["kubernetesService"], {"name": "kaname-internal", "port": 9100})
                self.assertEqual(backends[RELEASE + "-login"]["tls"]["clientCertificateRef"]["name"], "edge-login")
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
                                           "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "kaname-ca"}]}})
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
        for method, path in (("POST", collection), ("GET", service_account), ("POST", key), ("GET", operation)):
            self.assertTrue(allows(method, path), (method, path))
        for method, path in (("GET", collection), ("GET", key), ("PATCH", service_account),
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
                                                   "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "kaname-ca"}]}})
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

    def test_materials_can_be_owned_by_the_same_helm_install(self):
        result = enabled(
            "--set-string", "materials.loginClientTLS.certificate=login-cert,materials.loginClientTLS.privateKey=login-key",
            "--set-string", "materials.kanameServerCA=server-ca",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        materials = {resource["metadata"]["name"]: resource for resource in resources
                     if resource["kind"] in ("Secret", "ConfigMap")}
        self.assertEqual(set(materials), {"edge-login", "kaname-ca"})
        self.assertEqual(materials["edge-login"]["data"], {"tls.crt": "bG9naW4tY2VydA==", "tls.key": "bG9naW4ta2V5"})
        self.assertEqual(materials["kaname-ca"]["data"], {"ca.crt": "server-ca"})


if __name__ == "__main__":
    if not unittest.main(verbosity=2, exit=False).result.wasSuccessful():
        raise SystemExit(1)
    subprocess.run(["node", "--test", str(CHART / "tests" / "browser.cjs")], check=True)
