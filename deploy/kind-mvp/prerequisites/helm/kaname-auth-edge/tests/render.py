"""Offline Helm and pinned Envoy CRD checks for the bounded authentication edge."""

from copy import deepcopy
from pathlib import Path
import re
import subprocess
import tarfile
import unittest

from jsonschema import Draft202012Validator
import yaml


CHART = Path(__file__).resolve().parents[1]
IORI_CHART = CHART.parents[3] / "iori"
RELEASE = "kaname-auth-edge"
NAMESPACE = "prt-kaname"
HOST = "auth.kaname-helm.test"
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
MEMBERSHIP = {("POST", "/iam/v1/memberships"), ("GET", "/iam/v1/me/memberships"),
              ("GET", IAM_OPERATION_PATH)}
GRANT_REVOKE_PATH = r"^/iam/v1/accessBindings/acb[0-9a-hjkmnp-tv-z]{17}:revoke$"
PROJECT_GRANTS = {("POST", "/iam/v1/accessBindings"), ("POST", GRANT_REVOKE_PATH)}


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
        "--set-string", "publicTLSSecret=edge-public,kanameServerCAConfigMap=kaname-ca,loginClientTLSSecret=edge-login",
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
    def test_disabled_has_no_resources(self):
        result = template()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "")

    def test_rejects_ambiguous_exposure(self):
        for args in (
            ("--set-string", "hostname=*.kaname-helm.test"),
            ("--set-string", "hostname=" + "a" * 64 + ".kaname-helm.test"),
            ("--set", "port=80"),
            ("--set-string", "loginClientTLSSecret=edge-public"),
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
        self.assertEqual(len(resources), 7)
        self.assertTrue(all(resource["metadata"]["namespace"] == NAMESPACE for resource in resources))
        by_kind = {resource["kind"]: resource for resource in resources}
        gateway = by_kind["Gateway"]["spec"]
        self.assertEqual(gateway["listeners"][0]["hostname"], HOST)
        self.assertEqual(gateway["listeners"][0]["protocol"], "HTTPS")
        self.assertEqual(gateway["listeners"][0]["allowedRoutes"]["namespaces"]["from"], "Same")
        self.assertTrue(by_kind["EnvoyProxy"]["spec"]["telemetry"]["accessLog"]["disable"])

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
        self.assertEqual(len(resources), 8)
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
                        self.assertEqual(path["type"], "RegularExpression" if path["value"] in (IAM_OPERATION_PATH, GRANT_REVOKE_PATH) else "Exact")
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
                    self.assertEqual(set(headers), {"Origin", "Content-Type", "Authorization"})
                    self.assertEqual(headers["Origin"], ("Exact", origin))
                    self.assertEqual(headers["Content-Type"], ("Exact", "application/json"))
                    self.assertEqual(headers["Authorization"][0], "RegularExpression")
                    bearer = headers["Authorization"][1]
                    self.assertIsNotNone(re.fullmatch(bearer, "Bearer abc.def_1.gh-i"))
                    for invalid in ("", "Basic abc", "Bearer abc,Bearer def", "Bearer abc def"):
                        self.assertIsNone(re.fullmatch(bearer, invalid))
                self.assertIsNotNone(re.fullmatch(GRANT_REVOKE_PATH, "/iam/v1/accessBindings/acb00000000000000001:revoke"))
                for suffix in ("", ":revoke/", ":delete", ":revokeNext"):
                    self.assertIsNone(re.fullmatch(GRANT_REVOKE_PATH, "/iam/v1/accessBindings/acb00000000000000001" + suffix))
                policy, = [r for r in resources if r["kind"] == "BackendTrafficPolicy"]
                self.assertEqual(policy["spec"], {
                    "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": RELEASE,
                                    "sectionName": "project-grants"}],
                    "requestBuffer": {"mode": "BufferAndLimit", "limit": "8Ki"},
                })

    def test_catalog_login_portal_can_coexist_with_vault_login_portal(self):
        issuer = "https://kaname.prt-kaname.svc.cluster.local:9096"
        gateway = "iori-kaname-login-edge"
        peers = {
            "ingress": {"namespace": "prt-envoy", "podLabels": {
                "gateway.envoyproxy.io/owning-gateway-name": gateway,
                "gateway.envoyproxy.io/owning-gateway-namespace": "prt-iori",
            }},
        }
        for lane, port in (("oauth", 9096), ("introspection", 9097), ("iam", 9091)):
            peers[lane] = {"namespace": NAMESPACE, "podLabels": {"app.kubernetes.io/name": "kaname"}, "port": port}
        materials = {
            f: {"secretName": "iori-kaname-portal-transport", "key": f}
            for f in ("tls.crt", "tls.key", "oauth-ca.pem", "inspection.crt", "inspection.key", "inspection-ca.pem")
        }
        materials["oauth-client-secret"] = {"secretName": "iori-kaname-portal-oauth", "key": "oauth-client-secret"}
        values = {
            "postgresql": {"enabled": False}, "walAdmission": {"enabled": False},
            "portal": {
                "enabled": True, "loginOnly": True, "loginOnlyPurpose": "kaname-catalog",
                "image": "registry.example.test/iori/portal@sha256:" + "a" * 64,
                "sourceRevision": "a" * 40,
                "origin": "https://iori-kaname-portal.prt-iori.svc.cluster.local:8445",
                "apiOrigin": "https://iori-api.prt-iori.svc.cluster.local",
                "kaname": {
                    "origin": issuer, "issuer": issuer, "audience": issuer, "clientId": "oic-catalog",
                    "introspectionUrl": "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect",
                    "iamAddress": "kaname-internal.prt-kaname.svc.cluster.local:9091",
                },
                "materialFiles": materials,
                "peers": peers,
            },
            "portalEdge": {"enabled": True, "tlsSecret": "iori-kaname-portal-edge-tls",
                           "backendCAConfigMap": "iori-kaname-portal-ca"},
        }
        command = ["helm", "template", "iori-kaname-portal", str(IORI_CHART), "-n", "prt-iori", "-f", "-"]
        result = subprocess.run(command, input=yaml.safe_dump(values), capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = [r for r in yaml.safe_load_all(result.stdout) if r]
        service = "iori-kaname-portal"
        self.assertIn(("Deployment", service), {(r["kind"], r["metadata"]["name"]) for r in resources})
        self.assertIn(("Gateway", gateway), {(r["kind"], r["metadata"]["name"]) for r in resources})
        route = next(r["spec"] for r in resources if r["kind"] == "HTTPRoute")
        self.assertEqual(route["rules"][0]["matches"], [{"path": {"type": "PathPrefix", "value": "/cli/v1"}}])
        self.assertEqual(route["rules"][0]["backendRefs"][0]["name"], service)
        vault = deepcopy(values)
        del vault["portal"]["loginOnlyPurpose"]
        vault["portal"]["origin"] = "https://iori-vault-portal.prt-iori.svc.cluster.local:8444"
        vault["portal"]["kaname"]["audience"] = "https://openbao.prt-openbao.svc.cluster.local:8200"
        vault["portal"]["peers"]["ingress"]["podLabels"]["gateway.envoyproxy.io/owning-gateway-name"] = "iori-vault-login-edge"
        result = subprocess.run(command, input=yaml.safe_dump(vault), capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        vault_names = {(r["kind"], r["metadata"]["name"]) for r in yaml.safe_load_all(result.stdout) if r}
        self.assertIn(("Deployment", "iori-vault-portal"), vault_names)
        self.assertIn(("Gateway", "iori-vault-login-edge"), vault_names)
        self.assertFalse(vault_names & {(r["kind"], r["metadata"]["name"]) for r in resources})
        for rejected, error in (
            ("portal.kaname.audience=https://openbao.prt-openbao.svc.cluster.local:8200", "native REST audience"),
            ("portal.loginOnly=false", "loginOnlyPurpose requires loginOnly"),
        ):
            with self.subTest(setting=rejected):
                result = subprocess.run(command + ["--set", rejected], input=yaml.safe_dump(values),
                                        capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_materials_can_be_owned_by_the_same_helm_install(self):
        result = enabled(
            "--set-string", "materials.publicTLS.certificate=edge-cert,materials.publicTLS.privateKey=edge-key",
            "--set-string", "materials.loginClientTLS.certificate=login-cert,materials.loginClientTLS.privateKey=login-key",
            "--set-string", "materials.kanameServerCA=server-ca",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        materials = {resource["metadata"]["name"]: resource for resource in resources
                     if resource["kind"] in ("Secret", "ConfigMap")}
        self.assertEqual(set(materials), {"edge-public", "edge-login", "kaname-ca"})
        self.assertEqual(materials["edge-public"]["data"], {"tls.crt": "ZWRnZS1jZXJ0", "tls.key": "ZWRnZS1rZXk="})
        self.assertEqual(materials["edge-login"]["data"], {"tls.crt": "bG9naW4tY2VydA==", "tls.key": "bG9naW4ta2V5"})
        self.assertEqual(materials["kaname-ca"]["data"], {"ca.crt": "server-ca"})


if __name__ == "__main__":
    if not unittest.main(verbosity=2, exit=False).result.wasSuccessful():
        raise SystemExit(1)
    subprocess.run(["node", "--test", str(CHART / "tests" / "browser.cjs")], check=True)
