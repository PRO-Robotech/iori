#!/usr/bin/env python3
"""Render standalone TLS lanes and the restricted OpenBao OAuth reader."""

from copy import deepcopy
import json
import unittest

from cold_install_values import install_api_runtime_fixture, install_openbao_ca
import proxy as fixture


PORTALS = {
    "iori-portal": ("https://portal.fixture.test", "https://api.fixture.test"),
    "iori-vault-portal": ("https://vault.fixture.test", "https://openbao.fixture.test"),
    "iori-kaname-portal": ("https://catalog.fixture.test", "https://kaname.fixture.test"),
}
ISSUER = "https://kaname.fixture.test"
API = "https://api.fixture.test"
CERTIFICATES = "/apis/cert-manager.io/v1/namespaces/prt-iori/certificates/"
CONFIGMAPS = "/api/v1/namespaces/prt-iori/configmaps/"


class StandalonePortalTests(fixture.ProxyRenderTests):
    def portal(self, name, release, *, revoke=True, pinned=False):
        install_openbao_ca(self)
        origin, audience = PORTALS[name]
        portal = {
            "enabled": True,
            "image": "registry.fixture.test/iori-portal@sha256:" + "b" * 64,
            "sourceRevision": fixture.REVISION,
            "origin": origin,
            "apiOrigin": API,
            "allowedAcrs": ["2", "3"],
            "kaname": {
                "origin": ISSUER, "issuer": ISSUER, "audience": audience,
                "introspectionUrl": "https://kaname-internal.fixture.test/internal/tokens/introspect",
                "iamAddress": "kaname-internal.fixture.test:9091",
            },
            "oauthReceipt": f"{name}-receipt",
            "peers": {
                "ingress": {"namespace": "prt-envoy", "podLabels": {"app": "gateway"}},
                "oauth": {"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9098},
                "introspection": {"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9097},
                "iam": {"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": 9091},
            },
        }
        files = ["oauth-ca.pem", "inspection-ca.pem"]
        tls = ["https", "inspection"]
        if revoke:
            files.append("revocation-ca.pem")
            tls.append("revocation")
            portal["kaname"]["sessionRevocationAddress"] = "kaname-revocation.fixture.test:9094"
            portal["peers"]["revocation"] = {"namespace": "prt-kaname", "podLabels": {"app": "kaname-revocation"}, "port": 9094}
        if name == "iori-portal":
            files.append("api-ca.pem")
            portal["peers"]["api"] = {"namespace": "prt-iori", "podLabels": {"app": "iori-api"}, "port": 8443}
        else:
            portal["loginOnly"] = True
            portal["loginOnlyPurpose"] = "vault" if name == "iori-vault-portal" else "kaname-catalog"
        if pinned:
            files.append("signing.pem")
            portal["kaname"]["keys"] = [{"id": "pinned-key", "algorithm": "ES256", "file": "signing.pem"}]
        portal["publicFiles"] = {file: {"configMap": "portal-public-trust", "key": file} for file in files}
        portal["certificates"] = {lane: f"{name}-{lane}" for lane in tls}
        for lane, certificate in portal["certificates"].items():
            spec = {
                "secretName": f"tls-{certificate}",
                "issuerRef": {"group": "cert-manager.io", "kind": "Issuer", "name": f"bao-{lane}"},
                "privateKey": {"rotationPolicy": "Always"},
                "usages": ["digital signature", "server auth" if lane == "https" else "client auth"],
            }
            self.add_installed_resource("Certificate", {
                "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
                "metadata": {"namespace": fixture.NAMESPACE, "name": certificate, "uid": fixture.UID},
                "spec": spec,
            }, "portal-pki")
            self.add_installed_resource("Issuer", {
                "apiVersion": "cert-manager.io/v1", "kind": "Issuer",
                "metadata": {"namespace": fixture.NAMESPACE, "name": f"bao-{lane}", "uid": fixture.UID},
                "spec": {"vault": {
                    "server": "https://openbao.prt-openbao.svc.cluster.local:8200",
                    "path": f"pki-portal/sign/{lane}",
                    "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-kind",
                                            "serviceAccountRef": {"name": f"bao-{lane}"}}},
                }},
            }, "portal-pki")
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {
                "namespace": fixture.NAMESPACE, "name": portal["oauthReceipt"], "uid": fixture.UID,
                "labels": {"iori.pro-robotech.io/installation-id": "iori-mvp"},
                "annotations": {
                    "iori.pro-robotech.io/portal-release": release,
                    "iori.pro-robotech.io/kaname-issuer": ISSUER,
                    "iori.pro-robotech.io/kaname-audience": audience,
                    "iori.pro-robotech.io/portal-oauth-callback": origin + "/cli/v1/oauth/callback",
                    "iori.pro-robotech.io/portal-api-origin": API,
                },
            },
            "data": {"client-id": "oic-" + str(list(PORTALS).index(name) + 1) * 17},
        }, None)
        return portal

    def test_all_standalone_portals_project_certificates_and_agent_credentials(self):
        for name in PORTALS:
            with self.subTest(portal=name):
                release = f"{name}-release"
                self.server.requests.clear()
                values = {"walAdmission": {"enabled": False}, "portal": self.portal(name, release, pinned=(name == "iori-portal"))}
                docs = self.render(values, release=release)
                self.assertFalse([item for item in docs if item[0] in {"Secret", "Role", "RoleBinding"}])
                self.assertFalse([path for path in self.server.requests if "/secrets/" in path])
                deployment = docs["Deployment", name]
                spec = deployment["spec"]["template"]["spec"]
                self.assertEqual(deployment["spec"]["strategy"]["type"], "Recreate")
                self.assertFalse(spec["automountServiceAccountToken"])
                self.assertEqual(spec["serviceAccountName"], name)
                agent, = spec["initContainers"]
                main, = spec["containers"]
                self.assertEqual(agent["name"], "openbao-agent")
                self.assertEqual({m["name"] for m in agent["volumeMounts"]}, {"openbao-agent", "openbao-identity", "portal-oauth"})
                self.assertEqual({m["name"] for m in main["volumeMounts"]}, {"material", "portal-oauth"})
                self.assertTrue(all(m["readOnly"] for m in main["volumeMounts"]))
                volumes = {v["name"]: v for v in spec["volumes"]}
                role = f"{name}-reader"
                jwt = volumes["openbao-identity"]["projected"]["sources"][0]["serviceAccountToken"]
                self.assertEqual(jwt["audience"], f"iori://kind/{role}")
                self.assertEqual(volumes["portal-oauth"]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
                config_name = volumes["openbao-agent"]["configMap"]["name"]
                hcl = docs["ConfigMap", config_name]["data"]["agent.hcl"]
                self.assertIn(f'role = "{role}"', hcl)
                self.assertIn(f"platform-secrets/data/prt-iori/standalone-portal/{name}/v1/credentials", hcl)
                self.assertIn('perms = "0400"', hcl)
                self.assertNotIn("client_secret =", hcl)
                sources = volumes["material"]["projected"]["sources"]
                config = json.loads(docs["ConfigMap", sources[0]["configMap"]["name"]]["data"]["portal.json"])
                self.assertEqual(config["kaname"]["clientSecretFile"], "/var/run/iori/portal-oauth/oauth-client-secret")
                self.assertEqual(config["kaname"]["clientId"], self.server.documents[CONFIGMAPS + f"{name}-receipt"]["data"]["client-id"])
                self.assertEqual(config["kaname"]["sessionRevocation"]["address"], "kaname-revocation.fixture.test:9094")
                self.assertEqual(config["kaname"]["sessionRevocation"]["tls"], {
                    "certificateFile": "/var/run/iori/portal/revocation.crt", "keyFile": "/var/run/iori/portal/revocation.key",
                    "caFile": "/var/run/iori/portal/revocation-ca.pem",
                })
                leaves = {ref["secret"]["name"]: ref["secret"]["items"] for ref in sources if "secret" in ref}
                self.assertEqual(leaves, {
                    f"tls-{name}-{lane}": [{"key": f"tls.{kind}", "path": f"{prefix}.{kind}"} for kind in ("crt", "key")]
                    for lane, prefix in (("https", "tls"), ("inspection", "inspection"), ("revocation", "revocation"))
                })
                self.assertEqual(config.get("loginOnly", False), name != "iori-portal")
                self.assertEqual("apiCaFile" in config, name == "iori-portal")
                self.assertEqual(config["kaname"].get("useIssuerJwks", False), name != "iori-portal")
                egress = docs["NetworkPolicy", name]["spec"]["egress"]
                self.assertEqual({port["port"] for rule in egress for port in rule["ports"]},
                                 {9091, 9094, 9097, 9098, 8200, 53} | ({8443} if name == "iori-portal" else set()))

    def test_rejects_inline_credentials_and_mismatched_certificate_scope(self):
        name = "iori-portal"
        release = "primary-portal-release"
        values = {"walAdmission": {"enabled": False}, "portal": self.portal(name, release, revoke=False)}
        docs = self.render(values, release=release)
        material = next(v for v in docs["Deployment", name]["spec"]["template"]["spec"]["volumes"] if v["name"] == "material")
        self.assertFalse(any("revocation" in item["path"] for ref in material["projected"]["sources"]
                             for item in next(iter(ref.values()))["items"]))
        for field in ("transportFiles", "materialFiles", "enrollment"):
            with self.subTest(field=field):
                legacy = deepcopy(values)
                legacy["portal"][field] = {"fixture.key": "rejected-credential-placeholder"}
                self.render(legacy, release=release, expected="portal has an unsupported option")
        path = CERTIFICATES + name + "-inspection"
        spec = self.server.documents[path]["spec"]
        spec["privateKey"]["rotationPolicy"] = "Never"
        self.render(values, release=release, expected="requires a cert-manager Certificate with a dedicated client auth key")
        spec["privateKey"]["rotationPolicy"] = "Always"
        https = self.server.documents[CERTIFICATES + name + "-https"]["spec"]
        key_name = spec["secretName"]
        spec["secretName"] = https["secretName"]
        self.render(values, release=release, expected="portal TLS lanes require distinct Certificate Secrets")
        spec["secretName"] = key_name
        receipt = self.server.documents[CONFIGMAPS + name + "-receipt"]
        receipt["metadata"]["annotations"]["iori.pro-robotech.io/portal-oauth-callback"] = "https://foreign.fixture.test/callback"
        self.render(values, release=release, expected="portal OAuth requires an immutable public receipt")

    def test_external_release_uses_the_public_receipt_for_api_binding(self):
        name = "iori-portal"
        release = "primary-portal-release"
        values = {"walAdmission": {"enabled": False}, "portal": self.portal(name, release)}
        docs = self.render(values, release=release)
        for kind in ("Deployment", "Service", "NetworkPolicy"):
            resource = docs[kind, name]
            resource["metadata"].update(uid=fixture.UID, generation=1)
            if kind == "Deployment":
                resource["status"] = {"availableReplicas": 1, "readyReplicas": 1,
                                      "observedGeneration": 1, "updatedReplicas": 1}
            if kind == "NetworkPolicy":
                self.server.documents[f"/apis/networking.k8s.io/v1/namespaces/prt-iori/networkpolicies/{name}"] = resource
                resource["metadata"]["labels"]["app.kubernetes.io/managed-by"] = "Helm"
                resource["metadata"]["annotations"] = {"meta.helm.sh/release-name": release,
                                                       "meta.helm.sh/release-namespace": "prt-iori"}
            else:
                self.add_installed_resource(kind, resource, release)
        portal = values["portal"]
        for field in ("certificates", "publicFiles"):
            del portal[field]
        portal["externalRelease"] = release
        values.update(install_api_runtime_fixture(self))
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        self.assertNotIn(("Deployment", name), docs)
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])
        api = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        material = next(v for v in api["volumes"] if v["name"] == "material")
        self.assertIn({"configMap": {"name": portal["oauthReceipt"],
                                     "items": [{"key": "client-id", "path": "kaname-portal-client-id"}]}},
                      material["projected"]["sources"])



def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(StandalonePortalTests(name) for name in loader.getTestCaseNames(StandalonePortalTests)
                              if name in StandalonePortalTests.__dict__)


if __name__ == "__main__":
    unittest.main()
