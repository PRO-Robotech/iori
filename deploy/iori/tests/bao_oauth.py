#!/usr/bin/env python3
"""Render the CLI enrollment Jobs and verify their public and private projections."""

from copy import deepcopy
from hashlib import sha256
import json
import re
import unittest

import proxy as fixture


ACCOUNT = "iori-oauth-initializer"
PURPOSES = ("primary", "vault", "registration")
RECEIPT_PATH = "/api/v1/namespaces/prt-iori/configmaps/"
ENROLLMENT_TLS = {"tls-iori-oauth-bootstrap-to-kaname-client", "tls-iori-bootstrap-to-kaname-client"}
SOCKET = "/var/run/iori/bao-agent/oauth-enrollment.sock"


class BaoOAuthTests(fixture.ProxyRenderTests):
    def oauth_values(self):
        return self.install_vault_oauth_fixture()

    def job(self, docs, purpose):
        return docs["Job", f"iori-api-oauth-{purpose}"]

    def job_config(self, docs, purpose):
        pod = self.job(docs, purpose)["spec"]["template"]["spec"]
        volume = next(v for v in pod["volumes"] if v["name"] == "enrollment")
        sources = volume["projected"]["sources"]
        config = docs["ConfigMap", sources[0]["configMap"]["name"]]
        self.assertTrue(config["immutable"])
        self.assertEqual(set(config["data"]), {"enrollment.json"})
        return json.loads(config["data"]["enrollment.json"]), sources

    def test_jobs_register_with_separate_identity_and_public_configmap(self):
        values = self.oauth_values()
        docs = self.render(values, release="iori")
        self.assertFalse(docs["ServiceAccount", ACCOUNT]["automountServiceAccountToken"])
        self.assertEqual(docs["Role", ACCOUNT]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "update"],
             "resourceNames": [f"iori-api-oauth-{purpose}-receipt" for purpose in PURPOSES]},
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"], "resourceNames": ["iori-api"]},
        ])
        self.assertFalse(any(kind == "Secret" and name.startswith("iori-api-oauth-") for kind, name in docs))
        for purpose in PURPOSES:
            with self.subTest(purpose=purpose):
                job = self.job(docs, purpose)
                self.assertNotIn("helm.sh/hook", job["metadata"].get("annotations", {}))
                self.assertEqual(job["spec"]["activeDeadlineSeconds"], 600 if purpose == "primary" else 690)
                template = job["spec"]["template"]
                self.assertEqual(template["metadata"]["labels"]["app.kubernetes.io/name"], ACCOUNT)
                pod = template["spec"]
                self.assertEqual(pod["serviceAccountName"], ACCOUNT)
                self.assertFalse(pod["automountServiceAccountToken"])
                wait, agent = pod["initContainers"]
                self.assertEqual([mount["name"] for mount in wait["volumeMounts"]], ["kube-api"])
                self.assertEqual(agent["restartPolicy"], "Always")
                self.assertEqual({mount["name"] for mount in agent["volumeMounts"]},
                                 {"agent-config", "agent-auth", "agent-socket"})
                enroll, = pod["containers"]
                self.assertEqual(enroll["args"], ["portal-enroll", "--config", "/var/run/iori/portal-enrollment/enrollment.json"])
                self.assertEqual({mount["name"] for mount in enroll["volumeMounts"]},
                                 {"enrollment", "kube-api", "agent-socket"})
                volumes = {v["name"]: v for v in pod["volumes"]}
                self.assertEqual(volumes["agent-auth"]["projected"]["sources"], [{"serviceAccountToken": {
                    "audience": "iori://kind/iori-oauth-initializer", "expirationSeconds": 600, "path": "token",
                }}])
                self.assertEqual(volumes["agent-socket"]["emptyDir"]["medium"], "Memory")
                hcl = docs["ConfigMap", volumes["agent-config"]["configMap"]["name"]]["data"]["agent.hcl"]
                for setting in (f'address = "{SOCKET}"', 'socket_mode = "0600"', 'use_auto_auth_token = "force"'):
                    self.assertIn(setting, hcl)
                name = f"iori-api-oauth-{purpose}-receipt"
                config, sources = self.job_config(docs, purpose)
                self.assertEqual(config["version"], 2)
                self.assertEqual(config["openBao"], {"purpose": purpose, "mode": "install", "agentSocket": SOCKET})
                self.assertNotIn("projectedClientIdFile", config)
                self.assertEqual(config["kubernetes"]["receipt"], name)
                self.assertEqual(wait["args"], ["wait-platform-key-consumer", fixture.NAMESPACE,
                                               config["kubernetes"]["origin"]])
                self.assertNotIn("secret", config["kubernetes"])
                self.assertEqual(config["selectAudience"], purpose != "primary")
                self.assertEqual({source["secret"]["name"] for source in sources if "secret" in source}, ENROLLMENT_TLS)
                self.assertEqual(sources[1], {"configMap": {"name": "bao-certificates-trust", "items": [
                    {"key": "kaname-server.ca.crt", "path": "kaname-ca.pem"},
                ]}})
                gates = [src["configMap"] for src in sources
                         if src.get("configMap", {}).get("name", "").endswith("-receipt")]
                expected = [] if purpose == "primary" else [{
                    "name": "iori-api-oauth-primary-receipt", "optional": False,
                    "items": [{"key": "binding", "path": "primary.ready"}],
                }]
                self.assertEqual(gates, expected)
                receipt = docs["ConfigMap", name]
                self.assertNotIn("data", receipt)
                self.assertNotIn("immutable", receipt)
                self.assertEqual(receipt["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
                self.assertEqual(receipt["metadata"]["annotations"]["iori.pro-robotech.io/portal-enrollment-purpose"], purpose)
                self.assertNotIn(RECEIPT_PATH.replace("configmaps/", "secrets/") + name, self.server.requests)
        self.assertFalse(any(path.endswith(f"/secrets/{name}") for path in self.server.requests for name in ENROLLMENT_TLS))

    def test_api_gates_startup_on_receipts_and_reads_only_runtime_files(self):
        docs = self.render(self.oauth_values(), release="iori")
        pod = docs["Deployment", "iori-api"]["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "iori-api")
        self.assertFalse(any(c["name"].startswith("enroll-") for c in pod["initContainers"]))
        agent = next(c for c in pod["initContainers"] if c["name"] == "openbao-agent")
        main, = pod["containers"]
        volumes = {v["name"]: v for v in pod["volumes"]}
        hcl = docs["ConfigMap", volumes["openbao-agent"]["configMap"]["name"]]["data"]["agent.hcl"]
        self.assertNotIn("oauth-enrollment.sock", hcl)
        templates = {}
        for block in re.findall(r"^template \{\n(.*?)^\}", hcl, re.MULTILINE | re.DOTALL):
            settings = dict(line.strip().split(" = ", 1) for line in block.splitlines())
            templates[json.loads(settings["destination"])] = settings
        runtime = json.loads(docs["ConfigMap", "iori-api-config"]["data"]["config.json"])
        for purpose in PURPOSES:
            with self.subTest(purpose=purpose):
                name = f"iori-api-oauth-{purpose}"
                mount = f"/var/run/iori/api-oauth-{purpose}"
                receipt = name + "-receipt"
                self.assertEqual(volumes[name]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
                self.assertEqual(volumes[receipt]["configMap"], {
                    "name": receipt, "defaultMode": 0o440, "items": [{"key": "client-id", "path": "client-id"}],
                })
                self.assertIn({"name": name, "mountPath": mount}, agent["volumeMounts"])
                self.assertIn({"name": name, "mountPath": mount, "readOnly": True}, main["volumeMounts"])
                self.assertIn({"name": receipt, "mountPath": mount + "-receipt", "readOnly": True}, main["volumeMounts"])
                for key, field in (("client-id", "client_id"), ("oauth-client-secret", "client_secret")):
                    settings = templates[f"{mount}/{key}"]
                    self.assertEqual(settings["perms"], '"0400"')
                    self.assertEqual(settings["error_on_missing_key"], "true")
                    self.assertEqual(settings["backup"], "false")
                    content = json.loads(settings["contents"])
                    self.assertIn(f'with secret "platform-secrets/data/prt-iori/cli-oauth/{purpose}/v1/credentials"', content)
                    self.assertIn('(ne (printf "%v" .Data.metadata.version) "1")', content)
                    self.assertIn(f"{{{{ $data.{field} }}}}", content)
                kaname = runtime["cliLogin"][purpose]["kaname"]
                self.assertEqual(kaname["clientIdFile"], mount + "/client-id")
                self.assertEqual(kaname["clientSecretFile"], mount + "/oauth-client-secret")
                self.assertEqual(kaname["enrollmentReceipt"], mount + "-receipt/client-id")

    def test_existing_immutable_receipt_selects_verification_without_mint_material(self):
        values = self.oauth_values()
        docs = self.render(values, release="iori")
        name = "iori-api-oauth-vault-receipt"
        config, _ = self.job_config(docs, "vault")
        current = docs["ConfigMap", name]
        current["metadata"].update(uid=fixture.UID, resourceVersion="3")
        callback = config["portalOrigin"] + "/cli/v1/oauth/callback"
        scope = ["iori.portal-oauth.v2", config["installationId"], "prt-iori", "iori", name, fixture.UID,
                 "vault", config["clientName"], config["issuer"], config["audience"], callback]
        current.update(immutable=True, data={
            "attempt": "a" * 32, "binding": sha256(json.dumps(scope, separators=(",", ":")).encode()).hexdigest(),
            "client-id": "oic-" + "1" * 17, "resource-id": "ic-" + "2" * 17,
        })
        self.add_installed_resource("ConfigMap", current, "iori")
        reinstall = self.render(values, release="iori")
        self.assertEqual(reinstall["ConfigMap", name]["data"], current["data"])
        self.assertTrue(reinstall["ConfigMap", name]["immutable"])
        verify, sources = self.job_config(reinstall, "vault")
        self.assertEqual(verify["openBao"]["mode"], "verify")
        self.assertEqual(len(sources), 1)

        self.server.documents[RECEIPT_PATH + name]["data"]["binding"] = "b" * 64
        self.render(values, release="iori", expected="has an invalid immutable portal OAuth receipt")

    def test_openbao_profile_rejects_legacy_credential_inputs(self):
        values = self.oauth_values()
        primary = values["api"]["cliLogin"]["primary"]
        primary["secretName"] = "legacy-client"
        self.render(values, release="iori", expected="accepts only enrollment values")
        del primary["secretName"]
        primary["enrollment"]["materialFiles"] = {"mint.key": "private"}
        self.render(values, release="iori", expected="portal.enrollment has an unsupported option")

    def test_cli_login_requires_the_installed_openbao_trust(self):
        values = self.oauth_values()
        self.server.documents[fixture.OPENBAO_CA_PATH]["immutable"] = False
        self.render(values, release="iori", expected="must be immutable and owned by Helm release openbao-materials")

    def test_registration_rejects_weaker_acr_and_requires_workload_enrollment_profile(self):
        values = self.oauth_values()
        files = values["api"]["materialFiles"]
        config = json.loads(files["config.json"])
        config["cliLogin"]["registration"]["allowedAcrs"] = ["1", "2"]
        files["config.json"] = json.dumps(config)
        self.render(values, release="iori", expected="cliLogin.registration requires ACR 2 or higher")
        del values["api"]["cliLogin"]["registration"]
        del config["cliLogin"]["registration"]
        files["config.json"] = json.dumps(config)
        self.render(values, release="iori", expected="the OpenBao CLI login profile requires registration enrollment")

    def test_cli_routes_reject_release_owned_public_tls_and_a_wrong_gateway_peer(self):
        values = self.oauth_values()
        values["portalEdge"]["tlsSecret"] = "fixture-local-cert"
        self.render(values, release="iori", expected="shared public-gw")
        del values["portalEdge"]["tlsSecret"]
        values["api"]["peers"]["public"][0]["podLabels"]["gateway.envoyproxy.io/owning-gateway-name"] = "unexpected"
        self.render(values, release="iori", expected="only the proxy of prt-envoy/public-gw")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoOAuthTests(name) for name in loader.getTestCaseNames(BaoOAuthTests)
                              if name in BaoOAuthTests.__dict__)


if __name__ == "__main__":
    unittest.main()
