#!/usr/bin/env python3
"""Render the CLI enrollment and public gateway with their isolated projections."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import unittest
from uuid import NAMESPACE_DNS, uuid5

import proxy as fixture
import trust_manager_fixture as trust


ACCOUNT = "kacho-iori-gateway"
GATEWAY = "iori-gateway"
PURPOSES = ("primary", "vault", "registration")
RECEIPT_PATH = "/api/v1/namespaces/prt-iori/configmaps/"
ENROLLMENT_TLS = {"tls-iori-oauth-bootstrap-to-kaname-client", "tls-iori-bootstrap-to-kaname-client"}
SOCKET = "/run/iori/bao-agent/oauth-enrollment.sock"


class BaoOAuthTests(fixture.ProxyRenderTests):
    def oauth_values(self):
        return self.install_vault_oauth_fixture()

    def gateway(self, docs):
        return docs["StatefulSet", GATEWAY]["spec"]["template"]["spec"]

    def gateway_configuration(self, docs):
        pod = self.gateway(docs)
        volume = next(item for item in pod["volumes"] if item["name"] == "enrollment")
        sources = volume["projected"]["sources"]
        config = docs["ConfigMap", sources[0]["configMap"]["name"]]
        self.assertEqual(volume["projected"]["defaultMode"], 0o440)
        self.assertEqual(sources[0], {"configMap": {"name": config["metadata"]["name"]}})
        self.assertTrue(config["immutable"])
        self.assertEqual(set(config["data"]), {f"{purpose}.json" for purpose in PURPOSES})
        return {purpose: json.loads(config["data"][f"{purpose}.json"]) for purpose in PURPOSES}, sources

    def assert_install_sources(self, sources):
        self.assertEqual(sources[1], {"configMap": {"name": "trust-kaname-server", "items": [
            {"key": "ca.crt", "path": "kaname-ca.pem"},
        ]}})
        self.assertEqual({source["secret"]["name"] for source in sources[2:]}, ENROLLMENT_TLS)
        self.assertEqual(len(sources), 4)

    def test_unified_jwt_bootstrap_verifies_trust_source_and_reconstructs_config(self):
        chart = Path(self.work.name) / "jwt-trust-projection"
        chart.mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: jwt-trust-projection\nversion: 0.1.0\n")
        templates = chart / "templates"
        templates.mkdir()
        for name in ("_vault-projection-readback.tpl", "_bao-api-materials.tpl", "wal/_genesis.tpl"):
            (templates / Path(name).name).write_text((fixture.CHART / "templates" / name).read_text())
        shared = fixture.CHART.parent / "platform/shared/templates"
        for name in ("_public-trust.tpl", "_trust-manager.tpl"):
            (templates / name).write_text((shared / name).read_text())
        (templates / "jwt.yaml").write_text('''
apiVersion: v1
kind: ConfigMap
metadata:
  name: jwt-profile
data:
  config.json: {{ get (include "iori.baoJWTBootstrap" (dict "root" .) | mustFromJson).data "jwt-config.json" | quote }}
''')
        values = {"kindApplication": {"enabled": True, "unifiedInstallation": True}}
        source_uid = "a892ad44-dc87-46df-b874-70c078c737df"

        def public_record(namespace, name, release, uid, data):
            self.server.documents[f"/api/v1/namespaces/{namespace}/configmaps/{name}"] = {
                "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
                "metadata": {"name": name, "namespace": namespace, "uid": uid, "resourceVersion": "1",
                             "labels": {"app.kubernetes.io/managed-by": "Helm"},
                             "annotations": {"meta.helm.sh/release-name": release,
                                             "meta.helm.sh/release-namespace": namespace}},
            }

        ca = trust.pem("kaname-server")
        trust.install(self.server.documents, source_uid, {"kaname-server.ca.crt": ca})
        config = json.dumps({
            "bound_issuer": fixture.KANAME, "default_role": "", "jwks_ca_pem": ca,
            "jwks_url": fixture.KANAME_JWKS, "jwt_supported_algs": "ES256",
        }, sort_keys=True, separators=(",", ":"))
        data = {"openbao-pki.uid": source_uid, "kaname-ca.sha256": sha256(ca.encode()).hexdigest(),
                "jwt-config.sha256": sha256(config.encode()).hexdigest()}
        jwt_uid = "6c3de9eb-1f9b-4f8e-86a1-ce17cec82e73"
        public_record("prt-openbao", "openbao-iori-jwt-bootstrap", "openbao", jwt_uid, data)
        docs = self.render(values, release="iori", chart=chart)
        self.assertEqual(docs["ConfigMap", "jwt-profile"]["data"]["config.json"], config)
        self.assertNotIn("/api/v1/namespaces/prt-openbao/configmaps/openbao-pki", self.server.requests)
        for key, changed in (("openbao-pki.uid", jwt_uid), ("kaname-ca.sha256", "0" * 64), ("jwt-config.sha256", "0" * 64)):
            with self.subTest(key=key):
                public_record("prt-openbao", "openbao-iori-jwt-bootstrap", "openbao", jwt_uid, {**data, key: changed})
                self.render(values, release="iori", chart=chart,
                            expected="OpenBao JWT profile does not match its immutable trust source and configuration digests")

    def test_gateway_initializes_three_profiles_with_isolated_permissions(self):
        values = self.oauth_values()
        docs = self.render(values, release="iori")
        self.assertFalse(docs["ServiceAccount", ACCOUNT]["automountServiceAccountToken"])
        self.assertNotIn(("ServiceAccount", "iori-oauth-initializer"), docs)
        self.assertEqual(docs["Role", ACCOUNT]["rules"], [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "update"],
             "resourceNames": [f"iori-api-oauth-{purpose}-receipt" for purpose in PURPOSES]},
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"], "resourceNames": ["iori-api"]},
        ])
        self.assertEqual(docs["RoleBinding", ACCOUNT]["subjects"], [
            {"kind": "ServiceAccount", "name": ACCOUNT, "namespace": "prt-iori"},
        ])
        self.assertEqual(docs["RoleBinding", ACCOUNT]["roleRef"],
                         {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": ACCOUNT})
        self.assertFalse(any(kind in {"Secret", "Job"} and name.startswith("iori-api-oauth-") for kind, name in docs))
        statefulset = docs["StatefulSet", GATEWAY]
        self.assertNotIn("helm.sh/hook", statefulset["metadata"].get("annotations", {}))
        self.assertEqual(statefulset["spec"]["serviceName"], GATEWAY)
        self.assertEqual(statefulset["spec"]["replicas"], 2)
        self.assertEqual(statefulset["spec"]["podManagementPolicy"], "OrderedReady")
        labels = {"app.kubernetes.io/name": GATEWAY, "app.kubernetes.io/instance": GATEWAY}
        self.assertEqual(statefulset["spec"]["selector"], {"matchLabels": labels})
        self.assertEqual(docs["Service", GATEWAY]["spec"], {"type": "ClusterIP", "selector": labels,
            "ports": [{"name": "public", "port": 443, "targetPort": "public", "protocol": "TCP"}]})

        pod = self.gateway(docs)
        self.assertEqual(pod["serviceAccountName"], ACCOUNT)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertFalse(pod["enableServiceLinks"])
        self.assertFalse(pod.get("hostNetwork", False))
        self.assertEqual(pod["securityContext"]["fsGroup"], 65532)
        prepare, enroll = pod["initContainers"]
        main, = pod["containers"]
        self.assertEqual([prepare["name"], enroll["name"], main["name"]], ["prepare-gateway", "gateway-oauth", GATEWAY])
        self.assertEqual([prepare["image"], enroll["image"], main["image"]],
                         [fixture.IMAGE, fixture.KIND_OPENBAO_IMAGE, fixture.IMAGE])
        self.assertEqual(enroll["command"], ["/run/iori/hook/iori-adapter"])
        self.assertEqual(enroll["args"], ["gateway-oauth"])
        self.assertNotIn("restartPolicy", enroll)
        self.assertEqual(main["args"], ["public-gateway"])
        self.assertEqual(main["ports"], [{"name": "public", "containerPort": 8443, "protocol": "TCP"},
                                         {"name": "ops", "containerPort": 18081, "protocol": "TCP"}])
        for name, path in (("startupProbe", "/readyz"), ("readinessProbe", "/readyz"), ("livenessProbe", "/livez")):
            self.assertEqual(main[name]["httpGet"], {"path": path, "port": "ops"})
        self.assertEqual({mount["name"] for mount in prepare["volumeMounts"]}, {"kube-api", "adapter"})
        mounts = {mount["name"]: mount["mountPath"] for mount in enroll["volumeMounts"]}
        self.assertEqual(mounts, {
            "adapter": "/run/iori/hook", "enrollment": "/run/iori/portal-enrollment",
            "kube-api": "/run/iori/portal-enrollment-kubernetes", "agent-config": "/etc/iori/bao-agent",
            "agent-auth": "/run/iori/bao-agent-auth", "agent-socket": "/run/iori/bao-agent",
        })
        self.assertEqual(main["volumeMounts"], [
            {"name": "gateway", "mountPath": "/var/run/iori/gateway", "readOnly": True},
        ])
        for container in (prepare, enroll, main):
            self.assertEqual(container["securityContext"], {
                "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True,
            })
        volumes = {item["name"]: item for item in pod["volumes"]}
        self.assertEqual(volumes["agent-auth"]["projected"]["sources"], [{"serviceAccountToken": {
            "audience": "iori://kind/iori-oauth-initializer", "expirationSeconds": 600, "path": "token",
        }}])
        self.assertEqual(volumes["agent-socket"]["emptyDir"]["medium"], "Memory")
        home, = [item for item in enroll["volumeMounts"] if item["name"] == "agent-config"]
        self.assertEqual(home, {"name": "agent-config", "mountPath": "/etc/iori/bao-agent", "readOnly": True})
        hcl_source, ca_source = volumes["agent-config"]["projected"]["sources"]
        self.assertEqual(hcl_source["configMap"]["items"], [{"key": "agent.hcl", "path": "agent.hcl"}])
        self.assertEqual(ca_source, {"configMap": {"name": "trust-openbao-server",
                                                  "items": [{"key": "ca.crt", "path": "ca.crt"}]}})
        agent_config = docs["ConfigMap", hcl_source["configMap"]["name"]]["data"]
        self.assertEqual(set(agent_config), {"agent.hcl"})
        hcl = agent_config["agent.hcl"]
        self.assertIn(f'token_path = "{mounts["agent-auth"]}/token"', hcl)
        for setting in (f'address = "{SOCKET}"', 'socket_mode = "0600"', 'use_auto_auth_token = "force"'):
            self.assertIn(setting, hcl)

        gateway = volumes["gateway"]["projected"]
        self.assertEqual(gateway["defaultMode"], 0o440)
        self.assertCountEqual(gateway["sources"], [
            *[{"configMap": {"name": f"trust-{authority}", "items": [{"key": "ca.crt", "path": path}]}}
              for authority, path in (("backend-servers", "backend-ca.crt"), ("kaname-server", "kaname-ca.crt"),
                                      ("kaname-internal", "iam-ca.crt"), ("kaname-login-edge", "login-ca.crt"))],
            *[{"secret": {"name": name, "items": [
                {"key": "tls.crt", "path": f"{peer}.crt"}, {"key": "tls.key", "path": f"{peer}.key"},
            ]}} for peer, name in (("server", "tls-iori-gateway-server"),
                                   ("login", "tls-iori-gateway-to-kaname-login-client"),
                                   ("iam", "tls-iori-gateway-to-kaname-client"))],
            *[{"configMap": {"name": f"iori-api-oauth-{purpose}-receipt", "optional": True,
                            "items": [{"key": "client-id", "path": f"{purpose}.id"}]}}
              for purpose in ("primary", "registration")],
        ])

        configs, sources = self.gateway_configuration(docs)
        self.assert_install_sources(sources)
        expected_origins = {
            "primary": "https://iori-api.prt-iori.svc.cluster.local",
            "vault": "https://iori-vault-portal.prt-iori.svc.cluster.local",
            "registration": "https://iori-registration-login.prt-iori.svc.cluster.local",
        }
        for purpose in PURPOSES:
            with self.subTest(purpose=purpose):
                name = f"iori-api-oauth-{purpose}-receipt"
                config = configs[purpose]
                self.assertEqual(config["version"], 2)
                self.assertEqual(config["installationId"], "iori-mvp")
                self.assertEqual(config["clientName"], f"iori-cli-{purpose}")
                self.assertEqual(config["portalOrigin"], expected_origins[purpose])
                self.assertEqual(config["issuer"], fixture.KANAME)
                self.assertEqual(config["bootstrapAudience"], fixture.KANAME)
                self.assertEqual(config["audience"], {"primary": expected_origins["primary"],
                                                     "vault": fixture.OPENBAO, "registration": fixture.KANAME}[purpose])
                self.assertEqual(config["openBao"], {"purpose": purpose, "mode": "install", "agentSocket": SOCKET})
                self.assertNotIn("projectedClientIdFile", config)
                self.assertEqual(config["kubernetes"]["receipt"], name)
                self.assertEqual(config["kubernetes"]["tokenFile"], mounts["kube-api"] + "/token")
                self.assertEqual(config["kubernetes"]["caFile"], mounts["kube-api"] + "/ca.crt")
                self.assertEqual(config["identityCaFile"], mounts["enrollment"] + "/kaname-ca.pem")
                for peer in ("mint", "edge"):
                    self.assertEqual(config[peer]["tls"], {
                        "certificateFile": mounts["enrollment"] + "/" + peer + ".crt",
                        "keyFile": mounts["enrollment"] + "/" + peer + ".key",
                        "caFile": config["identityCaFile"],
                    })
                self.assertEqual(prepare["args"], ["prepare-gateway", config["kubernetes"]["origin"]])
                self.assertEqual(config["selectAudience"], purpose != "primary")
                self.assertNotIn("secret", config["kubernetes"])
                receipt = docs["ConfigMap", name]
                self.assertNotIn("data", receipt)
                self.assertNotIn("immutable", receipt)
                self.assertEqual(receipt["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
                self.assertEqual(receipt["metadata"]["annotations"]["iori.pro-robotech.io/portal-enrollment-purpose"], purpose)
        self.assertFalse([path for path in self.server.requests if "secrets" in path.split("/")])

    def test_gateway_and_api_public_ingress_have_exact_peers(self):
        docs = self.render(self.oauth_values(), release="iori")
        gateway = {"app.kubernetes.io/name": GATEWAY, "app.kubernetes.io/instance": GATEWAY}
        policy = docs["NetworkPolicy", GATEWAY]["spec"]
        self.assertEqual(policy["podSelector"], {"matchLabels": gateway})
        self.assertCountEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["ingress"], [{
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-envoy"}},
                      "podSelector": {"matchLabels": {
                          "app.kubernetes.io/name": "envoy",
                          "app.kubernetes.io/component": "proxy",
                          "app.kubernetes.io/managed-by": "envoy-gateway",
                          "gateway.envoyproxy.io/owning-gateway-name": "public-gw",
                          "gateway.envoyproxy.io/owning-gateway-namespace": "prt-envoy",
                      }}}],
            "ports": [{"port": 8443, "protocol": "TCP"}],
        }])
        api = docs["NetworkPolicy", "iori-api"]["spec"]
        rules = [rule for rule in api["ingress"] if any(port["port"] in (8443, "public") for port in rule["ports"])]
        self.assertEqual(rules, [{
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-iori"}},
                      "podSelector": {"matchLabels": gateway}}],
            "ports": [{"port": 8443, "protocol": "TCP"}],
        }])
        channels = {}
        for rule in policy["egress"]:
            peer, = rule["to"]
            if "ipBlock" in peer:
                continue
            namespace = peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name", "prt-iori")
            labels = peer["podSelector"]["matchLabels"]
            channels.setdefault((namespace, tuple(sorted(labels.items()))), set()).update(
                (port["protocol"], port["port"]) for port in rule["ports"])
        self.assertEqual(channels, {
            ("prt-iori", (("app.kubernetes.io/instance", "iori-api"), ("app.kubernetes.io/name", "iori-api"))): {("TCP", 8443)},
            ("prt-kaname", (("app", "kaname"),)): {("TCP", port) for port in (9091, 9096, 9097, 9098, 9100)},
            ("prt-openbao", (("app.kubernetes.io/instance", "openbao"), ("app.kubernetes.io/name", "openbao"),
                             ("component", "server"))): {("TCP", 8200)},
            ("kube-system", (("k8s-app", "kube-dns"),)): {("TCP", 53), ("UDP", 53)},
        })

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

    def seal_receipts(self, docs, purposes):
        configs, _ = self.gateway_configuration(docs)
        sealed = {}
        for purpose in purposes:
            name = f"iori-api-oauth-{purpose}-receipt"
            config = configs[purpose]
            current = deepcopy(docs["ConfigMap", name])
            uid = str(uuid5(NAMESPACE_DNS, name))
            current["metadata"].update(uid=uid, resourceVersion="3")
            scope = ["iori.portal-oauth.v2", config["installationId"], "prt-iori", "iori", name, uid,
                     purpose, config["clientName"], config["issuer"], config["audience"],
                     config["portalOrigin"] + "/cli/v1/oauth/callback"]
            suffix = str(PURPOSES.index(purpose) + 1) * 17
            current.update(immutable=True, data={
                "attempt": "a" * 32, "binding": sha256(json.dumps(scope, separators=(",", ":")).encode()).hexdigest(),
                "client-id": "oic-" + suffix, "resource-id": "ic-" + suffix,
            })
            self.add_installed_resource("ConfigMap", current, "iori")
            sealed[name] = current["data"]
        return sealed

    def test_mixed_receipts_keep_mint_material_only_in_initialization(self):
        values = self.oauth_values()
        docs = self.render(values, release="iori")
        sealed = self.seal_receipts(docs, ("vault",))
        reinstall = self.render(values, release="iori")
        configs, sources = self.gateway_configuration(reinstall)
        self.assertEqual({purpose: config["openBao"]["mode"] for purpose, config in configs.items()},
                         {"primary": "install", "vault": "verify", "registration": "install"})
        self.assert_install_sources(sources)
        container, = self.gateway(reinstall)["containers"]
        self.assertEqual([mount["name"] for mount in container["volumeMounts"]], ["gateway"])
        name, = sealed
        self.assertEqual(reinstall["ConfigMap", name]["data"], sealed[name])
        self.assertTrue(reinstall["ConfigMap", name]["immutable"])

    def test_all_sealed_receipts_remove_mint_material(self):
        values = self.oauth_values()
        docs = self.render(values, release="iori")
        sealed = self.seal_receipts(docs, PURPOSES)
        reinstall = self.render(values, release="iori")
        configs, sources = self.gateway_configuration(reinstall)
        self.assertEqual({config["openBao"]["mode"] for config in configs.values()}, {"verify"})
        self.assertEqual(len(sources), 1)
        for name, record in sealed.items():
            self.assertEqual(reinstall["ConfigMap", name]["data"], record)
            self.assertTrue(reinstall["ConfigMap", name]["immutable"])

        self.server.documents[RECEIPT_PATH + "iori-api-oauth-vault-receipt"]["data"]["binding"] = "b" * 64
        self.render(values, release="iori", expected="has an invalid immutable portal OAuth receipt")

    def test_profiles_reject_coordinates_outside_the_installed_gateway(self):
        profile = self.oauth_values()
        for purpose in PURPOSES:
            with self.subTest(purpose=purpose):
                values = deepcopy(profile)
                enrollment = values["api"]["cliLogin"][purpose]["enrollment"]
                before = enrollment["clientName"]
                enrollment["clientName"] = "foreign-client"
                expected = f"cliLogin.{purpose} does not match the installed Kind application gateway"
                self.render(values, release="iori", expected=expected)
                enrollment["clientName"] = before
                files = values["api"]["materialFiles"]
                config = json.loads(files["config.json"])
                config["cliLogin"][purpose]["origin"] = "https://other.example.org"
                files["config.json"] = json.dumps(config)
                self.render(values, release="iori", expected=expected)

    def test_oauth_profiles_must_use_one_adapter_image(self):
        values = self.oauth_values()
        values["api"]["cliLogin"]["registration"]["enrollment"]["image"] = fixture.IMAGE.replace("a" * 64, "b" * 64)
        self.render(values, release="iori", expected="all OAuth profiles must use the same pinned gateway adapter")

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
        self.render(values, release="iori", expected="must be immutable and owned by Helm release openbao")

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
        values["api"]["peers"]["public"][0]["podLabels"]["app.kubernetes.io/name"] = "unexpected"
        self.render(values, release="iori", expected="api.peers.public must allow only prt-iori/iori-gateway")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoOAuthTests(name) for name in loader.getTestCaseNames(BaoOAuthTests)
                              if name in BaoOAuthTests.__dict__)


if __name__ == "__main__":
    unittest.main()
