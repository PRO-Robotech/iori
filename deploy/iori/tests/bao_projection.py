#!/usr/bin/env python3
"""Render Vault Projection with cert-manager identities and controller readback."""

from copy import deepcopy
from hashlib import sha256
import json
import unittest
from urllib.parse import urlsplit

import yaml

import proxy as fixture
from api_postgres import CLUSTER_PATH
from bao_materials import PUBLIC_PINS, TRUST
from bao_oauth import BaoOAuthTests
from cold_install_values import OPENBAO_CA


OPENBAO = "https://openbao.prt-openbao.svc.cluster.local:8200"
KANAME = "https://kaname.prt-kaname.svc.cluster.local:9096"
KANAME_JWKS = "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json"
API = "https://iori-api-projection.prt-iori.svc.cluster.local:11443"
WAL = "https://iori-wal-owner.prt-iori.svc.cluster.local:443"
DOMAIN = "spiffe://iori-kind.local"
PROJECTION_IMAGE = "fixture.test/iori-vault-projection-owner@sha256:" + "f" * 64
PROFILE = "openbao-iori-projection-cert-profile"


def projection_jwt_inputs(installation):
    config = json.dumps({
        "bound_issuer": KANAME, "jwks_url": KANAME_JWKS, "jwks_ca_pem": OPENBAO_CA,
        "jwt_supported_algs": "ES256", "default_role": "",
    })
    ttl = {"role_type": "jwt", "token_type": "service", "token_ttl": "5s", "token_max_ttl": "5s",
           "token_explicit_max_ttl": "5s", "token_period": "0s", "token_no_default_policy": True}
    role = json.dumps({**ttl, "bound_audiences": OPENBAO, "user_claim": "sub"})
    workload = json.dumps({
        **ttl, "bound_audiences": OPENBAO + "/workload", "user_claim": "kaname_sa_key_id",
        "token_policies_template_claims": True, "bound_claims": {"kaname_principal_type": "service_account"},
    })
    human = json.dumps({"installationId": installation, "deferred": True})
    data = {
        "jwt-config.json": config, "jwt-role.json": role, "jwt-workload-role.json": workload,
        "jwt-human-token-policies.json": human, "kaname-ca.crt": OPENBAO_CA,
    }
    annotations = {}
    for prefix, auth, profile, policy in (
        ("", "iori-kind", role, human), ("workload-", "iori-workload", workload, ""),
    ):
        revision = "sha256:" + sha256("\0".join((
            "iori-openbao-jwt-profile-input-v1", auth, config, profile, policy,
        )).encode()).hexdigest()
        digest = "sha256:" + sha256("\0".join((
            "iori-openbao-profile-v1", OPENBAO, "", auth, "kaname", revision,
        )).encode()).hexdigest()
        annotations[f"iori.pro-robotech.io/{prefix}jwt-revision-digest"] = revision
        annotations[f"iori.pro-robotech.io/openbao-{prefix}profile-digest"] = digest
    return data, annotations


class BaoProjectionTests(BaoOAuthTests):
    def projection_values(self):
        values = self.oauth_values()
        installation = values.get("installationId", "iori-mvp")
        data, annotations = projection_jwt_inputs(installation)
        self.add_installed_resource("ConfigMap", {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": "openbao-iori-jwt-bootstrap", "namespace": "prt-openbao",
                         "uid": fixture.UID, "resourceVersion": "1", "annotations": annotations,
                         "labels": {"app.kubernetes.io/managed-by": "Helm"}},
            "data": data,
        }, "openbao-jwt-authority")
        ca = self.server.documents[fixture.OPENBAO_CA_PATH]
        ca["metadata"].update(uid=fixture.UID, resourceVersion="1")
        digest = annotations["iori.pro-robotech.io/openbao-profile-digest"]
        revision = annotations["iori.pro-robotech.io/jwt-revision-digest"]
        trust = self.server.documents[TRUST]["data"]
        trust["proof-client.ca.crt"] = OPENBAO_CA
        trust["projection-client.ca.crt"] = OPENBAO_CA

        self.enable_fence_profile(values)
        values["proxy"]["fence"]["materialFiles"] = {}
        values["proxy"]["fence"]["walPeerUri"] = DOMAIN + "/owners/iori-wal-owner"
        values["proxy"]["fence"]["readers"] = {
            "aclController": DOMAIN + "/ns/prt-iori/sa/iori-acl-fence-reader",
            "api": DOMAIN + "/ns/prt-iori/sa/iori-api-fence-reader",
        }
        pins = self.server.documents[PUBLIC_PINS]["data"]
        for role, name, cert in (
            ("projectionProof", "iori-vault-projection-proof", "proof-to-wal"),
            ("projectionReconciler", "iori-vault-projection-reconcile", "reconcile-to-wal"),
            ("workloadFenceReadback", "iori-workload-fence-readback", "fence-to-wal"),
        ):
            values["walOwner"]["allowedCallers"][role] = {
                "uri": f"{DOMAIN}/ns/prt-iori/sa/{name}", "spkiSha256": pins[f"{cert}.spki.sha256"],
            }
        spec = self.server.documents[CLUSTER_PATH]["spec"]
        spec["managed"]["roles"].extend([
            {"name": "iori_workload_fence_reader", "login": True, "inherit": False, "disablePassword": True},
            {"name": "iori_vault_projection_proof", "login": True, "disablePassword": True,
             "inRoles": ["iori_vault_projection_reader"]},
            {"name": "iori_vault_projection_reconcile", "login": True, "disablePassword": True,
             "inRoles": ["iori_vault_projection_runtime"]},
        ])
        authority = {"origin": API, "peerUri": DOMAIN + "/owners/iori-api-projection"}
        projection = {"enabled": True, "image": PROJECTION_IMAGE, "sourceRevision": fixture.REVISION}
        signer = {"issuer": "iori-projection-proof", "keyId": "installation-v1"}
        for mode in ("proof", "reconcile"):
            config = {
                "version": 1, "installationId": installation, "timeout": "3s", "candidateAuthority": authority,
                "vault": {"origin": OPENBAO, "kvMount": "iori-kv", "profileDigest": digest,
                          "openBao": {"authMount": "iori-kind", "role": "kaname", "revisionDigest": revision}},
                "wal": {"profile": "kind-single-node", "timeout": "3s",
                        "owner": {"origin": WAL, "peerUri": DOMAIN + "/owners/iori-wal-owner"}},
            }
            if mode == "proof":
                config["proof"] = {"callers": [DOMAIN + "/api/vault-projection-proof"],
                                   "audience": "iori-kind-vault-projection", "signingKey": signer}
            else:
                config["runtimeBindingAuthority"] = authority
                config["nativeWorkloads"] = {
                    "subjectTokenAudience": "urn:iori:workload",
                    "fence": {"peerUri": DOMAIN + "/owners/iori-workload-fence-readback"},
                    "render": {"readOnlyRootFilesystem": True},
                }
            projection[mode] = {"configurationJSON": json.dumps(config), "materialFiles": {}, "materialBinaryFiles": {}}
        values["vaultProjection"] = projection

        files = values["api"]["materialFiles"]
        api = json.loads(files["config.json"])
        old_issuer = api["runtime"]["kanameIssuer"]
        api["runtime"]["kanameIssuer"] = KANAME
        api["runtime"]["workloadEnrollment"] = {"clusterId": values["proxy"]["fence"]["clusterId"]}
        for purpose, profile in api["cliLogin"].items():
            kaname = profile["kaname"]
            kaname.update(issuer=KANAME, origin=KANAME)
            if purpose == "registration":
                kaname["audience"] = KANAME
        api["vaultProjectionAuthority"] = {"nativeWorkloads": {
            "callerUri": DOMAIN + "/ns/prt-iori/sa/iori-acl-runtime-reader",
            "proofCallerUri": DOMAIN + "/ns/prt-iori/sa/iori-proof-runtime-reader",
        }}
        files["config.json"] = json.dumps(api)
        kaname_config = self.server.documents["/api/v1/namespaces/prt-kaname/configmaps/kaname-config"]["data"]
        allowed = yaml.safe_load(kaname_config["config.yaml"])
        audiences = allowed["authn"]["interactive-client"]["allowed-audiences"]
        audiences[audiences.index(old_issuer)] = KANAME
        kaname_config["config.yaml"] = yaml.safe_dump(allowed)

        route = json.loads(values["vaultRoute"]["configurationJSON"])
        route["kanameIssuer"] = KANAME
        route["vault"]["profileDigest"] = digest
        route["vault"]["openBao"]["revisionDigest"] = revision
        route["projection"]["key"].update(signer)
        values["vaultRoute"]["configurationJSON"] = json.dumps(route)
        return values

    def test_v2_projections_use_cert_manager_and_controller_readback(self):
        values = self.projection_values()
        self.server.requests.clear()
        docs = self.render(values, release="iori")
        self.assertFalse([(kind, name) for kind, name in docs if kind == "Secret"])
        self.assertFalse([path for path in self.server.requests if "/secrets/" in path])
        self.assertFalse([name for _, name in docs if "projection-readback" in name])
        self.assertFalse(docs["ConfigMap", PROFILE].get("data"))
        self.assertNotIn(("Deployment", "iori-vault-projection-proof"), docs)
        self.assertEqual(docs["Service", "iori-vault-projection-proof"]["spec"]["selector"]["app.kubernetes.io/name"], "iori-proxy")

        for mode, workload, volume in (
            ("proof", "iori-proxy", "vault-projection-proof"), ("reconcile", "iori-acl-controller", "material"),
        ):
            with self.subTest(mode=mode):
                pod = docs["Deployment", workload]["spec"]["template"]["spec"]
                self.assertFalse(any(init["name"] == "openbao-readback" for init in pod.get("initContainers", ())))
                volumes = {item["name"]: item for item in pod["volumes"]}
                self.assertFalse(any(name.startswith("verifier-") for name in volumes))
                self.assertEqual(volumes["openbao-readback"]["configMap"]["items"], [{"key": "profile.json", "path": "profile.json"}])
                self.assertEqual(volumes["openbao-readback"]["configMap"]["name"], PROFILE)
                if mode == "reconcile":
                    self.assertFalse(volumes["openbao-readback"]["configMap"].get("optional", False))
                sources = volumes[volume]["projected"]["sources"]
                material = docs["ConfigMap", sources[0]["configMap"]["name"]]
                self.assertTrue(material["immutable"])
                config = json.loads(material["data"]["config.json"])
                vault = config["vault"]
                self.assertEqual(vault["openBaoReadbackFile"], "/run/iori/openbao-readback/profile.json")
                self.assertEqual(vault["openBaoReadbackSubjects"], [])
                self.assertEqual(vault["openBao"]["humanTokenPolicies"]["clientId"], "")
                files = {item["path"]: (kind, ref["name"], item["key"])
                         for source in sources for kind, ref in source.items()
                         if kind in {"secret", "configMap"} for item in ref["items"]}
                prefix = f"/run/iori/vault-projection-{mode}"
                self.assertEqual(vault["openBaoCertificateAuth"]["issuerCAFile"], prefix + "/projection-client.ca.crt")
                self.assertEqual(files["projection-client.ca.crt"], (
                    "configMap", "bao-certificates-trust", "projection-client.ca.crt",
                ))
                for field, purpose in (("metadata", "metadata"), ("profileRead", "profile")):
                    role = f"iori-projection-{mode}-{purpose}"
                    credential = vault["openBaoCertificateAuth"][field]
                    self.assertEqual(credential, {"role": role, "policy": role,
                                                 "certificateFile": f"{prefix}/{purpose}.crt",
                                                 "keyFile": f"{prefix}/{purpose}.key"})
                    self.assertEqual(files[purpose + ".key"], ("secret", f"tls-{role}", "tls.key"))
                    self.assertNotIn(purpose + ".key", material["data"])
                self.assertIsNone(urlsplit(material["data"]["projection.dsn"]).password)
                self.assertEqual(files["postgres-client.key"], ("secret", f"tls-iori-postgres-vault-projection-{mode}", "tls.key"))
                if mode == "proof":
                    self.assertEqual(files["vault-projection-proof-signing.seed"], ("secret", "tls-vault-projection-proof-signing", "tls.key"))
                else:
                    self.assertEqual(files["human-primary-client-id"], ("configMap", "iori-api-oauth-primary-receipt", "client-id"))
                    self.assertEqual(json.loads(material["data"]["catalog.json"]), {"version": 1, "subjects": []})

    def test_v2_rejects_inline_credentials_and_wrong_certificate_paths(self):
        values = self.projection_values()
        bad = deepcopy(values)
        bad["vaultProjection"]["proof"]["materialFiles"] = {"metadata.key": "inline-fixture-key"}
        self.render(bad, release="iori", expected="OpenBao vaultProjection.proof requires projected certificates")
        bad = deepcopy(values)
        profile = bad["vaultProjection"]["reconcile"]
        config = json.loads(profile["configurationJSON"])
        config["wal"]["owner"]["tls"] = {"keyFile": "/run/iori/vault-projection-proof/proof-to-wal.key"}
        profile["configurationJSON"] = json.dumps(config)
        self.render(bad, release="iori", expected="requires the exact projected mTLS identity for wal")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(BaoProjectionTests(name) for name in loader.getTestCaseNames(BaoProjectionTests)
                              if name in BaoProjectionTests.__dict__)


if __name__ == "__main__":
    unittest.main()
