# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


CHART = Path(__file__).resolve().parents[1]
ROLE = "openbao-iori-projection-cert-profile"
SLOT = "iori-prj-v1-" + "a" * 64
ENTITY = "f0112300-62ae-44f4-89b5-7309213cdb17"
ALIAS = "e0112300-62ae-44f4-89b5-7309213cdb17"
spec = importlib.util.spec_from_file_location("verify_projection", CHART / "files" / "verify-projection.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def projection_values(temp):
    certs = {}
    for workload in ("proof", "reconcile"):
        for suffix, field in (("metadata", "Metadata"), ("profile", "ProfileRead")):
            name = f"iori-projection-{workload}-{suffix}"
            cert = temp / (name + ".crt")
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ed25519", "-noenc", "-days", "1",
                            "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:FALSE",
                            "-addext", "extendedKeyUsage=clientAuth", "-out", str(cert),
                            "-keyout", str(temp / (name + ".key"))], check=True, capture_output=True)
            certs[workload + field] = cert.read_text()
    return {"enabled": True, "certificates": certs, "subjects": [{"policy": SLOT, "entityId": ENTITY, "aliasId": ALIAS}]}


def render_chart(release, *arguments):
    return subprocess.run(["helm", "template", release, str(CHART), "-n", "prt-openbao", *arguments],
                          text=True, capture_output=True)


def export_native_fixture(temp):
    temp.mkdir(mode=0o700)
    values = temp / "projection-values.yaml"
    values.write_text(yaml.safe_dump({"projectionCertificateAuth": projection_values(temp)}))
    rendered = render_chart("openbao-d5-bootstrap", "-f", str(values))
    if rendered.returncode != 0:
        raise SystemExit(rendered.stderr)
    for item in yaml.safe_load_all(rendered.stdout):
        if item["kind"] == "ConfigMap":
            (temp / "iori-d5.hcl").write_text(item["data"]["iori-d5.hcl"])
            (temp / "expected.json").write_text(item["data"]["projection-cert-auth.json"])
        elif item["kind"] == "Secret":
            verifier = temp / "verifier"
            verifier.mkdir(mode=0o700)
            for key, value in item["data"].items():
                path = verifier / key
                path.write_bytes(base64.b64decode(value, validate=True))
                path.chmod(0o600)


class ChartTest(unittest.TestCase):
    def objects(self, render):
        self.assertEqual(render.returncode, 0, render.stderr)
        return {(item["kind"], item["metadata"]["name"]): item for item in yaml.safe_load_all(render.stdout) if item}

    def test_default_only_prepares_database_mounts(self):
        resources = self.objects(render_chart("openbao-d5-bootstrap"))
        bootstrap, = resources.values()
        self.assertEqual(set(bootstrap["data"]), {"iori-d5.hcl"})
        self.assertIn('"sys/auth/iori-d5-cert"', bootstrap["data"]["iori-d5.hcl"])

    def test_projection_certificate_profiles_and_readback(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            inputs = projection_values(temp)
            values = temp / "values.yaml"
            values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs}))
            resources = self.objects(render_chart("openbao-d5-bootstrap", "-f", str(values)))
            self.assertEqual(set(resources), {("ConfigMap", "openbao-iori-d5-bootstrap"), ("Secret", "openbao-iori-projection-verifier")})
            bootstrap = resources["ConfigMap", "openbao-iori-d5-bootstrap"]
            self.assertIs(bootstrap["immutable"], True)
            self.assertNotIn("PRIVATE KEY", bootstrap["data"]["iori-d5.hcl"])
            self.assertIn('initialize "iori_projection_certificates"', bootstrap["data"]["iori-d5.hcl"])
            prepared = json.loads(bootstrap["data"]["projection-cert-auth.json"])
            pubkeys = set()
            for workload, roles in prepared["workloads"].items():
                allowed = ["read"] if workload == "proof" else ["read", "create", "update"]
                self.assertEqual(roles["metadata"]["paths"], {
                    f"sys/policies/acl/{SLOT}": {"capabilities": allowed},
                    f"identity/entity/id/{ENTITY}": {"capabilities": ["read"]},
                    f"identity/entity-alias/id/{ALIAS}": {"capabilities": ["read"]},
                })
                self.assertEqual(set(roles["profileRead"]["paths"]),
                                 {"sys/mounts/auth/iori-kind", "auth/iori-kind/config", "auth/iori-kind/role/kaname"})
                for purpose, profile in roles.items():
                    pubkeys.add(verify.check_leaf(profile["certificate"], profile["commonName"]))
                    self.check_certificate_readback(workload, purpose, profile)
            self.assertEqual(len(pubkeys), 4)
            self.assertNotIn(verify.check_leaf(prepared["verifier"]["certificate"].strip(),
                                               prepared["verifier"]["commonName"]), pubkeys)

            inputs["certificates"]["proofProfileRead"] = inputs["certificates"]["proofMetadata"]
            values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs}))
            rejected = render_chart("openbao-d5-bootstrap", "-f", str(values))
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("separate public certificates", rejected.stderr)

    def check_certificate_readback(self, workload, purpose, profile):
        name = profile["role"]
        alias = {"id": ALIAS, "name": name, "canonical_id": ENTITY, "mount_accessor": "auth_cert_test",
                 "mount_type": "cert", "mount_path": "auth/iori-projection-cert/", "local": False}
        role = {"certificate": profile["certificate"], "allowed_common_names": [name], "token_policies": [name],
                "token_type": "service", "token_no_default_policy": True, "token_ttl": 30, "token_max_ttl": 30,
                "token_explicit_max_ttl": 30}
        entity = {"id": ENTITY, "name": name, "disabled": False, "aliases": [alias],
                  "metadata": {"iori_workload": workload, "iori_purpose": purpose}}
        acl = {"name": name, "policy": json.dumps({"path": profile["paths"]})}
        replies = {f"auth/iori-projection-cert/certs/{name}": role,
                   f"sys/policies/acl/{name}": acl, f"identity/entity/name/{name}": entity}
        public = verify.check_role(replies.__getitem__, profile, workload, purpose, "auth_cert_test")
        self.assertEqual(set(public), {"role", "policy", "entityId", "certificatePemSha256"})
        self.assertEqual(public["entityId"], ENTITY)
        for observed, key, changed in (
            (role, "token_explicit_max_ttl", 31),
            (acl, "policy", json.dumps({"path": {"*": {"capabilities": ["read", "update"]}}})),
            (entity, "policies", ["default"]),
            (alias, "mount_accessor", "auth_cert_foreign"),
        ):
            previous = observed[key] if key in observed else None
            observed[key] = changed
            with self.assertRaises(verify.Failure):
                verify.check_role(replies.__getitem__, profile, workload, purpose, "auth_cert_test")
            observed[key] = previous

    def test_verifier_only_mounts_its_credential_and_updates_named_public_result(self):
        resources = self.objects(render_chart("openbao-projection-verify", "--set", "phase=verify-projection",
                                              "--set", "projectionCertificateAuth.kubernetes.apiServerIP=10.96.0.1"))
        result = resources["ConfigMap", ROLE]
        self.assertNotIn("data", result)
        self.assertFalse(result.get("immutable"))
        self.assertEqual(result["metadata"]["labels"][verify.READY], "false")
        role = resources["Role", "openbao-projection-verify"]
        self.assertEqual(role["rules"], [{"apiGroups": [""], "resources": ["configmaps"],
                                         "resourceNames": [ROLE], "verbs": ["get", "update"]}])
        job = resources["Job", "openbao-projection-verify"]
        pod = job["spec"]["template"]["spec"]
        private = [volume["secret"]["secretName"] for volume in pod["volumes"] if "secret" in volume]
        self.assertEqual(private, ["openbao-iori-projection-verifier"])
        self.assertFalse(pod["automountServiceAccountToken"])

    def test_readback_distinguishes_wrapped_and_bare_native_policy(self):
        path = "sys/policies/acl/iori-projection-proof-metadata"
        policy = {"name": "iori-projection-proof-metadata", "policy": '{"path": {}}'}
        self.assertEqual(verify.readback_data(path, policy), policy)
        self.assertEqual(verify.readback_data(path, {"data": policy}), policy)
        with self.assertRaises(verify.Failure):
            verify.readback_data(path, {**policy, "data": policy})


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--native-fixture":
        export_native_fixture(Path(sys.argv[2]))
    else:
        unittest.main()
