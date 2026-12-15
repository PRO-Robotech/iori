# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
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
INSTALLATION = "kind-example"
PROFILE = "sha256:" + "b" * 64
JWT_SUB = "usr-CaseSensitive"
SUBJECT = "user:" + JWT_SUB
NATIVE_SLOT = "iori-prj-v1-" + hashlib.sha256("\0".join((INSTALLATION, PROFILE, SUBJECT)).encode()).hexdigest()
NATIVE_ENTITY = "iori-projection-subject-" + hashlib.sha256(SUBJECT.encode()).hexdigest()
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

    def test_derive_the_projection_policy_and_provision_the_exact_jwt_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            inputs = projection_values(temp)
            inputs.update(installationId=INSTALLATION, profileDigest=PROFILE,
                          subjects=[{"subjectId": SUBJECT, "jwtSub": JWT_SUB}])
            values = temp / "values.yaml"
            values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs}))
            resources = self.objects(render_chart("openbao-d5-bootstrap", "-f", str(values)))
            data = resources["ConfigMap", "openbao-iori-d5-bootstrap"]["data"]
            native = data["iori-d5.hcl"]
            expected = json.loads(data["projection-cert-auth.json"])
            self.assertEqual(expected["installationId"], INSTALLATION)
            self.assertEqual(expected["profileDigest"], PROFILE)
            self.assertEqual(expected["subjects"], {
                SUBJECT: {"entityName": NATIVE_ENTITY, "policy": NATIVE_SLOT, "jwtSub": JWT_SUB}})
            self.assertIn(f'policies = ["{NATIVE_SLOT}"]', native)
            self.assertIn(f'name = "{JWT_SUB}"', native)
            self.assertIn(f'iori_subject_id = "{SUBJECT}"', native)
            policy_body = native.split(f'path = "sys/policies/acl/{NATIVE_SLOT}"', 1)[1].split('request "', 1)[0]
            self.assertIn("cas = -1", policy_body)
            self.assertIn("cas_required = true", policy_body)
            for path in ("sys/mounts/auth/iori-kind", f"sys/policies/acl/{NATIVE_SLOT}",
                         f"identity/entity/name/{NATIVE_ENTITY}"):
                self.assertIn(f'path = "{path}"', native)
            for field in ("entity", "alias"):
                self.assertIn(f"{NATIVE_ENTITY.replace('-', '_')}_{field}.data.id", native)
            self.assertNotIn(ENTITY, native)
            self.assertNotIn(ALIAS, native)

            for subjects, message in (
                ([{"subjectId": SUBJECT, "jwtSub": JWT_SUB.lower()}], "exact unqualified jwtSub"),
                ([{"subjectId": SUBJECT, "jwtSub": SUBJECT}], "exact unqualified jwtSub"),
                ([{"subjectId": SUBJECT, "jwtSub": JWT_SUB, "policy": SLOT}], "exact unqualified jwtSub"),
                ([{"subjectId": SUBJECT, "jwtSub": JWT_SUB},
                  {"subjectId": "service_account:" + JWT_SUB, "jwtSub": JWT_SUB}], "must be distinct"),
            ):
                with self.subTest(subjects=subjects):
                    inputs["subjects"] = subjects
                    values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs}))
                    rejected = render_chart("openbao-d5-bootstrap", "-f", str(values))
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertIn(message, rejected.stderr)

    def test_readback_requires_the_exact_subject_alias_and_empty_managed_policy(self):
        accessor = "auth_jwt_fixture"
        alias = {"id": ALIAS, "name": JWT_SUB, "canonical_id": ENTITY, "mount_accessor": accessor,
                 "mount_type": "jwt", "mount_path": "auth/iori-kind/", "local": False, "namespace_id": "root"}
        entity = {"id": ENTITY, "name": NATIVE_ENTITY, "disabled": False, "namespace_id": "root",
                  "metadata": {"iori_subject_id": SUBJECT}, "policies": [NATIVE_SLOT], "aliases": [alias.copy()]}
        role = {"role_type": "jwt", "user_claim": "sub", "user_claim_json_pointer": False, "groups_claim": "",
                "token_no_default_policy": True, "token_policies": [], "token_policies_template_claims": False}
        policy = {"name": NATIVE_SLOT, "policy": '{"path":{}}', "version": 1, "cas_required": True}
        replies = {
            "sys/mounts/auth/iori-kind": {"accessor": accessor, "type": "jwt", "local": False,
                                         "config": {"case_sensitive_alias": True}},
            "auth/iori-kind/role/kaname": role,
            f"identity/entity/name/{NATIVE_ENTITY}": entity,
            f"identity/entity-alias/id/{ALIAS}": alias,
            f"sys/policies/acl/{NATIVE_SLOT}": policy,
        }
        expected = {"installationId": INSTALLATION, "profileDigest": PROFILE, "subjects": {
            SUBJECT: {"entityName": NATIVE_ENTITY, "jwtSub": JWT_SUB, "policy": NATIVE_SLOT},
        }}
        subjects, got_accessor, ids = verify.check_subjects(replies.__getitem__, expected)
        self.assertEqual(ids, {ENTITY, ALIAS})
        self.assertEqual(got_accessor, accessor)
        self.assertEqual(subjects, {SUBJECT: {"jwtSub": JWT_SUB, "policy": NATIVE_SLOT,
                                              "entityId": ENTITY, "aliasId": ALIAS}})
        for document, field, drift in (
            (alias, "name", JWT_SUB.lower()),
            (alias, "mount_accessor", "auth_jwt_neighbor"),
            (alias, "canonical_id", ALIAS),
            (entity, "aliases", [alias, alias]),
            (entity, "policies", [NATIVE_SLOT, "default"]),
            (entity, "direct_group_ids", [ALIAS]),
            (role, "user_claim", "email"),
            (role, "token_policies", ["default"]),
            (policy, "policy", '{"path":{"*":{"capabilities":["read"]}}}'),
            (policy, "version", 0),
            (policy, "version", True),
            (policy, "cas_required", False),
        ):
            with self.subTest(field=field):
                previous = document.get(field)
                document[field] = drift
                with self.assertRaises(verify.Failure):
                    verify.check_subjects(replies.__getitem__, expected)
                document[field] = previous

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
        for field in ("version", "cas_required"):
            with self.subTest(field=field), self.assertRaises(verify.Failure):
                verify.readback_data(path, {"data": policy, field: 1})


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--native-fixture":
        export_native_fixture(Path(sys.argv[2]))
    else:
        unittest.main()
