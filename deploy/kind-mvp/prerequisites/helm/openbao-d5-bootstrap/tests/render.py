# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import base64
import copy
import hashlib
import importlib.util
import json
from http.server import ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from unittest import mock

import yaml


CHART = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHART / "files"))
sys.path.insert(0, str(CHART.parents[3] / "iori" / "tests"))
import proxy as kubernetes_fixture

SLOT = "iori-prj-v1-" + "a" * 64
WORKLOAD_POLICY_PATH = "sys/policies/acl/iori-workload-v1-soc*"
PROFILE_PATHS = {path: {"capabilities": ["read"]} for mount in ("iori-kind", "iori-workload") for path in (
    f"sys/mounts/auth/{mount}", f"auth/{mount}/config", f"auth/{mount}/role/kaname",
)}
ENTITY = "f0112300-62ae-44f4-89b5-7309213cdb17"
ALIAS = "e0112300-62ae-44f4-89b5-7309213cdb17"
INSTALLATION = "kind-example"
HUMAN_POLICY_PATH = f"sys/policies/acl/iori-human-v1-{hashlib.sha256(INSTALLATION.encode()).hexdigest()}-usr*"
PROFILE = "sha256:" + "b" * 64
JWT_SUB = "usr-CaseSensitive"
SUBJECT = "user:" + JWT_SUB
NATIVE_SLOT = "iori-prj-v1-" + hashlib.sha256("\0".join((INSTALLATION, PROFILE, SUBJECT)).encode()).hexdigest()
NATIVE_ENTITY = "iori-projection-subject-" + hashlib.sha256(SUBJECT.encode()).hexdigest()
spec = importlib.util.spec_from_file_location("verify_projection", CHART / "files" / "verify-projection.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def certificate_pair(temp, name, ca=False):
    certificate, key = temp / (name + ".crt"), temp / (name + ".key")
    extensions = ["-addext", "basicConstraints=critical,CA:TRUE"] if ca else [
        "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=clientAuth",
    ]
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-noenc", "-days", "1", "-subj", f"/CN={name}", *extensions,
                    "-out", str(certificate), "-keyout", str(key)], check=True, capture_output=True, timeout=10)
    return certificate.read_text(), key.read_text()


def projection_values(temp):
    certs = {}
    for workload in ("proof", "reconcile"):
        for suffix, field in (("metadata", "Metadata"), ("profile", "ProfileRead")):
            name = f"iori-projection-{workload}-{suffix}"
            certs[workload + field], _ = certificate_pair(temp, name)
    return {"enabled": True, "certificates": certs, "subjects": [{"policy": SLOT, "entityId": ENTITY, "aliasId": ALIAS}]}


def certificate_objects(namespace, role, cert, key=None, ca=False):
    name = f"iori-kind-{role}"
    issuer = "iori-kind-selfsigned" if ca else "iori-kind-openbao-projection-client-ca"
    data = {"tls.crt": base64.b64encode(cert.encode()).decode()}
    if key is not None:
        data["tls.key"] = base64.b64encode(key.encode()).decode()
    return {
        f"/apis/cert-manager.io/v1/namespaces/{namespace}/certificates/{name}": {
            "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
            "metadata": {"name": name, "namespace": namespace, "uid": kubernetes_fixture.UID, "generation": 1,
                         "labels": {"app.kubernetes.io/managed-by": "Helm"}, "annotations": {
                             "meta.helm.sh/release-name": "iori-kind-certificates",
                             "meta.helm.sh/release-namespace": namespace,
                         }},
            "spec": {"secretName": name, "commonName": role, "isCA": ca,
                     "issuerRef": {"name": issuer, "kind": "Issuer", "group": "cert-manager.io"}},
            "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]},
        },
        f"/api/v1/namespaces/{namespace}/secrets/{name}": {
            "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls", "data": data,
            "metadata": {"name": name, "namespace": namespace, "uid": "20000000-1234-4234-8234-000000000000",
                         "annotations": {"cert-manager.io/certificate-name": name, "cert-manager.io/issuer-name": issuer,
                                         "cert-manager.io/issuer-kind": "Issuer", "cert-manager.io/issuer-group": "cert-manager.io",
                                         "iori.pro-robotech.io/certificate-role": role,
                                         "iori.pro-robotech.io/certificate-release": "iori-kind-certificates",
                                         "iori.pro-robotech.io/certificate-namespace": namespace}},
        },
    }


def render_chart(release, *arguments, chart=CHART, documents=None):
    with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), kubernetes_fixture.Fixture) as server:
        temp = Path(directory)
        server.documents = kubernetes_fixture.kube_documents()
        role = "iori-projection-install-readback"
        cert, key = certificate_pair(temp, role)
        server.documents.update(certificate_objects("prt-iori", role, cert, key))
        server.documents.update(documents or {})
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            kubeconfig = temp / "kubeconfig"
            kubeconfig.write_text(yaml.safe_dump({
                "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
                "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{server.server_port}"}}],
                "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
                "users": [{"name": "fixture", "user": {}}],
            }))
            kubeconfig.chmod(0o600)
            return subprocess.run(["helm", "template", release, str(chart), "-n", "prt-openbao",
                                   "--kubeconfig", str(kubeconfig), "--dry-run=server", "--disable-openapi-validation", *arguments],
                                  text=True, capture_output=True, timeout=25)
        finally:
            server.shutdown()
            thread.join()


def rendered_policy(initializer, role):
    request = initializer.split(f'request "{role}_policy" {{', 1)[1].split('request "', 1)[0]
    for line in request.splitlines():
        key, _, data = line.strip().partition(" = ")
        if key in ("policy", "template") and data.startswith('"'):
            return json.loads(json.loads(data))["path"]
    raise AssertionError(f"missing ACL document for {role}")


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
    def test_kind_bootstrap_requires_cert_manager_objects(self):
        for release, chart, message in (
            ("openbao-jwt-authority", CHART.parent / "openbao-jwt-bootstrap", "requires the Ready Helm-owned Kaname serving CA Certificate"),
            ("openbao-d5-bootstrap", CHART, "requires Ready Helm-owned Certificate prt-kaname/iori-kind-kaname-server-ca"),
        ):
            with self.subTest(release=release):
                result = subprocess.run(["helm", "template", release, str(chart), "-n", "prt-openbao",
                                         "--set", "kindMaterials=true", "--dry-run=client"],
                                        text=True, capture_output=True, timeout=15)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_kind_bootstrap_uses_the_installed_jwt_profiles_and_ordered_requests(self):
        roles = ("iori-projection-proof-metadata", "iori-projection-proof-profile",
                 "iori-projection-reconcile-metadata", "iori-projection-reconcile-profile")
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            ca, _ = certificate_pair(temp, "kaname-server-ca", ca=True)
            documents = certificate_objects("prt-kaname", "kaname-server-ca", ca, ca=True)
            for role in roles:
                cert, _ = certificate_pair(temp, role)
                documents.update(certificate_objects("prt-iori", role, cert))

            jwt, = self.objects(render_chart("openbao-jwt-authority", "--set", "kindMaterials=true",
                                             chart=CHART.parent / "openbao-jwt-bootstrap", documents=documents)).values()
            jwt_requests = json.loads(jwt["data"]["bootstrap-requests.json"])
            self.assertEqual([entry["path"] for entry in jwt_requests], [
                "sys/auth/iori-kind", "sys/auth/iori-workload", "auth/iori-kind/config", "auth/iori-workload/config",
                "auth/iori-workload/role/kaname",
            ])
            for config in (jwt_requests[2]["data"], jwt_requests[3]["data"]):
                self.assertEqual(config, json.loads(jwt["data"]["jwt-config.json"]) | {"skip_jwks_validation": True})
            self.assertEqual(jwt_requests[4]["data"], json.loads(jwt["data"]["jwt-workload-role.json"]))
            jwt["metadata"].update(uid=kubernetes_fixture.UID, labels={"app.kubernetes.io/managed-by": "Helm"})
            annotations = jwt["metadata"]["annotations"]
            annotations.update({"meta.helm.sh/release-name": "openbao-jwt-authority", "meta.helm.sh/release-namespace": "prt-openbao"})
            documents["/api/v1/namespaces/prt-openbao/configmaps/openbao-iori-jwt-bootstrap"] = jwt

            rendered = self.objects(render_chart("openbao-d5-bootstrap", "--set", "kindMaterials=true", documents=documents))
            data = rendered["ConfigMap", "openbao-iori-d5-bootstrap"]["data"]
            expected = json.loads(data["projection-cert-auth.json"])
            self.assertEqual(expected["profileDigest"], annotations["iori.pro-robotech.io/openbao-profile-digest"])
            requests = json.loads(data["bootstrap-requests.json"])
            expected_paths = ["sys/mounts/iori-d5-kv", "sys/auth/iori-d5-cert", "sys/auth/iori-projection-cert"]
            for role in roles:
                expected_paths += [f"sys/policies/acl/{role}", f"auth/iori-projection-cert/certs/{role}",
                                   f"identity/entity/name/{role}", "identity/entity-alias"]
            expected_paths += ["sys/policies/acl/iori-projection-install-readback",
                               "auth/iori-projection-cert/certs/iori-projection-install-readback"]
            self.assertEqual([entry["path"] for entry in requests], expected_paths)
            for index, role in enumerate(roles):
                acl, cert, entity, alias = requests[3 + 4 * index:7 + 4 * index]
                policy = json.loads(acl["data"]["policy"])["path"]
                if role.endswith("-profile"):
                    self.assertEqual(policy["identity/lookup/entity"]["allowed_parameters"]["alias_mount_accessor"],
                                     ["{{iori:auth-accessor:iori-kind}}"])
                else:
                    self.assertNotIn("identity/lookup/entity", policy)
                self.assertEqual(cert["data"]["allowed_common_names"], [role])
                self.assertEqual(entity["data"]["policies"], [])
                self.assertEqual(alias["data"], {"name": role, "canonical_id": "{{iori:entity-id:" + role + "}}",
                                                "mount_accessor": "{{iori:auth-accessor:iori-projection-cert}}"})
            self.assertNotIn("PRIVATE KEY", data["bootstrap-requests.json"])

            annotations["iori.pro-robotech.io/openbao-workload-profile-digest"] = "sha256:" + "0" * 64
            invalid = render_chart("openbao-d5-bootstrap", "--set", "kindMaterials=true", documents=documents)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("requires matching digests", invalid.stderr)

    def test_openbao_first_start_mounts_the_shamir_bootstrap(self):
        prereq = CHART.parents[1]
        args = ["helm", "template", "openbao", str(CHART.parent / "openbao-0.30.8.tgz"), "-n", "prt-openbao",
                "-f", str(prereq / "openbao.yaml"), "-f", str(prereq / "openbao-kind.yaml"),
                "-f", str(CHART / "openbao-values.yaml"), "--set-string"]
        image = "registry.example.test/iori-adapter@sha256:" + "a" * 64
        result = subprocess.run([*args, f"ioriAdapterImage={image}"], text=True, capture_output=True, timeout=15)
        resources = self.objects(result)
        statefulset = resources["StatefulSet", "openbao"]["spec"]
        self.assertEqual(statefulset["updateStrategy"]["type"], "RollingUpdate")
        pod = statefulset["template"]["spec"]
        install, = [container for container in pod["initContainers"] if container["name"] == "install-openbao-hook"]
        self.assertEqual(install["image"], image)
        self.assertEqual(install["args"], ["install-openbao-hook"])
        self.assertEqual(install["volumeMounts"], [{"name": "iori-hook", "mountPath": "/var/run/iori/hook"}])
        server, = [container for container in pod["containers"] if container["name"] == "openbao"]
        self.assertEqual(server["lifecycle"]["postStart"]["exec"]["command"],
                         ["/var/run/iori/hook/iori-adapter", "openbao-post-start"])
        mounts = {volume["name"]: volume for volume in server["volumeMounts"]}
        self.assertEqual(mounts["iori-hook"], {"name": "iori-hook", "mountPath": "/var/run/iori/hook", "readOnly": True})
        self.assertNotIn("bootstrap", mounts)
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertIn("emptyDir", volumes["iori-hook"])
        self.assertNotIn("seal-key", volumes)
        self.assertNotIn("bootstrap", volumes)
        self.assertEqual(resources["ClusterRole", "prt-openbao-token-review"]["rules"], [{
            "apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"],
        }])
        self.assertEqual(resources["ClusterRoleBinding", "prt-openbao-token-review"]["subjects"], [
            {"kind": "ServiceAccount", "namespace": "prt-openbao", "name": "openbao"},
        ])

        tag_only = subprocess.run([*args, "ioriAdapterImage=registry.example.test/iori-adapter:latest"],
                                  text=True, capture_output=True, timeout=15)
        self.assertNotEqual(tag_only.returncode, 0)
        self.assertIn("ioriAdapterImage must be pinned by digest", tag_only.stderr)

    def objects(self, render):
        self.assertEqual(render.returncode, 0, render.stderr)
        return {(item["kind"], item["metadata"]["name"]): item for item in yaml.safe_load_all(render.stdout) if item}

    def test_default_only_prepares_database_mounts(self):
        resources = self.objects(render_chart("openbao-d5-bootstrap"))
        bootstrap, = resources.values()
        self.assertEqual(set(bootstrap["data"]), {"iori-d5.hcl", "bootstrap-requests.json"})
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
            for module in ("verify-projection.py", "verify_jwt_profile.py"):
                self.assertEqual(bootstrap["data"][module], (CHART / "files" / module).read_text().rstrip("\n"))
            prepared = json.loads(bootstrap["data"]["projection-cert-auth.json"])
            verify.check_subject_inventory(prepared)
            pubkeys = set()
            for workload, roles in prepared["workloads"].items():
                allowed = ["read"] if workload == "proof" else ["read", "create", "update"]
                self.assertEqual(roles["metadata"]["paths"], {
                    f"sys/policies/acl/{SLOT}": {"capabilities": allowed},
                    WORKLOAD_POLICY_PATH: {"capabilities": allowed},
                    f"identity/entity/id/{ENTITY}": {"capabilities": ["read"]},
                    f"identity/entity-alias/id/{ALIAS}": {"capabilities": ["read"]},
                })
                self.assertEqual(roles["profileRead"]["paths"], PROFILE_PATHS)
                for purpose, profile in roles.items():
                    self.assertEqual(rendered_policy(bootstrap["data"]["iori-d5.hcl"], profile["role"]),
                                     profile["paths"])
                    pubkeys.add(verify.check_leaf(profile["certificate"], profile["commonName"]))
                    self.check_certificate_readback(workload, purpose, profile)
            self.assertEqual(len(pubkeys), 4)
            self.assertNotIn(verify.check_leaf(prepared["verifier"]["certificate"].strip(),
                                               prepared["verifier"]["commonName"]), pubkeys)
            verifier_paths = rendered_policy(bootstrap["data"]["iori-d5.hcl"], prepared["verifier"]["role"])
            self.assertNotIn(WORKLOAD_POLICY_PATH, verifier_paths)
            for path in PROFILE_PATHS:
                self.assertEqual(verifier_paths[path]["capabilities"], ["read"])
                self.assertIn("expiration", verifier_paths[path])
            self.assertEqual(len({rule["expiration"] for rule in verifier_paths.values()}), 1)

            broad = copy.deepcopy(prepared)
            broad["workloads"]["reconcile"]["metadata"]["paths"][f"identity/entity-alias/id/{ALIAS}"] = {
                "capabilities": ["update"],
            }
            with self.assertRaises(verify.Failure):
                verify.check_subject_inventory(broad)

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

    def test_closed_bootstrap_allows_only_workload_acl_metadata_and_exact_profile_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            inputs = projection_values(temp)
            inputs.update(closedBootstrap=True, installationId=INSTALLATION, profileDigest=PROFILE, subjects=[], groupIds=[])
            values = temp / "values.yaml"
            values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs}))
            resources = self.objects(render_chart("openbao-d5-bootstrap", "-f", str(values)))
            data = resources["ConfigMap", "openbao-iori-d5-bootstrap"]["data"]
            expected = json.loads(data["projection-cert-auth.json"])
            self.assertEqual({key: expected[key] for key in ("closedBootstrap", "installationId", "profileDigest", "subjects")},
                             {"closedBootstrap": True, "installationId": INSTALLATION, "profileDigest": PROFILE, "subjects": {}})
            self.assertNotIn("projection_subject_jwt_mount", data["iori-d5.hcl"])
            self.assertNotIn("iori_subject_id", data["iori-d5.hcl"])
            for workload, roles in expected["workloads"].items():
                allowed = ["read"] if workload == "proof" else ["read", "create", "update"]
                self.assertEqual(roles["metadata"]["paths"], {WORKLOAD_POLICY_PATH: {"capabilities": allowed}})
                self.assertEqual(roles["profileRead"]["paths"], PROFILE_PATHS)
                for purpose, role in roles.items():
                    self.assertEqual(rendered_policy(data["iori-d5.hcl"], role["role"]), role["paths"])
                    self.check_certificate_readback(workload, purpose, role)

            for changed, message in (
                ({"closedBootstrap": False}, "empty projection subjects require"),
                ({"closedBootstrap": "true"}, "requires an explicit boolean mode"),
                ({"closedBootstrap": False, "humanIdentityLookup": True}, "humanIdentityLookup requires closedBootstrap"),
                ({"humanIdentityLookup": "true"}, "humanIdentityLookup must be a boolean"),
                ({"enabled": False, "humanIdentityLookup": True}, "humanIdentityLookup requires enabled"),
                ({"humanRoleActivation": True}, "humanRoleActivation requires humanIdentityLookup"),
                ({"humanRoleActivation": "true"}, "humanRoleActivation must be a boolean"),
                ({"subjects": [{"subjectId": SUBJECT, "jwtSub": JWT_SUB}]}, "requires empty subjects and groupIds"),
                ({"groupIds": [ENTITY]}, "requires empty subjects and groupIds"),
                ({"installationId": ""}, "requires the Iori installationId and profileDigest"),
                ({"profileDigest": "profile"}, "requires the Iori installationId and profileDigest"),
            ):
                with self.subTest(changed=changed):
                    values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs | changed}))
                    rejected = render_chart("openbao-d5-bootstrap", "-f", str(values))
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertIn(message, rejected.stderr)

        for changed in ({"closedBootstrap": False}, {"subjects": [SUBJECT]}, {"subjects": None},
                        {"subjects": {SUBJECT: {"jwtSub": JWT_SUB}}}):
            with self.subTest(changed=changed), self.assertRaises(verify.Failure):
                verify.check_subject_inventory(expected | changed)
        missing_subjects = {key: value for key, value in expected.items() if key != "subjects"}
        with self.assertRaises(verify.Failure):
            verify.check_subject_inventory(missing_subjects)
        verify.check_subject_inventory(expected)
        for workload, purpose, path, capabilities in (
            ("reconcile", "metadata", "sys/policies/acl/iori-workload-v1-*", ["read", "create", "update"]),
            ("reconcile", "metadata", f"identity/entity/id/{ENTITY}", ["update"]),
            ("reconcile", "metadata", WORKLOAD_POLICY_PATH, ["read", "create", "update", "delete"]),
            ("proof", "metadata", WORKLOAD_POLICY_PATH, ["read", "update"]),
            ("proof", "profileRead", "auth/iori-workload/role/*", ["read"]),
            ("reconcile", "profileRead", "auth/iori-workload/role/kaname", ["update"]),
        ):
            broad = copy.deepcopy(expected)
            broad["workloads"][workload][purpose]["paths"][path] = {"capabilities": capabilities}
            with self.subTest(workload=workload, purpose=purpose, path=path), self.assertRaises(verify.Failure):
                verify.check_subject_inventory(broad)

        mount = {"accessor": "auth_cert_fixture", "type": "cert", "local": False,
                 "config": {"case_sensitive_alias": True, "token_type": "service"}}
        roles = [{"entityId": str(index)} for index in range(4)]
        for human in ({}, {"humanTokenPolicies": {"installationId": INSTALLATION, "clientId": "vault-client"}}):
            with self.subTest(human=bool(human)):
                with mock.patch.object(verify, "verifier_login", return_value="fixture"), \
                        mock.patch.object(verify.verify_jwt_profile, "verify_local", return_value=("auth_jwt_fixture", "auth_jwt_workload")), \
                        mock.patch.object(verify, "check_role", side_effect=roles) as checked, \
                        mock.patch.object(verify, "request", side_effect=[{"data": mount}, None]) as request:
                    with self.assertRaisesRegex(verify.Failure, "lookup and JWT profile must be enabled together"):
                        verify.verify_openbao(expected | {"humanIdentityLookup": not bool(human)}, None,
                                              b"fixture", "a" * 64, jwt_expected=human)
                    projection = copy.deepcopy(expected)
                    if human:
                        projection["humanIdentityLookup"] = True
                        for pair in projection["workloads"].values():
                            paths = pair["metadata"]["paths"]
                            paths[HUMAN_POLICY_PATH] = paths[WORKLOAD_POLICY_PATH]
                    profile = verify.verify_openbao(projection, None, b"fixture", "a" * 64, jwt_expected=human)
                self.assertEqual(checked.call_count, 4)
                self.assertEqual([call.args[3:5] for call in request.call_args_list], [
                    ("GET", "/v1/sys/mounts/auth/iori-projection-cert"), ("POST", "/v1/auth/token/revoke-self"),
                ])
                for call in checked.call_args_list:
                    _, prepared, workload, purpose, _ = call.args
                    paths = dict(projection["workloads"][workload][purpose]["paths"])
                    if human and purpose == "profileRead":
                        paths["identity/lookup/entity"] = {
                            "capabilities": ["update"], "required_parameters": ["alias_mount_accessor", "alias_name"],
                            "allowed_parameters": {"alias_mount_accessor": ["auth_jwt_fixture"], "alias_name": ["usr*"]},
                        }
                        self.check_certificate_readback(workload, purpose, prepared)
                    self.assertEqual(prepared["paths"], paths)
        self.assertEqual({key: profile[key] for key in ("installationId", "profileDigest", "jwtMountAccessor",
                                                        "jwtWorkloadMountAccessor", "subjects")},
                         {"installationId": INSTALLATION, "profileDigest": PROFILE,
                          "jwtMountAccessor": "auth_jwt_fixture", "jwtWorkloadMountAccessor": "auth_jwt_workload",
                          "subjects": {}})

    def test_human_identity_lookup_uses_the_native_user_mount_response(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            inputs = projection_values(temp)
            inputs.update(closedBootstrap=True, humanIdentityLookup=True, installationId=INSTALLATION,
                          profileDigest=PROFILE, subjects=[], groupIds=[])
            values = temp / "values.yaml"
            values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs}))
            resources = self.objects(render_chart("openbao-d5-bootstrap", "-f", str(values)))
        data = resources["ConfigMap", "openbao-iori-d5-bootstrap"]["data"]
        expected = json.loads(data["projection-cert-auth.json"])
        self.assertIs(expected["humanIdentityLookup"], True)
        initializer = data["iori-d5.hcl"]
        request = initializer.split('request "projection_subject_jwt_mount" {', 1)[1].split('}', 1)[0]
        self.assertIn('operation = "read"', request)
        self.assertIn('path = "sys/mounts/auth/iori-kind"', request)
        self.assertNotIn("iori_subject_id", initializer)
        for workload, roles in expected["workloads"].items():
            metadata, reader = roles["metadata"], roles["profileRead"]
            capabilities = ["read", "create", "update"] if workload == "reconcile" else ["read"]
            self.assertEqual(metadata["paths"], {
                WORKLOAD_POLICY_PATH: {"capabilities": capabilities},
                HUMAN_POLICY_PATH: {"capabilities": capabilities},
            })
            self.assertEqual(rendered_policy(initializer, metadata["role"]), metadata["paths"])
            self.assertEqual(reader["paths"], PROFILE_PATHS)
            self.assertEqual(rendered_policy(initializer, reader["role"]), PROFILE_PATHS | {"identity/lookup/entity": {
                "capabilities": ["update"], "required_parameters": ["alias_mount_accessor", "alias_name"],
                "allowed_parameters": {"alias_name": ["usr*"], "alias_mount_accessor": [
                    "{{ .responses.iori_projection_certificates.projection_subject_jwt_mount.data.accessor }}",
                ]},
            }})
        verifier_paths = rendered_policy(initializer, expected["verifier"]["role"])
        self.assertNotIn("identity/lookup/entity", verifier_paths)
        self.assertNotIn(HUMAN_POLICY_PATH, verifier_paths)
        self.assertEqual(verifier_paths[verify.verify_jwt_profile.HUMAN_ROLE_PATH]["capabilities"], ["read"])
        verify.check_subject_inventory(expected)

        for workload, path, capabilities in (
            ("proof", HUMAN_POLICY_PATH, None),
            ("proof", HUMAN_POLICY_PATH, ["read", "update"]),
            ("reconcile", HUMAN_POLICY_PATH, ["read", "create", "update", "delete"]),
            ("reconcile", HUMAN_POLICY_PATH.removesuffix("usr*") + "*", ["read", "create", "update"]),
            ("reconcile", "sys/policies/acl/iori-human-v1-*", ["read", "create", "update"]),
        ):
            changed = copy.deepcopy(expected)
            paths = changed["workloads"][workload]["metadata"]["paths"]
            del paths[HUMAN_POLICY_PATH]
            if capabilities is not None:
                paths[path] = {"capabilities": capabilities}
            with self.subTest(workload=workload, path=path, capabilities=capabilities), self.assertRaises(verify.Failure):
                verify.check_subject_inventory(changed)
        with self.assertRaises(verify.Failure):
            verify.check_subject_inventory(expected | {"installationId": "other-installation"})

    def test_deferred_human_role_is_created_only_when_absent(self):
        jwt = verify.verify_jwt_profile
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            inputs = projection_values(temp)
            inputs.update(closedBootstrap=True, humanIdentityLookup=True, humanRoleActivation=True,
                          installationId=INSTALLATION, profileDigest=PROFILE, subjects=[], groupIds=[])
            values = temp / "values.yaml"
            values.write_text(yaml.safe_dump({"projectionCertificateAuth": inputs}))
            resources = self.objects(render_chart("openbao-d5-bootstrap", "-f", str(values)))
        data = resources["ConfigMap", "openbao-iori-d5-bootstrap"]["data"]
        expected = json.loads(data["projection-cert-auth.json"])
        self.assertIs(expected["humanRoleActivation"], True)
        verifier_paths = rendered_policy(data["iori-d5.hcl"], expected["verifier"]["role"])
        self.assertEqual({path: acl["capabilities"] for path, acl in verifier_paths.items() if acl["capabilities"] != ["read"]},
                         {jwt.HUMAN_ROLE_PATH: ["create", "read"], "auth/token/revoke-self": ["update"]})
        self.assertRegex(verifier_paths[jwt.HUMAN_ROLE_PATH]["expiration"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        verify.check_subject_inventory(expected)
        for roles in expected["workloads"].values():
            reader = roles["profileRead"]["role"]
            self.assertEqual(rendered_policy(data["iori-d5.hcl"], reader)[jwt.HUMAN_ROLE_PATH], {"capabilities": ["read"]})

        client = "oic-00000000000000001"
        role = {"bound_claims": {"client_id": client, "kaname_principal_type": "user"}}
        prepared = {"humanRoleActivation": True, "humanTokenPolicies": {"installationId": INSTALLATION, "clientId": client},
                    "role": role}
        mount = {"accessor": "auth_cert_fixture", "type": "cert", "local": False,
                 "config": {"case_sensitive_alias": True, "token_type": "service"}}
        role_path = "/v1/" + jwt.HUMAN_ROLE_PATH
        expected_reads = [("GET", "/v1/sys/mounts/auth/iori-projection-cert"), ("GET", role_path)]
        for absent in (True, False):
            with self.subTest(absent=absent):
                replies = [{"data": mount}] + ([None, {}] if absent else []) + [{"data": role}, {}]
                with mock.patch.object(verify, "verifier_login", return_value="fixture"), \
                        mock.patch.object(jwt, "verify_local", return_value=("auth_jwt_fixture", "auth_jwt_workload")) as local, \
                        mock.patch.object(jwt, "verify_role") as verify_role, \
                        mock.patch.object(verify, "check_role", side_effect=[{"entityId": str(i)} for i in range(4)]), \
                        mock.patch.object(verify, "request", side_effect=replies) as send:
                    with self.assertRaisesRegex(verify.Failure, "JWT activation and bootstrap must match"):
                        verify.verify_openbao(expected | {"humanRoleActivation": False}, None,
                                              b"fixture", "a" * 64, jwt_expected=prepared)
                    profile = verify.verify_openbao(expected, None, b"fixture", "a" * 64, jwt_expected=prepared)
                local.assert_called_once_with(mock.ANY, prepared, defer_human_role=True)
                verify_role.assert_called_once_with(role, "iori-kind", role)
                self.assertEqual(profile["humanTokenPolicies"], prepared["humanTokenPolicies"])
                want = expected_reads + ([("POST", role_path), ("GET", role_path)] if absent else [])
                self.assertEqual([call.args[3:5] for call in send.call_args_list], want + [("POST", "/v1/auth/token/revoke-self")])
                self.assertIs(send.call_args_list[1].kwargs["allow_missing"], True)
                if absent:
                    self.assertEqual(send.call_args_list[2].kwargs["body"], role)
                    self.assertEqual(send.call_args_list[2].kwargs["status"], 204)
                    self.assertIs(send.call_args_list[3].kwargs["allow_missing"], False)

    def test_readback_requires_the_exact_subject_alias_and_empty_managed_policy(self):
        accessor = "auth_jwt_fixture"
        alias = {"id": ALIAS, "name": JWT_SUB, "canonical_id": ENTITY, "mount_accessor": accessor,
                 "mount_type": "jwt", "mount_path": "auth/iori-kind/", "local": False, "namespace_id": "root"}
        entity = {"id": ENTITY, "name": NATIVE_ENTITY, "disabled": False, "namespace_id": "root",
                  "metadata": {"iori_subject_id": SUBJECT}, "policies": [NATIVE_SLOT], "aliases": [alias.copy()]}
        policy = {"name": NATIVE_SLOT, "policy": '{"path":{}}', "version": 1, "cas_required": True}
        replies = {
            f"identity/entity/name/{NATIVE_ENTITY}": entity,
            f"identity/entity-alias/id/{ALIAS}": alias,
            f"sys/policies/acl/{NATIVE_SLOT}": policy,
        }
        expected = {"installationId": INSTALLATION, "profileDigest": PROFILE, "subjects": {
            SUBJECT: {"entityName": NATIVE_ENTITY, "jwtSub": JWT_SUB, "policy": NATIVE_SLOT},
        }}
        subjects, ids = verify.check_subjects(replies.__getitem__, expected, accessor)
        self.assertEqual(ids, {ENTITY, ALIAS})
        self.assertEqual(subjects, {SUBJECT: {"jwtSub": JWT_SUB, "policy": NATIVE_SLOT,
                                              "entityId": ENTITY, "aliasId": ALIAS}})
        for document, field, drift in (
            (alias, "name", JWT_SUB.lower()),
            (alias, "mount_accessor", "auth_jwt_neighbor"),
            (alias, "canonical_id", ALIAS),
            (entity, "aliases", [alias, alias]),
            (entity, "policies", [NATIVE_SLOT, "default"]),
            (entity, "direct_group_ids", [ALIAS]),
            (policy, "policy", '{"path":{"*":{"capabilities":["read"]}}}'),
            (policy, "version", 0),
            (policy, "version", True),
            (policy, "cas_required", False),
        ):
            with self.subTest(field=field):
                previous = document.get(field)
                document[field] = drift
                with self.assertRaises(verify.Failure):
                    verify.check_subjects(replies.__getitem__, expected, accessor)
                document[field] = previous

    def test_jwt_profile_local_readback_uses_only_openbao(self):
        jwt = verify.verify_jwt_profile
        chart = CHART.parent / "openbao-jwt-bootstrap"
        ca = "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
        result = subprocess.run(["helm", "template", "openbao-jwt-authority", str(chart), "-n", "prt-openbao",
                                 "-f", "-"], input=yaml.safe_dump({"kanameCaPem": ca}), text=True, capture_output=True)
        obj, = self.objects(result).values()
        human = json.loads(obj["data"]["jwt-role.json"])
        workload = json.loads(obj["data"]["jwt-workload-role.json"])
        self.assertEqual(workload, dict(human,
            user_claim="kaname_sa_key_id",
            bound_audiences=jwt.AUDIENCE + "/workload",
            bound_claims_type="string",
            bound_claims={"kaname_principal_type": "service_account"},
            token_policies_template_claims=True,
            token_policies=["iori-workload-v1-{{.kaname_sa_key_id}}"],
        ))
        bootstrap = obj["data"]["zz-jwt-authority.hcl"]
        mount_at = bootstrap.index('path = "sys/auth/iori-workload"')
        config_at = bootstrap.index('path = "auth/iori-workload/config"')
        role_at = bootstrap.index('path = "auth/iori-workload/role/kaname"')
        self.assertLess(mount_at, config_at)
        self.assertLess(config_at, role_at)
        self.assertRegex(bootstrap[role_at:], r'bound_claims = \{\s+kaname_principal_type = "service_account"\s+\}')
        with tempfile.TemporaryDirectory() as directory:
            for filename in ("kaname-ca.crt", "jwt-config.json", "jwt-role.json", "jwt-workload-role.json"):
                (Path(directory) / filename).write_text(obj["data"][filename])
            expected = jwt.load_expected(directory)
            workload_path = Path(directory) / "jwt-workload-role.json"
            workload_path.write_text(json.dumps(dict(workload, token_policies=["default"])))
            with self.assertRaises(jwt.Failure):
                jwt.load_expected(directory)
        mount = {"accessor": "auth_jwt_fixture", "type": "jwt", "local": False,
                 "config": {"case_sensitive_alias": True, "token_type": "service"}}
        config = dict(expected["config"], jwt_supported_algs=["ES256"])
        role = dict(expected["role"], bound_audiences=[jwt.AUDIENCE], token_policies=[], token_ttl=5,
                    token_explicit_max_ttl=5, token_max_ttl=5, token_period=0,
                    clock_skew_leeway=-1, expiration_leeway=-1, not_before_leeway=-1)
        workload_mount = dict(mount, accessor="auth_jwt_workload")
        workload_config = dict(config)
        workload_role = dict(role, user_claim="kaname_sa_key_id", bound_audiences=[jwt.AUDIENCE + "/workload"],
                             bound_claims_type="string", bound_claims={"kaname_principal_type": "service_account"},
                             token_policies_template_claims=True, token_policies=["iori-workload-v1-{{.kaname_sa_key_id}}"])
        paths = {"sys/mounts/auth/iori-kind": mount, "auth/iori-kind/config": config, "auth/iori-kind/role/kaname": role,
                 "sys/mounts/auth/iori-workload": workload_mount, "auth/iori-workload/config": workload_config,
                 "auth/iori-workload/role/kaname": workload_role}
        with mock.patch.object(jwt, "request_json", side_effect=AssertionError("local verification reached the issuer")):
            read = mock.Mock(side_effect=paths.__getitem__)
            self.assertEqual(jwt.verify_local(read, expected), ("auth_jwt_fixture", "auth_jwt_workload"))
            self.assertEqual(read.call_args_list, [mock.call(path) for path in paths])
            for document, key, bad in ((mount, "local", True), (config, "jwks_url", "https://foreign.test/jwks"),
                                       (config, "jwt_validation_pubkeys", ["foreign"]), (role, "user_claim", "email"),
                                       (role, "token_policies", ["default"]), (role, "token_max_ttl", 7),
                                       (workload_mount, "accessor", mount["accessor"]),
                                       (workload_config, "jwks_url", "https://foreign.test/jwks"),
                                       (workload_role, "bound_audiences", [jwt.AUDIENCE]),
                                       (workload_role, "bound_claims_type", "glob"),
                                       (workload_role, "bound_claims", {"kaname_principal_type": "user"}),
                                       (workload_role, "user_claim", "sub"),
                                       (workload_role, "token_policies_template_claims", False),
                                       (workload_role, "token_policies", ["default"]),
                                       (workload_role, "token_no_default_policy", False)):
                with self.subTest(key=key):
                    original = document.get(key)
                    document[key] = bad
                    with self.assertRaises(jwt.Failure):
                        jwt.verify_local(paths.__getitem__, expected)
                    document[key] = original

    def test_native_human_jwt_profile_requires_exact_client_and_policy(self):
        jwt = verify.verify_jwt_profile
        chart = CHART.parent / "openbao-jwt-bootstrap"
        ca = "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
        human = {"installationId": INSTALLATION, "clientId": "vault-fixture-client"}
        values = {"kanameCaPem": ca, "humanTokenPolicies": human}
        result = subprocess.run(["helm", "template", "openbao-jwt-authority", str(chart), "-n", "prt-openbao",
                                 "-f", "-"], input=yaml.safe_dump(values), text=True, capture_output=True)
        obj, = self.objects(result).values()
        data = obj["data"]
        role = json.loads(data["jwt-role.json"])
        workload = json.loads(data["jwt-workload-role.json"])
        want = "iori-human-v1-" + hashlib.sha256(INSTALLATION.encode()).hexdigest() + "-{{.sub}}"
        self.assertEqual(role.get("token_policies"), [want])
        self.assertEqual(role["bound_claims"], {"client_id": human["clientId"], "kaname_principal_type": "user"})
        self.assertEqual(role["bound_claims_type"], "string")
        self.assertIs(role["token_policies_template_claims"], True)
        self.assertIs(role["token_no_default_policy"], True)
        self.assertEqual(role["bound_audiences"], jwt.AUDIENCE)
        self.assertEqual(workload["bound_claims"], {"kaname_principal_type": "service_account"})
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            for filename, content in data.items():
                (fixture / filename).write_text(content)
            expected = jwt.load_expected(fixture)
            self.assertEqual(expected["humanTokenPolicies"], human)
            projection = {"installationId": INSTALLATION, "closedBootstrap": True, "subjects": {}}
            jwt.verify_human_bootstrap(expected, projection)
            for change in ({"installationId": "neighbor"}, {"closedBootstrap": False}, {"subjects": {SUBJECT: {}}}):
                with self.subTest(change=change), self.assertRaises(jwt.Failure):
                    jwt.verify_human_bootstrap(expected, dict(projection, **change))
            for change in (
                {"token_policies": ["default"]},
                {"token_policies": [want + "-extra"]},
                {"bound_claims": {"client_id": "other", "kaname_principal_type": "user"}},
                {"bound_audiences": jwt.AUDIENCE + "/other"},
                {"token_no_default_policy": False},
            ):
                with self.subTest(change=change):
                    (fixture / "jwt-role.json").write_text(json.dumps(dict(role, **change)))
                    with self.assertRaises(jwt.Failure):
                        jwt.load_expected(fixture)
            (fixture / "jwt-role.json").write_text(data["jwt-role.json"])
            (fixture / "jwt-human-token-policies.json").unlink()
            with self.assertRaises(jwt.Failure):
                jwt.load_expected(fixture)

    def test_deferred_jwt_profile_uses_only_the_ready_vault_client_id(self):
        jwt = verify.verify_jwt_profile
        chart = CHART.parent / "openbao-jwt-bootstrap"
        ca = "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
        marker = {"installationId": INSTALLATION, "deferred": True}

        def render(human):
            return subprocess.run(["helm", "template", "openbao-jwt-authority", str(chart), "-n", "prt-openbao", "-f", "-"],
                                  input=yaml.safe_dump({"kanameCaPem": ca, "humanTokenPolicies": human}),
                                  text=True, capture_output=True)

        obj, = self.objects(render(marker)).values()
        data = obj["data"]
        self.assertEqual(json.loads(data["jwt-human-token-policies.json"]), marker)
        self.assertNotIn(f'path = "{jwt.HUMAN_ROLE_PATH}"', data["zz-jwt-authority.hcl"])
        self.assertIn('path = "auth/iori-kind/config"', data["zz-jwt-authority.hcl"])
        self.assertIn('path = "auth/iori-workload/role/kaname"', data["zz-jwt-authority.hcl"])
        self.assertNotIn("bound_claims", json.loads(data["jwt-role.json"]))
        for invalid in (marker | {"clientId": "oic-00000000000000001"}, marker | {"deferred": False},
                        marker | {"deferred": "true"}, {"deferred": True}):
            with self.subTest(invalid=invalid):
                self.assertNotEqual(render(invalid).returncode, 0)

        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            for filename, content in data.items():
                (temp / filename).write_text(content)
            client_id = temp / "client-id"
            with self.assertRaisesRegex(jwt.Failure, "cannot read the enrolled Kaname Vault client ID"):
                jwt.load_expected(temp, client_id_file=client_id)
            client = "oic-00000000000000001"
            for invalid in (client + "\n", "z" + client, client.upper(), "oic-0000000000000000i", ""):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(jwt.Failure, "invalid enrolled Kaname Vault client ID"):
                    client_id.write_text(invalid)
                    jwt.load_expected(temp, client_id_file=client_id)
            client_id.write_text(client)
            expected = jwt.load_expected(temp, client_id_file=client_id)
            self.assertIs(expected["humanRoleActivation"], True)
            self.assertEqual(expected["humanTokenPolicies"], {"installationId": INSTALLATION, "clientId": client})
            self.assertEqual(expected["role"]["bound_claims"], {"client_id": client, "kaname_principal_type": "user"})
            self.assertEqual(expected["role"]["token_policies"], [
                "iori-human-v1-" + hashlib.sha256(INSTALLATION.encode()).hexdigest() + "-{{.sub}}",
            ])
            (temp / "jwt-role.json").write_text(json.dumps(expected["role"]))
            with self.assertRaisesRegex(jwt.Failure, "unexpected OpenBao human JWT role"):
                jwt.load_expected(temp, client_id_file=client_id)

    def test_live_jwt_verification_requires_pinned_discovery_and_es256_jwks(self):
        jwt = verify.verify_jwt_profile
        issuer = "https://kaname.prt-kaname.svc.cluster.local:9096"
        expected = {"config": {"bound_issuer": issuer, "jwks_ca_pem": "pinned CA"}}
        discovery = {"issuer": issuer, "authorization_endpoint": issuer + "/iam/v1/authorize",
                     "token_endpoint": issuer + "/iam/v1/token", "code_challenge_methods_supported": ["S256"]}
        coordinate = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
        key = {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
               "kid": "fixture", "x": coordinate, "y": coordinate}
        trust = mock.Mock(verify_flags=0)
        with mock.patch.object(jwt.ssl, "create_default_context", return_value=trust) as open_trust:
            with mock.patch.object(jwt, "request_json", side_effect=[discovery, {"keys": [key]}]) as request:
                jwt.verify_live(expected)
            open_trust.assert_called_once_with(cadata="pinned CA")
            self.assertEqual(request.call_args_list, [mock.call(jwt.DISCOVERY_HOST, 9096, jwt.DISCOVERY_PATH, trust),
                                                      mock.call(jwt.JWKS_HOST, 9097, jwt.JWKS_PATH, trust)])
            for observed_discovery, observed_keys in ((dict(discovery, issuer="https://foreign.test"), [key]),
                                                      (discovery, [dict(key, alg="RS256")]), (discovery, [key, key])):
                with mock.patch.object(jwt, "request_json", side_effect=[observed_discovery, {"keys": observed_keys}]):
                    with self.assertRaises(jwt.Failure):
                        jwt.verify_live(expected)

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
        if verify.HUMAN_IDENTITY_LOOKUP in profile["paths"]:
            original = copy.deepcopy(profile["paths"])
            for changes in (
                {"allowed_parameters": {"alias_mount_accessor": ["auth_jwt_*"], "alias_name": ["usr*"]}},
                {"allowed_parameters": {"alias_mount_accessor": ["auth_jwt_workload"], "alias_name": ["usr*"]}},
                {"required_parameters": ["alias_name"]},
                {"capabilities": ["update", "list"]},
            ):
                with self.subTest(changes=changes), self.assertRaises(verify.Failure):
                    broadened = copy.deepcopy(original)
                    broadened[verify.HUMAN_IDENTITY_LOOKUP].update(changes)
                    acl["policy"] = json.dumps({"path": broadened})
                    verify.check_role(replies.__getitem__, profile, workload, purpose, "auth_cert_test")
            del original[verify.HUMAN_IDENTITY_LOOKUP]
            acl["policy"] = json.dumps({"path": original})
            with self.assertRaises(verify.Failure):
                verify.check_role(replies.__getitem__, profile, workload, purpose, "auth_cert_test")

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
