# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""PostgreSQL certificate and D5 admission fixtures for namespace chart tests."""

from copy import deepcopy
from functools import cache
import json
from pathlib import Path
import re
import runpy
import subprocess
from uuid import NAMESPACE_URL, uuid5


def render_fixture_namespace_chart(test, item, chart_bytes, values, *, release=None, flags=()):
    """Render to the shared test's read-only discovery and lookup API."""
    chart = Path(test.work.name) / item.archive
    chart.write_bytes(chart_bytes)
    overrides = Path(test.work.name) / "fixture-values.json"
    overrides.write_text(json.dumps(values))
    options = ["--no-hooks"] if item.domain == "envoy" else []
    return subprocess.run([
        "helm", "template", release or item.release, str(chart), "--namespace", item.namespace,
        "--kubeconfig", str(test.kubeconfig), "--dry-run=server", "--disable-openapi-validation",
        "--kube-version", "1.37.0", "--values", str(overrides), *options, *flags,
    ], text=True, capture_output=True, timeout=30, check=False)


@cache
def _d5_admission_guards():
    admission_fixture = Path(__file__).resolve().parents[1] / "deploy/platform/openbao/tests/admission/fixture.py"
    return runpy.run_path(str(admission_fixture))["render_guard_documents"]()


def install_d5_admission_guards(documents, rendered=None):
    """Supply the prior OpenBao release's live D5 guard objects to Helm lookup."""
    group = "admissionregistration.k8s.io"
    version = f"{group}/v1"
    root = f"/apis/{version}"
    kinds = {"ValidatingAdmissionPolicy": "validatingadmissionpolicies",
             "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings"}
    api = {"groupVersion": version, "version": "v1"}
    groups = documents.setdefault("/apis", {"apiVersion": "v1", "kind": "APIGroupList", "groups": []})["groups"]
    if not any(existing["name"] == group for existing in groups):
        groups.append({"name": group, "versions": [api], "preferredVersion": api})
    resources = documents.setdefault(root, {"apiVersion": "v1", "kind": "APIResourceList",
                                           "groupVersion": version, "resources": []})["resources"]
    for kind, name in kinds.items():
        if not any(existing["name"] == name for existing in resources):
            resources.append({"name": name, "kind": kind, "namespaced": False, "verbs": ["get"]})

    expected = {(doc["kind"], doc["metadata"]["name"]) for doc in _d5_admission_guards()}
    objects = {}
    for manifest in _d5_admission_guards() if rendered is None else rendered:
        kind, name = manifest["kind"], manifest["metadata"]["name"]
        if (kind, name) not in expected:
            continue
        path = f"{root}/{kinds[kind]}/{name}"
        doc = deepcopy(manifest)
        metadata = doc["metadata"]
        metadata.update({"uid": str(uuid5(NAMESPACE_URL, path)), "resourceVersion": "1"})
        metadata.setdefault("labels", {})["app.kubernetes.io/managed-by"] = "Helm"
        metadata.setdefault("annotations", {}).update({"meta.helm.sh/release-name": "openbao",
                                                        "meta.helm.sh/release-namespace": "prt-openbao"})
        if kind == "ValidatingAdmissionPolicy":
            for selector in ("namespaceSelector", "objectSelector"):
                doc["spec"]["matchConstraints"].setdefault(selector, {})
            metadata["generation"] = 1
            doc["status"] = {"observedGeneration": 1, "typeChecking": {}}
        documents[path] = objects[path] = doc
    return objects


def prepare_order_role_tls(openssl, data, postgresql):
    tls = data / "tls"
    tls.mkdir(mode=0o700)

    def issue(*args):
        subprocess.run([openssl, *args], cwd=tls, capture_output=True, check=True, timeout=10, umask=0o077)

    issue("req", "-x509", "-newkey", "ed25519", "-noenc", "-days", "1", "-subj", "/CN=iori-order-test-ca",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
          "-keyout", "ca.key", "-out", "ca.crt")
    clients = ("iori_api", "iori_controller", "iori_proxy", "iori_database_qualification", "iori_database_qualification_directory",
               "openbao_platform_controller", "iori_wal_observer")
    for name, purpose in (("localhost", "serverAuth"), *((client, "clientAuth") for client in clients)):
        extensions = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature",
                      f"extendedKeyUsage={purpose}"]
        if purpose == "serverAuth":
            extensions.append("subjectAltName=IP:127.0.0.1")
        ext_file = tls / f"{name}.ext"
        ext_file.write_text("\n".join(extensions) + "\n")
        issue("req", "-new", "-newkey", "ed25519", "-noenc", "-subj", f"/CN={name}",
              "-keyout", f"{name}.key", "-out", f"{name}.csr")
        issue("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
              "-days", "1", "-extfile", ext_file.name, "-out", f"{name}.crt")

    write_order_role_tls_rules(data, postgresql)
    with (data / "postgresql.conf").open("a") as config:
        config.write("\nssl = on\nssl_ca_file = 'tls/ca.crt'\nssl_cert_file = 'tls/localhost.crt'\n"
                     "ssl_key_file = 'tls/localhost.key'\n")
    return tls


def write_order_role_tls_rules(data, postgresql, *, controller_only=False):
    # Put proxy Pods on a distinct address while the fixture acts as controller.
    hba = ["local all postgres trust"]
    for line in postgresql["pg_hba"]:
        if controller_only:
            line = line.replace("${podselector:iori-proxy}", "127.0.0.2/32")
        if line == "hostssl iori iori_job_migration_reader 10.244.0.0/16 cert map=iori_migration_issuer":
            line = line.replace("10.244.0.0/16", "127.0.0.1/32")
        hba.append(re.sub(r"\$\{podselector:[^}]+\}", "127.0.0.1/32", line))
    (data / "pg_hba.conf").write_text("\n".join(hba) + "\n")
    (data / "pg_ident.conf").write_text("\n".join(postgresql["pg_ident"]) + "\n")


def assert_order_role_tls(test, admin, psql, port, tls, env, switch_to_qualification):
    def connect(role, statement, certificate, *, rejection=None, sslmode="verify-full"):
        credentials = {"PGSSLCERTMODE": "disable"}
        if certificate:
            credentials = {"PGSSLCERT": str(tls / f"{certificate}.crt"),
                           "PGSSLKEY": str(tls / f"{certificate}.key")}
        args = [psql, "-XwqAt", "-h", "127.0.0.1", "-p", port, "-U", role, "-d", "iori", "-v", "ON_ERROR_STOP=1"]
        result = subprocess.run(args, text=True, input=statement, capture_output=True, timeout=10,
                                env=env | credentials | {"PGSSLMODE": sslmode, "PGGSSENCMODE": "disable",
                                                         "PGSSLROOTCERT": str(tls / "ca.crt")})
        if rejection is not None:
            test.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            test.assertIn(rejection, result.stderr)
            return
        test.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.strip()

    # Application.Create reserves both the Application and its initial Environment.
    admin("""
        BEGIN;
        SET LOCAL ROLE iori_runtime;
        SET LOCAL iori.account_id = 'account';
        SET LOCAL iori.project_id = 'project';
        INSERT INTO iori.applications (account_id, project_id, application_id, name, created_at,
            creator_id, creator_kind, creator_client_id)
        VALUES ('account', 'project', 'iap-0123456789abcdefg', 'tls-app', transaction_timestamp(),
            'user:tls-fixture', 'user', 'tls-fixture');
        INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, created_at,
            creator_id, creator_kind, creator_client_id)
        VALUES ('account', 'project', 'iap-0123456789abcdefg', 'ien-123456789abcdefgh', 'tls-env',
            transaction_timestamp(), 'user:tls-fixture', 'user', 'tls-fixture');
        INSERT INTO iori.operation_receipts (account_id, project_id, application_id, environment_id, operation_id,
            idempotency_key, subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version,
            committed_at, result, owner_account_id)
        VALUES ('account', 'project', 'iap-0123456789abcdefg', 'ien-123456789abcdefgh', 'tls-create', 'tls-create',
            'user:tls-fixture', 'user', 'tls-fixture', 'kacho.cloud.iori.v1.ApplicationService.Create',
            'public', sha256('reserve'::bytea), 1, transaction_timestamp(), 'reserved', 'account');
        INSERT INTO iori.audit_events (account_id, project_id, application_id, environment_id, operation_id, request_id)
        VALUES ('account', 'project', 'iap-0123456789abcdefg', 'ien-123456789abcdefgh', 'tls-create', 'tls-create');
        SELECT iori.write_native_registration_confirmation('account', 'project', 'iap-0123456789abcdefg', '',
            'tls-confirm-app', 'tls-confirm-app', 'user:tls-fixture', 'user', 'tls-fixture',
            'kacho.cloud.iori.v1.ApplicationService.ConfirmRegistration', sha256('app'::bytea), 1,
            transaction_timestamp(), 'confirmed', 'account', transaction_timestamp(), 'tls-confirm-app');
        SELECT iori.write_native_registration_confirmation('account', 'project', 'iap-0123456789abcdefg',
            'ien-123456789abcdefgh', 'tls-confirm-env', 'tls-confirm-env', 'user:tls-fixture', 'user', 'tls-fixture',
            'kacho.cloud.iori.v1.EnvironmentService.ConfirmRegistration', sha256('env'::bytea), 1,
            transaction_timestamp(), 'confirmed', 'account', transaction_timestamp(), 'tls-confirm-env');
        COMMIT;
    """)

    directory = "iori_db_order_scope_directory"
    registrar = "iori_db_order_scope_registrar"
    scope = "'iori-mvp', 'account', 'project', 'iap-0123456789abcdefg', 'ien-123456789abcdefgh'"
    outcome, generation, writer, reader, confirmed = connect(registrar, rf"""
        SELECT * FROM iori_db_order.allocate_scope_provider_pair({scope}) \gset
        SELECT :'outcome', :'generation', :'writer_name', :'reader_name',
            iori_db_order.confirm_scope_provider_pair({scope}, :'generation', :'writer_oid', :'writer_name',
                :'reader_oid', :'reader_name');
    """, "iori_controller").split("|")
    test.assertEqual((outcome, generation, confirmed), ("ok", "1", "t"))
    test.assertRegex(writer, r"^iori_dbo_w_[0-9a-f]{48}$")
    test.assertEqual(reader, writer.replace("iori_dbo_w_", "iori_dbo_r_", 1))

    auth_query = "SELECT session_user, ssl AND client_dn IS NOT NULL FROM pg_stat_ssl WHERE pid = pg_backend_pid();"
    lookup = f"SELECT outcome, generation, writer_name, reader_name FROM iori_db_order.lookup_scope_directory({scope});"
    test.assertEqual(connect(directory, lookup, "iori_proxy").split("|")[0], "not_found")
    enrolled = connect(registrar, rf"""
        SELECT * FROM iori_db_order.allocate_scope_provider_pair({scope}) \gset
        SELECT iori_db_order.change_scope_enrollment(false, {scope}, :'generation', :'writer_oid', :'writer_name',
            :'reader_oid', :'reader_name', 'sha256:' || encode(sha256('tls-registry-test'::bytea),'hex'));
    """, "iori_controller")
    test.assertEqual(enrolled, "ok")
    test.assertEqual(connect(directory, lookup, "iori_proxy"), f"ok|1|{writer}|{reader}")
    for role, certificate in ((registrar, "iori_controller"), (directory, "iori_proxy"),
                              (writer, "iori_controller"), (reader, "iori_proxy")):
        with test.subTest(role=role, certificate=certificate):
            test.assertEqual(connect(role, auth_query, certificate), f"{role}|t")

    # A matching name requires membership, and membership requires a matching name.
    undeclared = "iori_dbo_w_" + "0" * 48
    malformed = "iori_dbo_w_unmapped"
    admin(f"""
        CREATE ROLE {undeclared} LOGIN PASSWORD NULL;
        GRANT CONNECT ON DATABASE iori TO {undeclared};
        CREATE ROLE {malformed} LOGIN PASSWORD NULL IN ROLE iori_db_order_runtime;
    """)
    certificate_rejected = "certificate authentication failed for user"
    hba_rejected = "pg_hba.conf rejects connection"
    for role, peer, other in (("iori_job_ledger", "iori_controller", "iori_proxy"),
                              ("iori_job_activation", "iori_proxy", "iori_controller"),
                              ("iori_job_plan", "iori_proxy", "iori_controller"),
                              ("iori_job_migration", "iori_proxy", "openbao_platform_controller"),
                              ("iori_job_migration_reader", "openbao_platform_controller", "iori_proxy"),
                              ("iori_job_outcome_reader", "iori_api", "iori_proxy"),
                              ("iori_job_pod_reader", "iori_proxy", "iori_controller"),
                              ("iori_job_issuance_reader", "iori_proxy", "iori_controller"),
                              ("iori_job_issuance", "iori_proxy", "iori_controller")):
        with test.subTest(job_role=role, certificate=peer):
            test.assertEqual(connect(role, auth_query, peer), f"{role}|t")
            connect(role, auth_query, other, rejection=certificate_rejected)
    for role, certificate, mode, rejection in (
        (registrar, "iori_proxy", "verify-full", certificate_rejected),
        (directory, "iori_controller", "verify-full", certificate_rejected),
        (writer, "iori_proxy", "verify-full", certificate_rejected),
        (reader, "iori_controller", "verify-full", certificate_rejected),
        (undeclared, "iori_controller", "verify-full", hba_rejected),
        (malformed, "iori_controller", "verify-full", certificate_rejected),
        (writer, None, "verify-full", "connection requires a valid client certificate"),
        (writer, None, "disable", hba_rejected),
    ):
        with test.subTest(role=role, certificate=certificate, sslmode=mode):
            connect(role, auth_query, certificate, sslmode=mode, rejection=rejection)

    switch_to_qualification()
    directory_cert = "iori_database_qualification_directory"
    qualification_cert = "iori_database_qualification"
    lookup = f"SELECT outcome, qualifier_name FROM iori_db_order.lookup_scope_directory({scope});"
    outcome, qualification = connect(directory, lookup, directory_cert).split("|")
    test.assertEqual(outcome, "ok")
    test.assertRegex(qualification, r"^iori_dbo_q_[0-9a-f]{48}$")
    test.assertEqual(connect(qualification, auth_query, qualification_cert), f"{qualification}|t")
    test.assertEqual(connect(qualification, "SELECT count(*) FROM iori_db_order.orders;", qualification_cert), "0")
    for role, certificate in ((qualification, directory_cert), (qualification, "iori_controller"),
                              (directory, qualification_cert), (directory, "iori_proxy"),
                              (writer, qualification_cert), (writer, directory_cert),
                              (registrar, qualification_cert), (registrar, directory_cert)):
        with test.subTest(role=role, certificate=certificate):
            connect(role, auth_query, certificate, rejection=certificate_rejected)
    connect(qualification, auth_query, None, sslmode="disable", rejection=hba_rejected)
