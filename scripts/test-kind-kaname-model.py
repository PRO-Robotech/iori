#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Test the pinned Kaname OCI migrator, server startup and Iori reader on PostgreSQL 16."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
from hashlib import sha256
from io import BytesIO
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import socket
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic, sleep, time
from urllib.parse import urlencode
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


SCRIPTS = Path(__file__).resolve().parent
IORI = SCRIPTS.parent
OCI = runpy.run_path(str(SCRIPTS / "build-kind-kaname-oci.py"))
RUNTIME = OCI["NATIVE_RUNTIME"]
MIGRATOR_MEMBER = "usr/local/bin/kaname-migrator"
PRIOR_HEAD = int(OCI["WITHDRAWAL_MIGRATION"].rsplit(b"/", 1)[1].split(b"_", 1)[0])
OCI_METADATA_LIMIT = 64 << 10
MANIFESTS = ("iori.iam.yaml", "iori-installation.iam.yaml", "iori-controller.iam.yaml")
ACL_MANIFEST = "iori-acl-controller.iam.yaml"
ADMIN = "kaname_probe_admin"
OWNER = "kaname_migrator"
RUNTIME_LOGIN = "kaname_runtime"
WRITER_TEST = "TestIoriPublishedRoleWriterStartup"
WRITER = "kaname_role_writer"
READER = "kaname_publication_reader"
LOOPBACK = "127.0.0.1"
SERVER_NAME = "kaname-postgres-rw.prt-kaname.svc"
TEST = "TestKanameModelReaderNative"
BASE_ENV = {"PATH": os.defpath, "LC_ALL": "C"}
PG_TOOLS = ("initdb", "postgres", "pg_isready", "psql")


class FixtureError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise FixtureError(message)


def command(label, argv, *, env=BASE_ENV, cwd=None, timeout=30, allow_failure=False, expected_error=None):
    with subprocess.Popen(
        argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True,
    ) as process:
        try:
            output, errors = process.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
    if expected_error is not None:
        require(process.returncode > 0 and not output and expected_error.encode() in errors,
                f"{label} did not fail with the expected model diagnostic")
    elif process.returncode and not allow_failure:
        hint = ""
        if b"module lookup disabled by GOPROXY=off" in errors:
            hint = " Local Go module cache is missing a required dependency."
        elif b"--- FAIL: " + TEST.encode() in output:
            for reason in (
                "unexpected CNPG identity",
                "unexpected public receipt without an active FULL model",
                "the public PostgreSQL proof differs from the native installation receipt",
                "Kaname model reader could not connect to the PostgreSQL primary",
                "could not confirm the Kaname model on the PostgreSQL primary",
            ):
                if reason.encode() in output:
                    hint = f" {reason}."
        else:
            state = re.search(rb"SQLSTATE ([0-9A-Z]{5})", errors)
            if state:
                hint = f" SQLSTATE {state.group(1).decode()}."
        raise FixtureError(f"{label} exited with status {process.returncode}.{hint}")
    return process.returncode, output


@contextmanager
def oci_file(path):
    def open_regular(filename, flags):
        return os.open(filename, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(path, "rb", opener=open_regular) as file:
        require(stat.S_ISREG(os.fstat(file.fileno()).st_mode), f"Expected a regular OCI file: {path.name}")
        yield file


def oci_json(path):
    with oci_file(path) as file:
        raw = file.read(OCI_METADATA_LIMIT + 1)
    require(len(raw) <= OCI_METADATA_LIMIT, f"OCI metadata is too large: {path.name}")
    return json.loads(raw)


@contextmanager
def verified_blob(blobs, descriptor, media_type, *, snapshot=None):
    digest, size = descriptor["digest"], descriptor["size"]
    require(descriptor["mediaType"] == OCI[media_type] and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            and type(size) is int and size > 0, f"Invalid OCI descriptor for {media_type}")
    with oci_file(blobs / digest.removeprefix("sha256:")) as source:
        require(os.fstat(source.fileno()).st_size == size, f"OCI blob size mismatch: {digest}")
        if snapshot is not None:
            shutil.copyfileobj(source, snapshot)
            require(snapshot.tell() == size, f"OCI layer size changed: {digest}")
            snapshot.seek(0)
            source = snapshot
        require(OCI["sha256"](source) == digest, f"OCI blob digest mismatch: {digest}")
        source.seek(0)
        yield source


def verified_json(blobs, descriptor, media_type):
    require(type(descriptor["size"]) is int and 0 < descriptor["size"] <= OCI_METADATA_LIMIT,
            f"Invalid OCI metadata size for {media_type}")
    with verified_blob(blobs, descriptor, media_type, snapshot=BytesIO()) as file:
        return json.load(file)


def extract_migrator(layout, migrator):
    pin = RUNTIME.with_name("native-oci.digest").read_text(encoding="ascii").strip()
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", pin), "Invalid native Kaname OCI digest pin")
    require(oci_json(layout / "oci-layout") == {"imageLayoutVersion": "1.0.0"}, "Invalid OCI layout version")
    index = oci_json(layout / "index.json")
    require(index["schemaVersion"] == 2 and index["mediaType"] == OCI["INDEX_TYPE"]
            and len(index["manifests"]) == 1, "Expected one native Kaname OCI manifest")
    descriptor, = index["manifests"]
    require(descriptor["digest"] == pin and descriptor["platform"] == OCI["PLATFORM"]
            and descriptor["annotations"]["org.opencontainers.image.ref.name"] == "kaname",
            "OCI index does not match the pinned linux/amd64 Kaname image")
    blobs = layout / "blobs/sha256"
    require(blobs.resolve() == blobs, "OCI blob directory contains a symlink")
    manifest = verified_json(blobs, descriptor, "MANIFEST_TYPE")
    require(manifest["schemaVersion"] == 2 and manifest["mediaType"] == OCI["MANIFEST_TYPE"]
            and len(manifest["layers"]) == 2, "Invalid native Kaname OCI manifest")
    config = verified_json(blobs, manifest["config"], "CONFIG_TYPE")
    base, app = manifest["layers"]
    runtime = RUNTIME.read_bytes()
    require(all(config[key] == value for key, value in OCI["PLATFORM"].items())
            and config["rootfs"] == {"type": "layers", "diff_ids": [base["digest"], app["digest"]]}
            and config["config"]["Labels"][OCI["NATIVE_LABEL"]] == "sha256:" + sha256(runtime).hexdigest(),
            "OCI config does not match the current Kaname runtime and layers")
    with verified_blob(blobs, base, "LAYER_TYPE"):
        pass
    # Extract from the private bytes whose digest was verified.
    with (
        TemporaryFile(dir=migrator.parent) as snapshot,
        verified_blob(blobs, app, "LAYER_TYPE", snapshot=snapshot) as file,
        tarfile.open(fileobj=file, mode="r:") as layer,
    ):
        members = [member for member in layer if member.name == MIGRATOR_MEMBER]
        require(len(members) == 1, "Expected exactly one kaname-migrator member")
        member, = members
        require(member.type == tarfile.REGTYPE and member.size > 0 and member.mode == 0o755
                and member.uid == member.gid == 0, "Invalid kaname-migrator member")
        with layer.extractfile(member) as source, migrator.open("xb") as target:
            shutil.copyfileobj(source, target)
    migrator.chmod(0o700)
    return json.loads(runtime)["migrationHead"]


def certificate_paths(directory, ca, ca_key, common_name, usage, *, server=False):
    directory.mkdir()
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=6))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    )
    if server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(SERVER_NAME), x509.IPAddress(ip_address(LOOPBACK))]),
            critical=False,
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    (directory / "ca.crt").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (directory / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / "tls.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))


def issue_certificates(root):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Iori Kaname model fixture CA")])
    now = datetime.now(timezone.utc)
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=6))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    certificate_paths(root / "server", ca, ca_key, SERVER_NAME, ExtendedKeyUsageOID.SERVER_AUTH, server=True)
    for role in (OWNER, RUNTIME_LOGIN, WRITER, READER):
        certificate_paths(root / role, ca, ca_key, role, ExtendedKeyUsageOID.CLIENT_AUTH)


def configure_postgres(pg_bin, localedef, root):
    data, server = root / "pg", root / "server"
    pg_socket, locales = root / "socket", root / "locale"
    pg_socket.mkdir()
    locales.mkdir()
    command("Generate PostgreSQL locale", [
        localedef, "--no-archive", "-i", "en_US", "-f", "UTF-8", locales / "en_US.utf8",
    ])
    env = BASE_ENV | {"LOCPATH": str(locales)}
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    for name in PG_TOOLS:
        _, version = command(f"Check {name} version", [pg_bin / name, "--version"], env=env)
        require(re.search(rb"\(PostgreSQL\) 16(?:[.\s]|$)", version), f"Expected PostgreSQL 16 tool: {name}")
    command("Initialize PostgreSQL", [
        pg_bin / "initdb", "-D", data, "--locale=en_US.utf8",
        "--encoding=UTF8", "--data-checksums", f"--username={ADMIN}", "--auth-local=trust",
        "--auth-host=trust",
    ], env=env, timeout=60)
    (data / "pg_hba.conf").write_text(
        f"local all {ADMIN} trust\n"
        f"hostssl kaname {OWNER},{RUNTIME_LOGIN} 127.0.0.1/32 cert\n"
        f"hostssl kaname {WRITER} 127.0.0.1/32 cert map=kaname_writer\n"
        f"hostssl kaname {READER} 127.0.0.1/32 cert\n"
        "host all all all reject\n"
        "host replication all all reject\n", encoding="ascii",
    )
    (data / "pg_ident.conf").write_text(
        f"kaname_writer {RUNTIME_LOGIN} {WRITER}\n"
        f"kaname_writer {WRITER} {WRITER}\n", encoding="ascii",
    )
    with (data / "postgresql.conf").open("a", encoding="ascii") as config:
        config.write(
            f"\nlisten_addresses = '{LOOPBACK}'\n"
            f"unix_socket_directories = '{pg_socket}'\n"
            "unix_socket_permissions = 0700\n"
            "ssl = on\n"
            "ssl_min_protocol_version = 'TLSv1.2'\n"
            f"ssl_ca_file = '{server / 'ca.crt'}'\n"
            f"ssl_cert_file = '{server / 'tls.crt'}'\n"
            f"ssl_key_file = '{server / 'tls.key'}'\n"
            "default_transaction_isolation = 'read committed'\n",
        )
    return data, pg_socket, env


@contextmanager
def postgres(pg_bin, data, pg_socket, env):
    with socket.socket() as address:
        address.bind((LOOPBACK, 0))
        port = address.getsockname()[1]
    with subprocess.Popen(
        [pg_bin / "postgres", "-D", data, "-p", str(port)], env=env, cwd=data,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            deadline = monotonic() + 25
            while True:
                require(process.poll() is None, "PostgreSQL exited before opening its private socket")
                result, _ = command("Probe private PostgreSQL socket", [
                    pg_bin / "pg_isready", "-q", "-t", "1", "-h", pg_socket,
                    "-p", str(port), "-U", ADMIN, "-d", "postgres",
                ], env=env, timeout=3, allow_failure=True)
                if result == 0:
                    break
                require(monotonic() < deadline, "PostgreSQL did not open its private socket")
                sleep(0.2)
            yield port
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()


def psql(pg_bin, env, label, connection, *arguments):
    return command(label, [
        pg_bin / "psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", *connection, *arguments,
    ], env=env)[1].decode().strip()


def bootstrap_database(sql, pg_socket, port):
    admin = ["-h", pg_socket, "-p", str(port), "-U", ADMIN]
    sql("Create disposable roles and database", [*admin, "-d", "postgres"],
        "-c", f"CREATE ROLE {OWNER} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE",
        "-c", f"CREATE ROLE {RUNTIME_LOGIN} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL",
        "-c", f"CREATE ROLE {WRITER} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL",
        "-c", f"CREATE DATABASE kaname OWNER {OWNER}")
    admin += ["-d", "kaname"]
    sql("Apply the CNPG initdb ACL before role and database reconciliation", admin,
        "-c", "REVOKE CONNECT, TEMPORARY ON DATABASE kaname FROM PUBLIC")
    reconcile_reader_role(sql, admin)
    sql("Apply CNPG Database runtime and writer database ACLs", admin,
        "-c", f"GRANT CONNECT ON DATABASE kaname TO {RUNTIME_LOGIN},{WRITER}",
        "-c", f"GRANT TEMPORARY ON DATABASE kaname TO {RUNTIME_LOGIN},{WRITER}")
    identity = sql("Confirm database identity", admin, "-c", """
        SELECT control.system_identifier, db.oid
        FROM pg_catalog.pg_control_system() AS control
        CROSS JOIN pg_catalog.pg_database AS db
        WHERE db.datname = 'kaname'
    """)
    require(re.fullmatch(r"-?[0-9]+\|[0-9]+", identity), "Unexpected independent database identity")
    profile = sql("Confirm PostgreSQL settings", admin, "-c", """
        SELECT current_setting('server_version_num')::integer / 10000,
               current_setting('server_encoding'), current_setting('data_checksums'),
               current_setting('default_transaction_isolation'), datcollate, datctype
        FROM pg_database WHERE datname = 'kaname'
    """)
    require(profile == "16|UTF8|on|read committed|en_US.utf8|en_US.utf8", "PostgreSQL fixture profile mismatch")
    system_id, database_oid = identity.split("|")
    return admin, {"clusterUID": str(uuid4()), "systemIdentifier": system_id, "databaseOID": database_oid}


def reconcile_reader_role(sql, admin):
    sql("Apply the CNPG DatabaseRole for the reader", admin,
        "-c", f"CREATE ROLE {READER} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL")


def grant_reader_connect(sql, admin):
    sql("Apply the CNPG Database CONNECT ACL for the reader", admin,
        "-c", f"GRANT CONNECT ON DATABASE kaname TO {READER}")


def check_reader_profile(sql, admin, reader_connection, database):
    identity = sql("Read direct PostgreSQL identity and certificate login", reader_connection, "-c", """
        SELECT system_user, current_user, db.oid, control.system_identifier, NOT pg_is_in_recovery(),
               stat.ssl, stat.client_dn IS NOT NULL
        FROM pg_catalog.pg_control_system() control
        JOIN pg_catalog.pg_database db ON db.datname=current_database()
        JOIN pg_catalog.pg_stat_ssl stat ON stat.pid=pg_backend_pid()
    """)
    require(identity == f"cert:CN={READER}|{READER}|{database['databaseOID']}|{database['systemIdentifier']}|t|t|t",
            f"Unexpected direct PostgreSQL identity or certificate authentication format: {identity}")
    attributes = sql("Check reader role and built-in function ACL", admin, "-c", f"""
        SELECT current_setting('server_version'), r.rolcanlogin,
               NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolinherit),
               NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member=r.oid),
               has_database_privilege(r.oid,'kaname','CONNECT'),
               has_database_privilege(r.oid,'kaname','TEMPORARY,CREATE'),
               has_schema_privilege(r.oid,'public','CREATE'),
               has_function_privilege(r.oid,'pg_catalog.pg_control_system()','EXECUTE'),
               EXISTS (SELECT FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
                       WHERE a.grantee=0 AND a.privilege_type='EXECUTE'),
               to_regprocedure('public.kaname_installation_database_identity()') IS NULL,
               to_regprocedure('public.kaname_model_installation_public_receipt()') IS NULL
        FROM pg_roles r CROSS JOIN pg_proc p
        WHERE r.rolname='{READER}' AND p.oid='pg_catalog.pg_control_system()'::regprocedure
    """)
    version, *acl = attributes.split("|")
    require(acl == ["t", "t", "t", "t", "f", "f", "t", "t", "t", "t"],
            f"Unexpected reader SQL privileges before Goose: {attributes}")
    print(f"PASS PostgreSQL {version}: direct catalog query over {identity.split('|', 1)[0]}; default PUBLIC "
          "EXECUTE on pg_control_system(), no membership, TEMP, CREATE or bootstrap functions", flush=True)


def dsn(root, port, user):
    certs = root / user
    query = urlencode({
        "sslmode": "verify-full", "connect_timeout": 4, "sslrootcert": certs / "ca.crt",
        "sslcert": certs / "tls.crt", "sslkey": certs / "tls.key",
    })
    return f"postgresql://{user}@{LOOPBACK}:{port}/kaname?{query}"


def go_json(data):
    encoded = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    for raw, escaped in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        encoded = encoded.replace(raw, escaped)
    return encoded.encode("utf-8")


def public_pem():
    return ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def model_arguments(root, database):
    delivery = root / "delivery"
    generation = delivery / "..fixture"
    generation.mkdir(parents=True)
    (delivery / "..data").symlink_to(generation.name, target_is_directory=True)
    documents = {}
    manifests = {name: IORI / "deploy/kaname" / name for name in MANIFESTS}
    manifests[ACL_MANIFEST] = IORI / "deploy/platform/kaname/files/authority" / ACL_MANIFEST
    for name, path in manifests.items():
        data = path.read_bytes()
        documents[name] = data.decode("utf-8")
        (generation / name).write_bytes(data)
        (delivery / name).symlink_to(Path("..data") / name)
    database_file = root / "database.json"
    database_file.write_bytes(go_json(database))
    federation_file = root / "initial-federation.json"
    intent = {
        "module": "iori-controller-installation",
        "accountId": "acc1a18042d81fb438d6",
        "serviceAccountName": "kacho-iori-controller",
        "clientId": "soc10000000000000001",
        "issuer": "https://kubernetes.default.svc",
        "subject": "system:serviceaccount:prt-iori:iori-controller",
        "audience": "https://iori-api-private.prt-iori.svc.cluster.local:9443",
        "keyAlgorithm": "ES256",
        "publicKeyPem": public_pem().decode("ascii"),
        "expiresAt": int(time()) + 3600,
    }
    federation = go_json(intent)
    federation_file.write_bytes(federation)
    acl_federation_file = root / "acl-initial-federation.json"
    acl_federation = go_json({
        **intent,
        "module": "iori-acl-controller-installation",
        "serviceAccountName": "kacho-iori-acl-controller",
        "clientId": "soc10000000000000002",
        "subject": "system:serviceaccount:prt-iori:iori-vault-projection-reconcile",
        "audience": "https://iori-api-projection.prt-iori.svc.cluster.local:11444",
    })
    acl_federation_file.write_bytes(acl_federation)
    return [
        "--database-pin-file", database_file, "--manifest-dir", delivery,
        "--manifest-sha256", sha256(go_json(documents)).hexdigest(),
        "--bootstrap-pem-sha256", sha256(public_pem()).hexdigest(),
        "--initial-federation-file", federation_file, "--initial-federation-sha256", sha256(federation).hexdigest(),
        "--acl-initial-federation-file", acl_federation_file, "--acl-initial-federation-sha256", sha256(acl_federation).hexdigest(),
    ]


def compile_probes(go, build, repository):
    env = BASE_ENV | {
        k: os.environ[k] for k in ("HOME", "XDG_CACHE_HOME", "GOPATH", "GOMODCACHE", "GOCACHE", "GOTMPDIR", "GOMAXPROCS")
        if k in os.environ
    }
    env |= {"GOTOOLCHAIN": "local", "GOENV": "off", "GOWORK": "off", "GOPROXY": "off",
            "GONOPROXY": "none", "GOSUMDB": "off", "GOVCS": "*:off", "GOTELEMETRY": "off"}
    binary = build / "iori-reader.test"
    command("Compile Iori reader test", [
        go, "test", "-mod=readonly", "-c", "-o", binary, "./internal/kindidentity",
    ], env=env, cwd=IORI, timeout=600)
    # Compile the production pool setup from the same Git object and pinned
    # overlays as the image. Only the test file is added to this empty export.
    scratch = build / "kaname"
    scratch.mkdir()
    source, _ = OCI["prepare_source"](repository, scratch, native_publication=True)
    target = source / "cmd/kaname/iori_published_writers_test.go"
    with target.open("xb") as output:
        output.write((SCRIPTS / "testdata/kaname/published_writers_test.go").read_bytes())
    writers = build / "kaname-writers.test"
    command("Compile Kaname server startup test", [
        go, "test", "-mod=readonly", "-c", "-o", writers, "./cmd/kaname",
    ], env=env, cwd=source, timeout=600)
    return binary, writers


def writer_case(binary, root, port):
    env = BASE_ENV | {
        "IORI_TEST_KANAME_RUNTIME_DSN": dsn(root, port, RUNTIME_LOGIN),
        "IORI_TEST_KANAME_DELIVERY": str(root / "delivery"),
    }
    _, output = command("Verify published Kaname role-writer startup", [
        binary, f"-test.run=^{WRITER_TEST}$", "-test.v", "-test.timeout=60s",
    ], env=env, cwd=root, timeout=70)
    require(f"--- PASS: {WRITER_TEST} ".encode() in output, "Published writer test did not run")


def reader_case(binary, root, port, database, stage, *, receipt=None, refused=False):
    directory = root / READER
    env = BASE_ENV | {
        "IORI_TEST_KANAME_READER_DIR": str(directory),
        "IORI_TEST_KANAME_READER_PORT": str(port),
        "IORI_TEST_KANAME_SYSTEM_ID": database["systemIdentifier"],
        "IORI_TEST_KANAME_DATABASE_OID": database["databaseOID"],
    }
    if refused:
        env["IORI_TEST_KANAME_REFUSED"] = "1"
    if receipt is not None:
        (directory / "native-receipt.json").write_bytes(receipt)
        env["IORI_TEST_KANAME_SEALED"] = "1"
    try:
        _, output = command(
            stage, [binary, f"-test.run=^{TEST}$", "-test.v", "-test.timeout=30s"],
            env=env, cwd=IORI / "internal/kindidentity", timeout=40,
        )
        require(f"--- PASS: {TEST} ".encode() in output, f"{stage} did not execute the reader test")
        print(f"PASS {stage}", flush=True)
    finally:
        if receipt is not None:
            (directory / "native-receipt.json").unlink()


def incomplete_model_schema(sql, admin):
    return json.loads(sql("Read incomplete model schema", admin, "-c", """
        SELECT jsonb_build_object(
            'migrationHead', (SELECT max(version_id) FROM public.goose_db_version WHERE is_applied),
            'claimMissing', pg_catalog.to_regclass('kaname.model_installation_claim') IS NULL,
            'originMissing', pg_catalog.to_regclass('kaname.model_installation_origin') IS NULL,
            'revisions', (SELECT coalesce(jsonb_agg(jsonb_build_array(revision, xmin::text)
                                                  ORDER BY revision), '[]'::jsonb)
                          FROM kaname.publication_model_revision)
        )
    """))


def model_evidence(sql, admin):
    return json.loads(sql("Read PostgreSQL installation evidence", admin, "-c", """
        SELECT jsonb_build_object(
            'claim', (SELECT to_jsonb(c) || jsonb_build_object('xmin', c.xmin::text)
                      FROM kaname.model_installation_claim c WHERE c.singleton),
            'origin', (SELECT jsonb_build_object(
                           'proof', jsonb_build_object('revision', p.revision, 'digest', p.digest,
                                                       'catalogId', p.catalog_id),
                           'xmin', o.xmin::text, 'publicationXmin', p.xmin::text)
                       FROM kaname.model_installation_origin o
                       JOIN kaname.publication_model_revision p ON p.revision=o.revision
                       WHERE o.singleton),
            'revisions', (SELECT coalesce(jsonb_agg(jsonb_build_array(revision, xmin::text)
                                                  ORDER BY revision), '[]'::jsonb)
                          FROM kaname.publication_model_revision),
            'activation', (SELECT to_jsonb(a) || jsonb_build_object('xmin', a.xmin::text)
                           FROM kaname.authority_publication_activation a WHERE a.singleton)
        )
    """))


def run_fixture(root, migrator, migration_head, pg_bin, localedef, binary, writers):
    issue_certificates(root)
    data, pg_socket, env = configure_postgres(pg_bin, localedef, root)
    sql = partial(psql, pg_bin, env)
    with postgres(pg_bin, data, pg_socket, env) as port:
        admin, database = bootstrap_database(sql, pg_socket, port)
        owner_env = BASE_ENV | {"MIGRATOR_DSN": dsn(root, port, OWNER)}
        owner = ["-d", owner_env["MIGRATOR_DSN"]]
        reader = ["-d", dsn(root, port, READER)]
        args = model_arguments(root, database)
        command("Reader login without CONNECT is rejected on PostgreSQL", [
            pg_bin / "psql", "-X", "-w", "-qAt", *reader, "-c", "SELECT 1",
        ], env=env, expected_error='permission denied for database "kaname"')
        reader_case(binary, root, port, database, "before Database.permissions grants reader CONNECT", refused=True)
        grant_reader_connect(sql, admin)
        sql("Grant explicit unwanted TEMP to reader", admin, "-c", f"GRANT TEMPORARY ON DATABASE kaname TO {READER}")
        require(sql("Check the reader can start a session with unwanted TEMP", reader, "-c",
                    "SELECT has_database_privilege(current_database(),'TEMPORARY')") == "t",
                "Reader TEMP check did not exercise a connected role")
        reader_case(binary, root, port, database, "connected reader has an explicit unwanted TEMP grant", refused=True)
        sql("Restore the expected reader ACL", admin, "-c", f"REVOKE TEMPORARY ON DATABASE kaname FROM {READER}")
        check_reader_profile(sql, admin, reader, database)
        reader_case(binary, root, port, database, "before Goose")

        projection = root / "publication-state"
        projection.mkdir()
        state_file, receipt_file = projection / "state.json", projection / "receipt.json"
        state_file.write_bytes(go_json({"phase": "initial", "database": database}))
        startup = [migrator, "model", "startup", "--installation-state-file", state_file, *args]
        apply_env = owner_env | {"KANAME_EXECUTOR_DSN": dsn(root, port, WRITER)}
        require(not os.path.lexists(receipt_file), "Initial startup requires an absent receipt.json")

        command("Apply Goose migrations through the preceding revision",
                [migrator, "up", "--target", str(PRIOR_HEAD)], env=owner_env, cwd=root, timeout=180)
        incomplete = incomplete_model_schema(sql, admin)
        require(incomplete["migrationHead"] == PRIOR_HEAD and incomplete["claimMissing"] and incomplete["originMissing"],
                "The partial Goose schema did not stop before the model installation migration")
        command("Reject startup with incomplete Goose schema", startup, env=apply_env, cwd=root, timeout=20,
                expected_error="PostgreSQL Goose ledger differs from the embedded model migration chain")
        require(incomplete_model_schema(sql, admin) == incomplete and not os.path.lexists(receipt_file),
                "Rejected startup changed incomplete PostgreSQL evidence or created a receipt")
        print("PASS initial startup refused incomplete Goose schema without a write", flush=True)

        sql("Delay reader reconciliation", admin, "-c", f"REVOKE CONNECT ON DATABASE kaname FROM {READER}",
            "-c", f"DROP ROLE {READER}")
        command("Require reader before Iori migration can commit", [migrator, "up"], env=owner_env, cwd=root,
                timeout=180, expected_error='role "kaname_publication_reader" does not exist (SQLSTATE 42704)')
        require(incomplete_model_schema(sql, admin) == incomplete, "Failed migration left schema or ledger changes")
        print("PASS embedded Goose migration rolled back on missing Iori reader role (SQLSTATE 42704)", flush=True)
        reconcile_reader_role(sql, admin)
        grant_reader_connect(sql, admin)
        command("Retry Goose migrations with the reconciled reader", [migrator, "up"], env=owner_env, cwd=root,
                timeout=180)
        head = sql("Confirm Goose migration head", admin, "-c",
                   "SELECT max(version_id) FROM public.goose_db_version WHERE is_applied")
        require(head == str(migration_head), "Unexpected Goose migration head")
        reader_case(binary, root, port, database, "after Goose, before FULL")
        require(sql("Check receipt before FULL", reader, "-c",
                    "SELECT public.kaname_model_installation_public_receipt() IS NULL") == "t",
                "Receipt was issued before FULL")
        privileges = sql("Check application isolation", admin, "-c", f"""
            SELECT has_schema_privilege('{READER}','kaname','USAGE'),
                   has_table_privilege('{READER}','kaname.model_installation_claim','SELECT'),
                   has_function_privilege('{READER}','public.kaname_model_installation_public_receipt()','EXECUTE'),
                   has_function_privilege('{READER}','public.kaname_model_installation_public_receipt()','EXECUTE WITH GRANT OPTION'),
                   has_function_privilege('kaname_runtime','public.kaname_model_installation_public_receipt()','EXECUTE'),
                   has_function_privilege('{WRITER}','public.kaname_model_installation_public_receipt()','EXECUTE')
        """)
        require(privileges == "f|f|t|f|f|f", f"Unexpected receipt ACL: {privileges}")
        print("PASS explicit receipt EXECUTE for reader; no application schema, table or grant-option access", flush=True)

        _, receipt = command("Start and publish the initial FULL model", startup,
                             env=apply_env, cwd=root, timeout=240)
        require(not os.path.lexists(receipt_file), "Initial model startup wrote its own projected receipt")
        installed = json.loads(receipt)
        origin, active = installed["origin"], installed["active"]
        require(installed["database"] == database and installed["migrationHead"] == migration_head
                and origin["revision"] == active["revision"] == 1
                and origin["digest"] == active["digest"] and origin["catalogId"] == active["catalogId"],
                "Initial startup did not return the pinned database, migration and FULL revision 1")
        published = model_evidence(sql, admin)
        require(published["origin"]["proof"] == origin
                and published["claim"]["delivery_digest"] == installed["deliveryDigest"],
                "Initial startup receipt differs from the durable PostgreSQL origin and delivery claim")
        reader_case(binary, root, port, database, "after FULL publication", receipt=receipt)
        no_receipt = "SELECT public.kaname_model_installation_public_receipt() IS NULL"
        require(sql("Reject owner session", owner, "-c", no_receipt) == "t", "Receipt admitted the owner login")
        require(sql("Reject non-certificate reader session", admin, "-c",
                    f"SET SESSION AUTHORIZATION {READER}; {no_receipt}") == "t", "Receipt admitted a socket login")
        print("PASS FULL receipt rejects owner login and non-TLS reader session", flush=True)
        function = "public.kaname_model_installation_public_receipt()"
        sql("Revoke public receipt execution from reader", owner, "-c", f"REVOKE EXECUTE ON FUNCTION {function} FROM {READER}")
        reader_case(binary, root, port, database, "FULL receipt EXECUTE revoked", refused=True)
        sql("Restore reader receipt execution", owner, "-c", f"GRANT EXECUTE ON FUNCTION {function} TO {READER}")
        reader_case(binary, root, port, database, "FULL receipt EXECUTE restored", receipt=receipt)

        state_file.write_bytes(go_json({"phase": "sealed", "database": database}))
        command("Reject sealed startup without receipt.json", startup, env=owner_env, cwd=root, timeout=10,
                expected_error="sealed model state requires a readable receipt.json")
        require(model_evidence(sql, admin) == published and not os.path.lexists(receipt_file),
                "Rejected sealed startup changed PostgreSQL evidence or created a receipt")
        print("PASS sealed startup refused missing receipt without a write", flush=True)

        receipt_file.write_bytes(receipt)
        # New owner connections stay read-only throughout the sealed restart.
        sql("Require read-only owner sessions for restart", admin, "-c",
            f"ALTER ROLE {OWNER} IN DATABASE kaname SET default_transaction_read_only TO on")
        try:
            _, restarted = command("Restart the sealed model", startup, env=owner_env, cwd=root, timeout=45)
        finally:
            sql("Restore owner session defaults", admin, "-c",
                f"ALTER ROLE {OWNER} IN DATABASE kaname RESET default_transaction_read_only")
        require(json.loads(restarted) == installed and receipt_file.read_bytes() == receipt
                and model_evidence(sql, admin) == published,
                "Sealed restart changed the original receipt or PostgreSQL installation evidence")
        print("PASS sealed startup confirmed the original receipt without a write", flush=True)

        writer_case(writers, root, port)
        require(model_evidence(sql, admin) == published, "Server startup changed model publication evidence")
        print("PASS sealed FULL startup with runtime certificate and separate role-writer login", flush=True)

        command("Withdraw FULL model", [migrator, "authority-bundle", "close"],
                env=owner_env, cwd=root, timeout=60)
        withdrawn = model_evidence(sql, admin)
        require(withdrawn["origin"] == published["origin"] and withdrawn["claim"] == published["claim"],
                "FULL withdrawal changed the durable PostgreSQL origin or delivery claim")
        reader_case(binary, root, port, database, "after FULL withdrawal")
        require(sql("Check receipt after withdrawal", reader, "-c", no_receipt) == "t",
                "Receipt was issued after FULL withdrawal")


def interrupted(signum, _frame):
    raise FixtureError(f"Interrupted by signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kaname-repository", required=True, type=Path,
                        help="local Git repository with the pinned Kaname commit")
    parser.add_argument("--layout", required=True, type=Path, help="path to the pinned Kaname OCI image layout")
    parser.add_argument("--pg-bindir", required=True, type=Path, help="path to the PostgreSQL 16 binary directory")
    parser.add_argument("--go", type=Path, help="path to the local Go toolchain (default: go on PATH)")
    args = parser.parse_args()
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    try:
        require(os.uname().sysname == "Linux" and os.uname().machine == "x86_64", "The pinned image requires Linux amd64")
        require(os.geteuid() != 0, "PostgreSQL fixture requires an unprivileged user")
        go, localedef = args.go or shutil.which("go"), shutil.which("localedef")
        require(go is not None, "Go executable is missing; supply --go")
        require(localedef is not None, "localedef and en_US locale sources are required")
        pg_bin = args.pg_bindir.resolve()
        for executable in (Path(go), *(pg_bin / name for name in PG_TOOLS)):
            require(executable.is_file() and os.access(executable, os.X_OK), f"Missing executable: {executable}")
        with TemporaryDirectory(prefix="iori-kaname-model-") as tmp:
            root = Path(tmp)
            migrator = root / "kaname-migrator"
            head = extract_migrator(args.layout.resolve(), migrator)
            reader, writers = compile_probes(Path(go).resolve(), root, args.kaname_repository.resolve())
            run_fixture(root, migrator, head, pg_bin, localedef, reader, writers)
    except KeyboardInterrupt:
        parser.exit(1, "Fixture interrupted\n")
    except subprocess.TimeoutExpired as exc:
        parser.exit(1, f"Fixture deadline exceeded for {Path(exc.cmd[0]).name}\n")
    except FixtureError as exc:
        parser.exit(1, f"{exc}\n")
    except PermissionError as exc:
        parser.exit(1, f"Fixture permission denied (errno={exc.errno}, {exc.strerror})\n")
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        parser.exit(1, f"Fixture could not read an input or process response ({type(exc).__name__})\n")


if __name__ == "__main__":
    main()
