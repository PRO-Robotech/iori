#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify local PostgreSQL v86 TLS streaming, promotion, and rewind with rejoin."""

from argparse import ArgumentParser
from contextlib import contextmanager
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

REVISION = "e67ff76b5689c4bd5b47fe7eea429c7f3a1635b3"
LOOPBACK = "127.0.0.1"
WAL_SENDER = """
SELECT r.usename, r.application_name, r.state, s.ssl, s.version, s.client_dn
FROM pg_stat_replication AS r JOIN pg_stat_ssl AS s USING (pid);
"""


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, env, timeout=15, success=True):
    result = subprocess.run(args, capture_output=True, text=True, env=env, timeout=timeout)
    if success and result.returncode:
        name = Path(args[0]).name
        raise RuntimeError(f"{name} exited {result.returncode}: {result.stderr.strip()}")
    return result


def render_profiles(repo, temporary, env):
    git = ("git", "--no-replace-objects", "--no-optional-locks", "-C", repo)
    revision = run(*git, "rev-parse", "HEAD", env=env).stdout.strip()
    check(revision == REVISION, f"expected candidate {REVISION}, found {revision}")
    check(not run(*git, "status", "--porcelain", "--untracked-files=all", env=env).stdout,
          "use a clean checkout of the candidate")
    env.update(NO_PROXY=LOOPBACK, HELM_CACHE_HOME=str(temporary / "helm-cache"),
               HELM_CONFIG_HOME=str(temporary / "helm-config"),
               HELM_DATA_HOME=str(temporary / "helm-data"))
    sys.path.insert(0, str(repo / "scripts"))
    sys.dont_write_bytecode = True
    with patch.dict(os.environ, env, clear=True):
        chart = runpy.run_path(str(repo / "scripts/test-namespace-charts.py"))
        import test_namespace_postgres_tls as fixture_tls

        fixture_class = chart["NamespaceChartTests"]
        try:
            fixture_class.setUpClass()
            fixture = fixture_class()
            try:
                fixture.setUp()
                kaname = fixture.render("kaname", values={"kaname": {"image": chart["IMAGE"]}})
                iori = fixture.render("iori", values=fixture.iori_inputs())
            finally:
                fixture.doCleanups()
        finally:
            fixture_class.doClassCleanups()
    print(f"v86 chart profiles rendered from {revision}", flush=True)
    return {
        "iori-postgres": iori["Cluster", "iori-postgres"]["spec"],
        "kaname-postgres": kaname["Cluster", "kaname-postgres"]["spec"],
    }, fixture_tls


def two_ports():
    with socket.socket() as first, socket.socket() as second:
        first.bind((LOOPBACK, 0))
        second.bind((LOOPBACK, 0))
        return first.getsockname()[1], second.getsockname()[1]


def quote_conninfo(value):
    # libpq keyword/value connections escape backslash and apostrophe.
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def wait_for(description, probe, accept, timeout=30):
    deadline = monotonic() + timeout
    result = None
    while (remaining := deadline - monotonic()) > 0:
        try:
            result = probe(min(5, remaining))
        except subprocess.TimeoutExpired:
            continue
        if accept(result):
            return result
        sleep(min(0.1, max(0, deadline - monotonic())))
    raise RuntimeError(f"timed out waiting for {description}; last result {result!r}")


class Postgres:
    def __init__(self, data, port, bindir, clientdir, env):
        self.data = data
        self.port = port
        self.bindir = bindir
        self.clientdir = clientdir
        self.env = env
        self.socketdir = data.parent / f"{data.name}-sock"
        self.socketdir.mkdir(mode=0o700)
        self.log = data.parent / f"{data.name}.log"

    def sql(self, sql, timeout=8, *, success=True):
        result = run(self.clientdir / "psql", "-XwqAt", "-h", self.socketdir, "-p", str(self.port),
                     "-U", "postgres", "-d", "postgres", "-c", sql,
                     env=self.env, timeout=timeout, success=success)
        if result.returncode == 0:
            return result.stdout.strip()
        return None

    @contextmanager
    def start(self, tls, *, detached=False):
        recovery_options = ("-c", "primary_conninfo=") if detached else ()
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(
                [self.bindir / "postgres", "-D", self.data,
                 "-c", f"listen_addresses={LOOPBACK}", "-p", str(self.port),
                 "-k", self.socketdir, "-c", "unix_socket_permissions=0700",
                 "-c", "ssl=on", "-c", f"ssl_ca_file={tls / 'ca.crt'}",
                 "-c", f"ssl_cert_file={tls / 'server.crt'}",
                 "-c", f"ssl_key_file={tls / 'server.key'}",
                 "-c", "wal_level=replica", "-c", "wal_keep_size=128MB", "-c", "fsync=on",
                 "-c", "full_page_writes=on", "-c", "synchronous_commit=on",
                 "-c", "logging_collector=off", *recovery_options],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                env=self.env, start_new_session=True,
            )
            try:
                wait_for(f"{self.data.name} accepting local SQL", self.ready,
                         lambda result: result == "1")
                yield self
            finally:
                self.stop()

    def ready(self, timeout):
        status = self.process.poll()
        if status is not None:
            lines = self.log.read_text(errors="replace").splitlines()[-6:]
            diagnostics = "\n".join(lines)
            raise RuntimeError(f"{self.data.name} exited {status}:\n{diagnostics}")
        return self.sql("SELECT 1", timeout, success=False)

    def stop(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.send_signal(signal.SIGQUIT)
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(self.process.pid, signal.SIGKILL)
                    self.process.wait(timeout=5)
                raise RuntimeError(f"{self.data.name} required forced shutdown")
        check(self.process.returncode == 0 and not (self.data / "postmaster.pid").exists(),
              f"{self.data.name} did not complete a clean shutdown")


def check_wrong_server(primary, options, wrong_root):
    for key, value, pattern in (
        ("host", "wrong-name.invalid", r"does not match host name"),
        ("sslrootcert", wrong_root, r"certificate verify failed"),
    ):
        connection = options | {key: value, "replication": "true"}
        result = run(primary.clientdir / "psql", "-XwqAt", "-d", conninfo(connection),
                     "-c", "IDENTIFY_SYSTEM", env=primary.env, success=False)
        check(result.returncode == 2 and re.search(pattern, result.stderr),
              f"verify-full negative control for {key} did not fail as expected: {result.stderr.strip()}")


def conninfo(options):
    return " ".join(f"{key}={quote_conninfo(value)}" for key, value in options.items())


def rewind_and_rejoin(name, primary, standby, rewind, tls, options, timeline, expected_settings, settings_sql):
    status = run(primary.bindir / "pg_controldata", primary.data, env=primary.env).stdout
    check(re.search(r"^Database cluster state:\s+shut down$", status, re.MULTILINE),
          f"{name} rewind target was not shut down cleanly")
    check(primary.process.poll() == 0 and not (primary.data / "postmaster.pid").exists(),
          f"{name} former primary must stay offline during rewind")
    rejoin = options | {"port": standby.port, "application_name": "fixture_rejoined"}
    sql = "SELECT current_user, rolsuper, ssl, version, client_dn FROM pg_stat_ssl " \
          "JOIN pg_roles ON rolname = current_user WHERE pid = pg_backend_pid()"
    session = run(standby.clientdir / "psql", "-XwqAt", "-d", conninfo(rejoin), "-c", sql,
                  env=standby.env).stdout.strip()
    check(re.fullmatch(rf"streaming_replica\|f\|t\|TLSv1\.[23]\|/CN={name}-replication", session),
          f"{name} unexpected SQL session for pg_rewind: {session}")
    print(f"{name}: rewind source SQL role|superuser|ssl|protocol|DN = {session}", flush=True)
    command = (rewind, "--target-pgdata", primary.data, "--no-ensure-shutdown")
    wrong_name = rejoin | {"host": "wrong-name.invalid"}
    rejected = run(*command, "--source-server", conninfo(wrong_name), "--dry-run",
                   env=primary.env, timeout=30, success=False)
    check(rejected.returncode != 0 and "does not match host name" in rejected.stderr,
          f"{name} pg_rewind verify-full wrong-name control did not fail as expected")
    result = run(*command, "--source-server", conninfo(rejoin), "--write-recovery-conf", "--progress",
                 env=primary.env, timeout=90)
    output = result.stdout + result.stderr
    evidence = [
        re.search(r"servers diverged at WAL location [0-9A-F]+/[0-9A-F]+ on timeline [0-9]+", output),
        re.search(r"rewinding from last common checkpoint at [0-9A-F]+/[0-9A-F]+ on timeline [0-9]+", output),
        re.search(r"[1-9][0-9]*/[1-9][0-9]* kB \(100%\) copied", output),
    ]
    check(all(evidence), f"{name} pg_rewind did not demonstrate a real rewind: {output.strip()}")
    check((primary.data / "standby.signal").is_file(), f"{name} pg_rewind did not create standby.signal")
    print(f"{name}: pg_rewind verify-full rejected a wrong source name; "
          + "; ".join(match.group() for match in evidence), flush=True)

    with primary.start(tls):
        generated = dict(field.split("=", 1) for field in shlex.split(primary.sql("SHOW primary_conninfo")))
        checked_options = ("host", "hostaddr", "port", "sslmode", "sslrootcert", "sslcert", "sslkey")
        for option in checked_options:
            check(generated.get(option) == str(rejoin[option]),
                  f"{name} generated recovery configuration differs for {option}")
        check(primary.sql(settings_sql) == expected_settings, f"{name} rejoined durability settings differ")
        expected_sender = re.compile(
            rf"streaming_replica\|fixture_rejoined\|streaming\|t\|TLSv1\.[23]\|/CN={name}-replication")
        sender = wait_for("rejoined TLS WAL sender", lambda timeout: standby.sql(WAL_SENDER, timeout),
                          expected_sender.fullmatch)
        receiver = wait_for("rejoined WAL receiver on the new timeline",
                            lambda timeout: primary.sql("SELECT status, received_tli FROM pg_stat_wal_receiver", timeout),
                            lambda value: value == f"streaming|{timeline}")
        first_rows = "1|committed-before-promotion\n2|committed-after-promotion"
        check(primary.sql("SELECT id, marker FROM wal_probe ORDER BY id") == first_rows,
              f"{name} rejoined standby did not replace the old-only row with promoted data")
        check(primary.sql("SELECT pg_is_in_recovery()") == "t", f"{name} former primary did not rejoin as standby")
        standby.sql("INSERT INTO wal_probe VALUES (3, 'committed-after-rejoin')")
        new_lsn = standby.sql("SELECT pg_current_wal_flush_lsn()")
        last_row = wait_for("rejoined standby replaying a new write",
                            lambda timeout: primary.sql(
                                f"SELECT pg_last_wal_replay_lsn() >= '{new_lsn}'::pg_lsn, "
                                "marker FROM wal_probe WHERE id = 3", timeout),
                            lambda value: value == "t|committed-after-rejoin")
        print(f"{name}: rejoin sender={sender}; receiver={receiver}; recovery=t; fsync=on; "
              f"rows=1,2; old-only row removed; flushed_lsn={new_lsn}; replayed|row={last_row}", flush=True)


def test_pair(name, spec, version, bindir, clientdir, libdir, fixture, base_env):
    rewind = bindir / "pg_rewind"
    expected_map = f"cnpg_streaming_replica {name}-replication streaming_replica"
    chart_maps = spec["postgresql"]["pg_ident"]
    check([row for row in chart_maps if row.split()[0] == "cnpg_streaming_replica"] == [expected_map],
          f"{name} does not have the expected replica map")
    check(re.search(rf"/postgresql:{re.escape(version)}-", spec["imageName"]),
          f"{name} chart points to an unexpected PostgreSQL image")
    env = base_env | {"LC_ALL": "C", "PGCONNECT_TIMEOUT": "3", "PGGSSENCMODE": "disable"}
    if libdir:
        env["LD_LIBRARY_PATH"] = str(libdir)
    for executable in (bindir / "postgres", clientdir / "psql", clientdir / "pg_basebackup", rewind):
        program = executable.name
        found = run(executable, "--version", env=env).stdout.strip()
        check(re.match(rf"^{program} \(PostgreSQL\) {re.escape(version)}(?:\s|$)", found),
              f"expected {program} {version}, found {found}")
        print(f"{name}: {found}", flush=True)
    print(f"{name}: rendered pg_ident row {expected_map}", flush=True)

    openssl = shutil.which("openssl")
    check(openssl, "openssl is required")
    with TemporaryDirectory(prefix="v86pg-", dir="/tmp") as temporary:
        work = Path(temporary)
        env["PGPASSFILE"] = str(work / "no-passwords")
        tls = work / "tls"
        tls.mkdir(mode=0o700)
        server_name = f"{name}-rw"
        client_cn = f"{name}-replication"
        issue_ca, issue_leaf = fixture._issue_ca, fixture._issue_leaf
        issue_ca(openssl, tls, "ca", f"{name}-fixture-root")
        issue_ca(openssl, tls, "wrong-root", f"{name}-unrelated-fixture-root")
        issue_leaf(openssl, tls, "ca", "server", server_name, "serverAuth", san=f"DNS:{server_name}")
        issue_leaf(openssl, tls, "ca", "replica", client_cn, "clientAuth")
        pport, sport = two_ports()
        primary = Postgres(work / "primary", pport, bindir, clientdir, env)
        standby = Postgres(work / "standby", sport, bindir, clientdir, env)
        run(bindir / "initdb", "-D", primary.data, "-U", "postgres", "--no-locale", "--encoding=UTF8",
            "--data-checksums", "--auth-local=peer", "--auth-host=reject", "--no-instructions", env=env, timeout=45)
        fixture._write_cnpg_replication_rules(unittest.TestCase(), primary.data, name, spec["postgresql"])
        options = {
            "host": server_name, "hostaddr": LOOPBACK, "port": pport, "user": "streaming_replica",
            "dbname": "postgres", "application_name": "fixture_standby",
            "sslmode": "verify-full", "sslrootcert": tls / "ca.crt",
            "sslcert": tls / "replica.crt", "sslkey": tls / "replica.key",
            "gssencmode": "disable", "connect_timeout": 3,
        }
        with primary.start(tls):
            primary.sql("""
                CREATE ROLE streaming_replica LOGIN REPLICATION;
                REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
                GRANT CONNECT ON DATABASE postgres TO streaming_replica;
                GRANT EXECUTE ON FUNCTION
                    pg_catalog.pg_ls_dir(text, boolean, boolean),
                    pg_catalog.pg_stat_file(text, boolean),
                    pg_catalog.pg_read_binary_file(text),
                    pg_catalog.pg_read_binary_file(text, bigint, bigint, boolean)
                TO streaming_replica;
            """)
            primary.sql("CREATE TABLE wal_probe (id integer PRIMARY KEY, marker text NOT NULL)")
            check(primary.sql("SELECT pg_is_in_recovery()") == "f", f"{name} primary in recovery")
            expected_settings = "on|on|on"
            settings_sql = "SELECT current_setting('fsync'), current_setting('full_page_writes'), current_setting('synchronous_commit')"
            check(primary.sql(settings_sql) == expected_settings, f"{name} primary durability settings differ")
            system_id = primary.sql("SELECT system_identifier FROM pg_control_system()")
            old_timeline = int(primary.sql("SELECT timeline_id FROM pg_control_checkpoint()"))
            check_wrong_server(primary, options, tls / "wrong-root.crt")
            for label, anchor in (("server-leaf", "server.crt"), ("root", "ca.crt")):
                probe = options | {"sslrootcert": tls / anchor, "replication": "true"}
                result = run(clientdir / "psql", "-XwqAt", "-d", conninfo(probe), "-c", "IDENTIFY_SYSTEM",
                             env=primary.env, timeout=7, success=False)
                if result.returncode == 0:
                    check(result.stdout.split("|")[0] == system_id, "mismatched system identifier")
                    print(f"{name}: verify-full with {label} accepted and confirmed expected system ID", flush=True)
                else:
                    check(label == "server-leaf" and result.returncode == 2 and
                          "certificate verify failed" in result.stderr,
                          "unexpected trust anchor result: " + result.stderr.strip())
                    print(f"{name}: verify-full with {label} rejected (certificate verify failed)", flush=True)
            print(f"{name}: verify-full rejects wrong server name and wrong CA", flush=True)
            result = run(clientdir / "pg_basebackup", "-w", "-D", standby.data, "-d", conninfo(options),
                         "--wal-method=stream", "--checkpoint=fast", "--write-recovery-conf",
                         env=env, timeout=90)
            check(not result.stderr.strip(), f"base backup emitted warnings: {result.stderr.strip()}")
            print(f"{name}: physical backup with TLS verify-full as {server_name}", flush=True)
            with standby.start(tls):
                expected_sender = re.compile(rf"streaming_replica\|fixture_standby\|streaming\|t\|TLSv1\.[23]\|/CN={client_cn}")
                sender = wait_for("streaming TLS WAL sender", lambda timeout: primary.sql(WAL_SENDER, timeout),
                                  expected_sender.fullmatch)
                receiver = wait_for("standby WAL receiver", lambda timeout: standby.sql(
                    "SELECT status FROM pg_stat_wal_receiver", timeout), lambda value: value == "streaming")
                check(standby.sql(settings_sql) == expected_settings, f"{name} standby durability settings differ")
                check(standby.sql("SELECT system_identifier FROM pg_control_system()") == system_id,
                      f"{name} standby system identifier differs")
                print(f"{name}: sender role|app|state|ssl|protocol|DN = {sender}; receiver={receiver}", flush=True)
                check(standby.sql("SELECT pg_is_in_recovery(), count(*) FROM wal_probe") == "t|0",
                      f"{name} standby did not start with an empty probe table")
                primary.sql("INSERT INTO wal_probe VALUES (1, 'committed-before-promotion')")
                target_lsn = primary.sql("SELECT pg_current_wal_flush_lsn()")
                readback = wait_for("standby replay and readback", lambda timeout: standby.sql(
                    f"SELECT pg_is_in_recovery(), pg_last_wal_replay_lsn() >= '{target_lsn}'::pg_lsn, "
                    "marker FROM wal_probe WHERE id = 1", timeout),
                    lambda value: value == "t|t|committed-before-promotion")
                print(f"{name}: fsync=on before promotion; flushed_lsn={target_lsn}; "
                      f"recovery|replayed|row = {readback}", flush=True)

            # Stop the replica before generating WAL exclusive to the old timeline.
            # Only the old primary is writable at this point.
            primary.sql("INSERT INTO wal_probe VALUES (99, 'old-primary-only')")
            check(primary.sql("SELECT marker FROM wal_probe WHERE id=99") == "old-primary-only",
                  f"{name} old primary did not commit the divergent row")
            divergent_lsn = primary.sql("SELECT pg_current_wal_flush_lsn()")
            print(f"{name}: standby stopped; old primary committed row 99 at flush LSN {divergent_lsn}", flush=True)

        print(f"{name}: old primary stopped cleanly before promotion", flush=True)
        with standby.start(tls, detached=True):
            check(standby.sql("SELECT pg_is_in_recovery(), "
                              "(SELECT count(*) FROM pg_stat_wal_receiver), count(*) "
                              "FROM wal_probe WHERE id=99") == "t|0|0",
                  f"{name} detached standby is not in recovery or has the old-only row")
            print(f"{name}: detached standby in recovery with no WAL receiver and no row 99", flush=True)
            run(bindir / "pg_ctl", "-D", standby.data, "-w", "-t", "30", "promote", env=env, timeout=35)
            standby.sql("CHECKPOINT")
            timeline = int(standby.sql("SELECT timeline_id FROM pg_control_checkpoint()"))
            check(timeline > old_timeline, f"{name} timeline did not advance after promotion")
            check(standby.sql("SELECT pg_is_in_recovery(), marker FROM wal_probe WHERE id=1")
                  == "f|committed-before-promotion", f"{name} cannot read prior commit after promotion")
            check(standby.sql(settings_sql) == expected_settings, f"{name} promoted durability settings differ")
            standby.sql("INSERT INTO wal_probe VALUES (2, 'committed-after-promotion')")
            rows = standby.sql("SELECT id, marker FROM wal_probe ORDER BY id")
            check(rows == "1|committed-before-promotion\n2|committed-after-promotion",
                  f"{name} unexpected promoted rows {rows!r}")
            print(f"{name}: promotion timeline {old_timeline} -> {timeline}; recovery=f; fsync=on; "
                  + rows.replace("\n", "; "), flush=True)
            rewind_and_rejoin(name, primary, standby, rewind, tls, options, timeline, expected_settings, settings_sql)
        print(f"{name}: PASS; both postmasters stopped", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    for option in ("candidate", "pg18-server", "pg18-client", "pg16-bin", "pg16-lib"):
        parser.add_argument(f"--{option}", required=True, type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--only", choices=("iori-postgres", "kaname-postgres"))
    args = parser.parse_args()
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_CONFIG_NOSYSTEM": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    with TemporaryDirectory(prefix="v86-render-", dir="/tmp") as temporary:
        env["HOME"] = temporary
        profiles, fixture = render_profiles(args.candidate, Path(temporary), env)
        if args.only != "kaname-postgres":
            test_pair("iori-postgres", profiles["iori-postgres"], "18.6", args.pg18_server, args.pg18_client,
                      None, fixture, env)
        if args.only != "iori-postgres":
            test_pair("kaname-postgres", profiles["kaname-postgres"], "16.16", args.pg16_bin, args.pg16_bin,
                      args.pg16_lib, fixture, env)
    print(f"PASS: {args.only or 'both PostgreSQL versions'} TLS streaming, promotion, and rewind with rejoin", flush=True)


def interrupted(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Interrupted; local fixture cleanup completed")
    except (AssertionError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: {error}")
