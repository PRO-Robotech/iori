#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Test the pinned Iori Kaname patch with a local cached PostgreSQL 16 image."""

import argparse
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import time


SCRIPTS = Path(__file__).resolve().parent
IMAGE = "postgres@sha256:1a6ab3f5345eb6dbe04a1349529caabdb0ab09293a09590fad07b2246bfa4b54"
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]


def verify(repository, go):
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(("PG", "DOCKER_"))}
    env.update(GOWORK="off", GOENV="off", GOFLAGS="", GOCACHEPROG="", GOMAXPROCS="3", GOPROXY="off", GONOPROXY="none",
               GOSUMDB="off", GOVCS="*:off", GOTOOLCHAIN="local", GOTELEMETRY="off", KUBECONFIG=os.devnull)
    builder = runpy.run_path(str(SCRIPTS / "build-kind-kaname-oci.py"))
    with tempfile.TemporaryDirectory(prefix="iori-membership-pg-", dir="/tmp") as directory:
        scratch = Path(directory)
        env["DOCKER_CONFIG"] = str(scratch / "docker")
        env.setdefault("GOCACHE", str(scratch / "go-cache"))
        source, _ = builder["prepare_source"](repository, scratch)
        shutil.copyfile(SCRIPTS / "testdata" / "kaname-membership_pg_test.go.source",
                        source / "internal/repo/kaname/pg/iori_membership_local_probe_test.go")
        socket = scratch / "socket"
        socket.mkdir()
        socket.chmod(0o777)  # The container's postgres user writes inside our private temporary directory.
        container = subprocess.check_output(DOCKER + [
            "run", "--detach", "--pull=never", "--network=none", "--cpus=1", "--memory=1g",
            "--tmpfs", "/var/lib/postgresql/data:rw,size=512m",
            "--mount", f"type=bind,source={socket},target=/probe",
            "--env", "POSTGRES_USER=membership_probe",
            "--env", "POSTGRES_HOST_AUTH_METHOD=trust",
            "--env", "POSTGRES_DB=postgres", IMAGE,
            "-c", "listen_addresses=", "-c", "unix_socket_directories=/probe,/var/run/postgresql",
        ], env=env, text=True).strip()
        try:
            for _ in range(60):
                ready = subprocess.run(DOCKER + [
                    "exec", container, "sh", "-ec",
                    'test "$(cat /proc/1/comm)" = postgres && pg_isready -h /probe -U membership_probe -d postgres',
                ], env=env, capture_output=True, check=False)
                if ready.returncode == 0:
                    break
                time.sleep(0.5)
            else:
                subprocess.run(DOCKER + ["logs", container], env=env, check=False)
                raise RuntimeError("isolated PostgreSQL did not become ready")
            subprocess.run(DOCKER + ["exec", container, "postgres", "--version"], env=env, check=True)
            env["IORI_MEMBERSHIP_PROBE_DSN"] = (
                f"host={socket} user=membership_probe dbname=postgres search_path=kaname,public "
                f"sslmode=disable passfile={os.devnull}")
            subprocess.run([str(go), "test", "-mod=readonly", "-p=1", "-count=1", "-v",
                            "./internal/repo/kaname/pg", "-run",
                            "^(TestLocalIoriMembershipTransactions|TestIoriTeamOperatorRecipients|"
                            "TestGen1BindingCreationGrantRefusalStopsSignedCommand|TestBindingSequenceInput.*)$"],
                           cwd=source, env=env, check=True)
        finally:
            subprocess.run(DOCKER + ["rm", "--force", container], env=env, check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kaname_repository", type=Path, help="local Git repository containing the pinned Kaname commit")
    parser.add_argument("--go", type=Path, required=True, help="path to the local Go 1.26.12 executable")
    args = parser.parse_args()
    verify(args.kaname_repository.resolve(), args.go.resolve())
