#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Open a signed Iori archive into a new, verified bundle directory."""

import argparse
import ctypes
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


def snapshot_archive(source, snapshot, expected_sha256):
    checksum = hashlib.sha256()
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream, snapshot.open("xb") as copy:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("archive must be a regular file")
        while chunk := stream.read(1 << 20):
            checksum.update(chunk)
            copy.write(chunk)
    if checksum.hexdigest() != expected_sha256:
        raise ValueError("archive SHA-256 mismatch")


def extract_archive(snapshot, directory):
    seen = set()
    with tarfile.open(snapshot, mode="r:gz") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            path = PurePosixPath(name)
            if (not re.fullmatch(r"[a-zA-Z0-9_.+/-]+", name) or path.is_absolute()
                    or ".." in path.parts or path.as_posix() != name or name in seen):
                raise ValueError("invalid or duplicate archive path")
            seen.add(name)
            target = directory / path
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if (name == "." or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or member.issparse() or member.mode & ~0o755):
                raise ValueError("unsupported archive member or file mode")
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as stream, target.open("xb") as out:
                shutil.copyfileobj(stream, out)
            target.chmod(member.mode)
    for path, _, _ in os.walk(directory):
        Path(path).chmod(0o755)


def verify_signature(args, bundle):
    verifier = Path(__file__).with_name("release-evidence.py")
    subprocess.run([
        sys.executable, "-I", str(verifier), "verify", str(bundle), str(args.evidence),
        "--revision", args.revision, "--policy", str(args.policy), "--cosign", str(args.cosign),
    ], stdin=subprocess.DEVNULL, check=True)


def publish_bundle(bundle, destination):
    # Use the kernel's no-replace rename so an occupied destination is preserved.
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise OSError("atomic bundle installation requires renameat2") from error
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    at_fdcwd = -100
    rename_noreplace = 1
    if rename(at_fdcwd, os.fsencode(bundle), at_fdcwd, os.fsencode(destination), rename_noreplace) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def open_bundle(args):
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        raise ValueError("expected a complete lowercase Git commit ID")
    if not re.fullmatch("[0-9a-f]{64}", args.archive_sha256):
        raise ValueError("expected a lowercase SHA-256 for the archive")
    if args.destination.name in ("", ".", ".."):
        raise ValueError("choose a new bundle directory")
    parent = args.destination.parent.resolve(strict=True)
    destination = parent / args.destination.name
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("destination already exists")

    with tempfile.TemporaryDirectory(prefix=".iori-install-", dir=parent) as temporary:
        stage = Path(temporary)
        snapshot = stage / "archive.tar.gz"
        snapshot_archive(args.archive, snapshot, args.archive_sha256)
        bundle = stage / "bundle"
        bundle.mkdir(mode=0o755)
        extract_archive(snapshot, bundle)
        verify_signature(args, bundle)
        publish_bundle(bundle, destination)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--revision", required=True, help="expected full source commit from a trusted channel")
    parser.add_argument("--archive-sha256", required=True, help="expected archive digest from a trusted channel")
    parser.add_argument("--evidence", type=Path, required=True, help="directory with detached release evidence")
    parser.add_argument("--cosign", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True, help="approved local trust policy")
    args = parser.parse_args()
    try:
        destination = open_bundle(args)
    except (OSError, ValueError, tarfile.TarError, EOFError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"could not open verified Iori archive: {error}\n")
    print(destination)


if __name__ == "__main__":
    main()
