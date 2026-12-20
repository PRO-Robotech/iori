#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Generate one reproducible SPDX 2.3 document per verified Iori release component."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile


SYFT_VERSION = "1.57.2"
# Official linux/amd64 release archive syft_1.57.2_linux_amd64.tar.gz:
# SHA-256 ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
SYFT_SHA256 = "17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5"
SCANNER_CONFIG = {
    "check-for-app-update": False,
    "enrich": [],
    "golang": {
        "search-local-mod-cache-licenses": False,
        "search-local-vendor-licenses": False,
        "search-remote-licenses": False,
        "proxy": "off",
        "main-module-version": {
            "from-ld-flags": False,
            "from-contents": False,
            "from-build-settings": False,
        },
        "use-packages-lib": False,
    },
    "java": {"use-network": False, "use-maven-local-repository": False},
    "javascript": {"search-remote-licenses": False},
    "python": {"search-remote-licenses": False},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def json_line(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n"


def install_scanner(syft, stage):
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "the pinned Syft executable requires Linux/amd64")
    require(syft.is_file() and os.access(syft, os.X_OK), "--syft must point to an executable file")
    scanner = stage / "syft"
    shutil.copyfile(syft, scanner)
    require(sha256(scanner) == SYFT_SHA256, f"--syft must be the official Syft {SYFT_VERSION} Linux/amd64 executable")
    scanner.chmod(0o500)
    config = stage / "syft.yaml"
    config.write_text(json_line(SCANNER_CONFIG), encoding="utf-8")
    home = stage / "home"
    home.mkdir()
    # Construct the whole subprocess environment to exclude per-host configuration and caches.
    environment = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home),
        "XDG_CACHE_HOME": str(home),
        "TMPDIR": str(stage),
        "LC_ALL": "C",
        "TZ": "UTC",
        "PATH": "",
        "GOPROXY": "off",
    }
    return scanner, config, environment


def bundle_timestamp(bundle, components):
    timestamps = set()
    for entry in components.values():
        if "digest" in entry:
            blobs = bundle / entry["path"] / "blobs" / "sha256"
            manifest = read_json(blobs / entry["digest"].removeprefix("sha256:"))
            config = read_json(blobs / manifest["config"]["digest"].removeprefix("sha256:"))
            timestamps.add(config["created"])
    require(len(timestamps) == 1, "OCI components must share a creation timestamp")
    timestamp, = timestamps
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp),
            "OCI creation timestamp must use whole seconds in UTC")
    datetime.datetime.fromisoformat(timestamp)
    return timestamp


def go_inventory(path, component, go_version):
    rows = [line.strip().split("\t") for line in path.read_text(encoding="utf-8").splitlines()]
    module = "github.com/PRO-Robotech/iori"
    package = f"{module}/cmd/{component}"
    if component == "iori-notes":
        package = module = f"{module}/examples/config-secret-postgres"
    require([row for row in rows if row[0] == "path"] == [["path", package]],
            f"unexpected Go build target in {component} build information")
    modules = [row for row in rows if row[0] == "mod"]
    require(len(modules) == 1 and len(modules[0]) >= 3 and modules[0][1] == module,
            f"missing Iori main module in {component} build information")
    # Syft represents Go's unversioned main module as UNKNOWN in SPDX.
    main_version = "UNKNOWN" if modules[0][2] == "(devel)" else modules[0][2]
    main = (modules[0][1], main_version)
    dependencies = set()
    for index, row in enumerate(rows):
        if row[0] != "dep":
            continue
        require(len(row) >= 3, f"invalid Go dependency in {component} build information")
        if index + 1 < len(rows) and rows[index + 1][0] == "=>":
            row = rows[index + 1]
            require(len(row) >= 3 and not row[1].startswith((".", "/")),
                    f"unpinned Go replacement in {component} build information")
        require(row[2].startswith("v"), f"unversioned Go dependency in {component} build information")
        dependencies.add((row[1], row[2]))
    require(dependencies, f"no versioned Go dependencies in {component} build information")
    return {main, ("stdlib", go_version), *dependencies}


def validate_subject(document, component, digest, modules):
    require(document["spdxVersion"] == "SPDX-2.3" and document["SPDXID"] == "SPDXRef-DOCUMENT" and
            f"Tool: syft-{SYFT_VERSION}" in document["creationInfo"]["creators"],
            "Syft did not produce the expected SPDX 2.3 document")
    packages = {package["SPDXID"]: package for package in document["packages"]}
    require(len(packages) == len(document["packages"]), f"duplicate package identifiers in {component} SBOM")
    described = {
        entry["relatedSpdxElement"] for entry in document["relationships"]
        if entry["spdxElementId"] == document["SPDXID"] and entry["relationshipType"] == "DESCRIBES"
    }
    require(len(described) == 1, f"expected one subject in {component} SBOM")
    subject_id, = described
    subject = packages[subject_id]
    hashes = [entry["checksumValue"] for entry in subject.get("checksums", []) if entry["algorithm"] == "SHA256"]
    require(subject["name"] == component and hashes == [digest], f"release subject mismatch in {component} SBOM")

    catalogued = {
        (package["name"], package.get("versionInfo", ""))
        for package in packages.values()
        if any(ref["referenceType"] == "purl" and ref["referenceLocator"].startswith("pkg:golang/")
               for ref in package.get("externalRefs", []))
    }
    missing = sorted(modules - catalogued)
    require(not missing, f"Go build inventory missing from {component} SBOM: {missing}")
    return subject_id


def generate(scanner, config, environment, bundle, component, entry, revision, go_version, timestamp):
    source = "oci-dir" if "digest" in entry else "file"
    digest = entry["digest"].removeprefix("sha256:") if source == "oci-dir" else entry["sha256"]
    result = subprocess.run(
        [scanner, "scan", entry["path"], "--from", source, "--source-name", component,
         "--config", config, "--parallelism", "1", "--output", "spdx-json@2.3", "--quiet"],
        cwd=bundle, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True, timeout=120,
    )
    document = json.loads(result.stdout)
    executable = "iori-launch" if component == "iori-launch-init" else component
    if component == "iori-admin" and source == "oci-dir":
        executable = "iori"
    modules = go_inventory(bundle / entry["buildInfo"]["path"], executable, go_version)
    document["documentDescribes"] = [validate_subject(document, component, digest, modules)]
    # Order the unordered SPDX inventories without changing relationships or license assertions.
    for key in ("packages", "files", "relationships", "hasExtractedLicensingInfos"):
        if key in document:
            document[key].sort(key=json_line)
    document["creationInfo"]["created"] = timestamp
    document["creationInfo"]["comment"] = "Iori normalized the creation time to the release OCI build timestamp."
    del document["documentNamespace"]
    content_hash = hashlib.sha256(json_line(document).encode("utf-8")).hexdigest()
    document["documentNamespace"] = (
        f"https://github.com/PRO-Robotech/iori/spdx/{revision}/{component}/{digest}/{content_hash}"
    )
    return json_line(document)


def build(bundle, revision, syft, output):
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "expected a complete lowercase Git commit ID")
    require(bundle.is_dir() and not bundle.is_symlink(), "bundle must be a directory")
    require(output.name not in ("", ".."), "choose a new output directory")
    output = output.parent.resolve(strict=True) / output.name
    require(not output.exists() and not output.is_symlink(), "output already exists")
    require(not output.is_relative_to(bundle.resolve(strict=True)), "output must be outside the component bundle")

    with tempfile.TemporaryDirectory(prefix=".iori-sbom.", dir=output.parent) as temporary:
        stage = Path(temporary)
        # Validate and scan precisely the same bytes, isolated from changes to the caller's bundle.
        snapshot = stage / "bundle"
        shutil.copytree(bundle, snapshot, symlinks=True)
        verifier = Path(__file__).resolve().with_name("verify-release-components.py")
        subprocess.run([sys.executable, "-I", verifier, snapshot, "--revision", revision],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True)
        release = read_json(snapshot / "release.json")
        require(release["version"] >= 2, "SBOM generation requires release component bundle v2 or later")
        scanner, config, environment = install_scanner(syft, stage)
        components = release["components"]
        timestamp = bundle_timestamp(snapshot, components)
        documents = stage / "documents"
        documents.mkdir(mode=0o755)
        for name, entry in sorted(components.items()):
            result = generate(scanner, config, environment, snapshot, name, entry,
                              revision, release["goVersion"], timestamp)
            (documents / f"{name}.spdx.json").write_text(result, encoding="utf-8")
        subprocess.run(["mv", "-T", "--no-clobber", "--", documents, output], check=True)
        require(not documents.exists(), "output appeared during generation and was left untouched")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--revision", required=True, help="expected full source commit")
    parser.add_argument("--syft", type=Path, required=True, help=f"official Syft {SYFT_VERSION} Linux/amd64 executable")
    parser.add_argument("--output", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    try:
        output = build(args.bundle, args.revision, args.syft, args.output)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"SBOM generation failed: {error}\n")
    print(output)


if __name__ == "__main__":
    main()
