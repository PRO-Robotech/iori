#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify the pinned Iori bc521284 local builder evidence offline."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile


REVISION = "bc521284f39296e5b19db46963e9dfec7020f747"
TREE = "cd2184ed8a552fe1b3beba48fcbc538a8b57350e"
RUNBOOK = "8cc031689b3ce2c8f248303f595bcd7e5bf17b3b"
SOURCE = {"gitCommit": REVISION, "gitTree": TREE, "uri": "https://github.com/PRO-Robotech/iori.git"}
BUILDER_DIR = "local-builder-bc521284"
ARCHIVE = "iori-components-linux-amd64-bc521284.tar.gz"
ACCEPTANCE_ROOT = "iori-bc521284-evidence"
ACCEPTANCE = ACCEPTANCE_ROOT + ".tar.gz"
ACCEPTANCE_SHA256 = "be29a805f7bceccca17591b8d10f665b74bd4ac59e2293f8adeafbde913405d9"
REQUEST_SHA256 = "4379577e5f53bfcc6b00d57ca9e3fd59e3f58d93f0e8f6f9c9b551b942ad9e39"
HELPER_SHA256 = "65bb83c0fa4b7dbede9d6fd6fe1861687a59826aa9eaa39a134df306f0dba4fb"
PLATFORM = {"architecture": "amd64", "os": "linux"}
PACKAGE = {
    "archive": {"bytes": 296990121, "file": ARCHIVE,
                "sha256": "3ba6a902416e26b795b4a575427baf99ee3ddb5dafd092c7a23747b074773ec5"},
    "checksumsSha256": "848d418d23d88a137aa8cd8d911d3e55a523c8066fc0c256e7dbc75f58ed61d3",
    "releaseSha256": "572304355a3bb11df842ab12e07413e256577509b8a4bd7a51ce313b830c3f27",
    "platform": PLATFORM, "toolchain": "go1.26.12", "version": 58,
}
NATIVE = {"iori", "iori-launch", "iori-runtime-guard"}
CONTROL_FILES = {
    "README.md", "SHA256SUMS", "archive.sig", "archive.sigstore.json", "build-request.json",
    "local-build.json", "local-build.sig", "local-build.sigstore.json", "local-builder.pub",
}
HEX = r"[0-9a-f]{64}"
PATH = r"[a-zA-Z0-9_.+/-]+"
META_LIMIT = 1 << 20
NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
SPKI_ENV = "IORI_LOCAL_BUILDER_SPKI_SHA256"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


@contextmanager
def open_directory(path, parent=None):
    fd = os.open(path, NOFOLLOW | os.O_DIRECTORY, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_regular(path, parent=None):
    fd = os.open(path, NOFOLLOW, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        require(stat.S_ISREG(os.fstat(fd).st_mode), f"expected a regular file: {path}")
        yield stream


@contextmanager
def open_archive(root, name, digest, size=None):
    with open_regular(name, root) as stream:
        before = os.fstat(stream.fileno())
        require((size is None or before.st_size == size)
                and hashlib.file_digest(stream, "sha256").hexdigest() == digest,
                f"archive size or SHA-256 mismatch: {name}")
        stream.seek(0)
        yield stream
        after = os.fstat(stream.fileno())
        require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns), f"archive changed while being read: {name}")


def read_small(stream, limit, name):
    raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, f"invalid file size: {name}")
    return raw


def release_helpers(path):
    with open_regular(path) as stream:
        raw = read_small(stream, META_LIMIT, "release-evidence.py")
    require(sha256(raw) == HELPER_SHA256, "release-evidence.py SHA-256 mismatch")
    # Execute exactly the bytes just authenticated, without reopening the path.
    namespace = {"__name__": "pinned_release_evidence", "__file__": str(path)}
    exec(compile(raw, str(path), "exec"), namespace)
    return namespace


def fingerprint():
    value = os.environ.get(SPKI_ENV, "")
    require(re.fullmatch(HEX, value), f"set {SPKI_ENV} to the independently obtained SPKI SHA-256")
    return value


def openssl(arguments, reason, *, data=None, stream=None, fds=()):
    try:
        result = subprocess.run(
            ["/usr/bin/openssl", *arguments], input=data, stdin=stream, capture_output=True,
            pass_fds=fds, timeout=90, env={"OPENSSL_CONF": "/dev/null"}, check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError(reason) from error
    require(result.returncode == 0, reason)
    return result.stdout


def canonical_key(raw, expected):
    der = openssl(["pkey", "-pubin", "-outform", "DER"], "invalid builder public key", data=raw)
    p256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
    require(len(der) == 91 and der.startswith(p256), "expected canonical ECDSA P-256 SPKI")
    require(sha256(der) == expected, "builder SPKI SHA-256 mismatch")
    return openssl(["pkey", "-pubin", "-inform", "DER"], "invalid builder SPKI", data=der)


@contextmanager
def memory_file(name, raw):
    with os.fdopen(os.memfd_create(name), "w+b") as stream:
        stream.write(raw)
        stream.seek(0)
        yield stream.fileno()


def verify_signature(key, signature, label, *, data=None, stream=None):
    with memory_file("signature", signature) as sig:
        openssl(["dgst", "-sha256", "-verify", f"/proc/self/fd/{key}",
                 "-signature", f"/proc/self/fd/{sig}"],
                f"signature rejected: {label}", data=data, stream=stream, fds=(key, sig))


def strict_b64(value):
    raw = base64.b64decode(value, validate=True)
    require(base64.b64encode(raw).decode("ascii") == value, "noncanonical base64")
    return raw


def local_bundle(helpers, raw, name, kind, spki):
    data = helpers["decode"](raw)
    require(data.get("verificationMaterial") == {"publicKey": {"hint": base64.b64encode(
        bytes.fromhex(spki)).decode("ascii")}}, f"unexpected local-only public key material: {name}")
    return helpers["bundle_content"](raw, name, kind)


def verify_message_bundle(helpers, raw, name, spki, digest, signature):
    message = local_bundle(helpers, raw, name, "messageSignature", spki)
    require(set(message) == {"messageDigest", "signature"}
            and message["messageDigest"] == {
                "algorithm": "SHA2_256", "digest": base64.b64encode(bytes.fromhex(digest)).decode("ascii"),
            }
            and strict_b64(message["signature"]) == signature, f"message signature bundle mismatch: {name}")


def safe_name(name):
    require(re.fullmatch(PATH, name) and all(part not in {"", ".", ".."} for part in name.split("/")),
            f"unsafe archive or checksum path: {name!r}")
    return name


def checksums(raw):
    entries = {}
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(rf"({HEX})  ({PATH})", line)
        require(match, "malformed SHA256SUMS entry")
        digest, name = match.groups()
        safe_name(name)
        require(name != "SHA256SUMS" and name not in entries, f"duplicate or self-referential checksum: {name}")
        entries[name] = digest
    require(entries, "empty SHA256SUMS")
    return entries


def verify_inventory(expected, actual, label):
    require(expected.keys() == actual.keys(), f"{label} checksum inventory mismatch")
    for name, digest in expected.items():
        require(digest == actual[name], f"{label} checksum mismatch: {name}")


def read_sidecars(root, components):
    files = {}
    layout = {
        "sbom": {name + ".spdx.json" for name in components},
        "provenance": {name + ".sigstore.json" for name in components},
    }

    def read_entries(fd, names, folder, limit):
        for name in sorted(names):
            with open_regular(name, fd) as stream:
                files[folder + name] = read_small(stream, limit, folder + name)

    require(set(os.listdir(root)) == CONTROL_FILES | layout.keys(), "unexpected local sidecar inventory")
    read_entries(root, CONTROL_FILES, "", META_LIMIT)
    for folder, names in layout.items():
        with open_directory(folder, root) as fd:
            require(set(os.listdir(fd)) == names, f"unexpected {folder} inventory")
            read_entries(fd, names, folder + "/", 8 << 20)
    verify_inventory(checksums(files["SHA256SUMS"]),
                     {name: sha256(raw) for name, raw in files.items() if name != "SHA256SUMS"}, "sidecar")
    return files


def read_tar(stream, wanted, prefix=""):
    """Stream member hashes and keep only explicitly named, bounded metadata."""
    seen = set()
    files = {}
    metadata = {}
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            if name in {".", prefix} and member.isdir():
                require(name not in seen, "duplicate archive root")
                seen.add(name)
                continue
            name = safe_name(name)
            if prefix:
                require(name.startswith(prefix + "/"), f"unexpected archive root: {name}")
                name = name[len(prefix) + 1:]
            require(name not in seen, f"duplicate tar member: {name}")
            seen.add(name)
            require(member.isdir() or (member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                                       and not member.issparse() and not member.linkname),
                    f"unsupported tar member: {name}")
            if member.isdir():
                require(member.size == 0, f"non-empty tar directory: {name}")
                continue
            with archive.extractfile(member) as content:
                if name in wanted:
                    raw = read_small(content, META_LIMIT, name)
                    metadata[name] = raw
                    files[name] = sha256(raw)
                else:
                    files[name] = hashlib.file_digest(content, "sha256").hexdigest()
    for name in seen:
        require(all(parent.as_posix() not in files for parent in Path(name).parents),
                f"regular file used as tar directory: {name}")
    require(wanted == metadata.keys(), "missing archive metadata")
    verify_inventory(checksums(metadata["SHA256SUMS"]),
                     {name: digest for name, digest in files.items() if name != "SHA256SUMS"}, "archive")
    return files, metadata


def verify_claims(helpers, files, components, spki):
    decode, encode = helpers["decode"], helpers["encode"]
    index = decode(files["local-build.json"])
    request = decode(files["build-request.json"])
    policy = {
        "buildType": "urn:iori:local:build-release-components:v58",
        "builderId": "urn:iori:local-build:ecdsa-p256:" + spki,
        "externalParameters": {
            "entryPoint": "scripts/build-release-components.sh", "platform": "linux/amd64", "revision": REVISION,
        },
        "sourceUri": SOURCE["uri"],
    }
    require(sha256(files["build-request.json"]) == REQUEST_SHA256, "pinned build request digest mismatch")
    expected_index = {
        "archiveSignatureSha256": sha256(files["archive.sigstore.json"]),
        "authority": "local-builder-only", "builderSPKISha256": spki, "components": index["components"],
        "kind": "IoriLocalBuilderEvidence", "observedBuild": policy, "package": PACKAGE,
        "productionApproval": False, "releaseOwnerSignature": None, "requestSha256": REQUEST_SHA256,
        "signatureLog": "private", "source": SOURCE, "trustedBuild": False, "version": 1,
    }
    require(encode(index) == encode(expected_index), "unexpected signed index metadata or authority")
    require(set(index["components"]) == components and len(components) == 20, "unexpected signed component inventory")
    verification = {
        "bundleMediaType": helpers["BUNDLE_TYPE"], "distinctBuildAndReleaseKeys": True,
        "dssePayloadType": helpers["DSSE_TYPE"], "indexRequiresVerifiedProvenance": True, "ownerApproval": None,
        "policy": None, "predicateType": helpers["PROVENANCE_TYPE"], "signatureLog": "required",
        "statement": helpers["STATEMENT_TYPE"], "trustedRun": None,
    }
    stand = request["stand"]
    require(encode(request) == encode({
        "kind": "IoriBuildReviewRequest", "package": PACKAGE, "productionApproval": False,
        "requestedVerification": verification, "source": SOURCE, "stand": stand,
        "state": "PENDING_TRUSTED_BUILD", "subjects": request["subjects"], "version": 1,
    }), "unexpected build request metadata or authority")
    require(stand["acceptanceFile"] == ACCEPTANCE and stand["acceptanceSha256"] == ACCEPTANCE_SHA256
            and stand["runbookCommit"] == RUNBOOK, "unexpected acceptance request")
    for name, digest in stand["bootstrapDigests"].items():
        require(re.fullmatch(rf"sha256:{HEX}", digest)
                and (name not in components or digest == "sha256:" + index["components"][name]["sha256"]),
                f"bootstrap digest mismatch: {name}")
    return index, request, policy


def verify_acceptance(root, decode):
    with open_archive(root, ACCEPTANCE, ACCEPTANCE_SHA256) as stream:
        _, metadata = read_tar(stream, {"candidate.json", "SHA256SUMS"}, ACCEPTANCE_ROOT)
    candidate = decode(metadata["candidate.json"])
    require(candidate == {
        "format": 58, "install_commit": RUNBOOK, "kind": "iori-bao41-01a27eab", "package": ARCHIVE,
        "release_approved": False, "revision": REVISION, "sha256": PACKAGE["archive"]["sha256"], "tree": TREE,
    } and candidate["release_approved"] is False and type(candidate["format"]) is int,
            "acceptance candidate mismatch or release approval claimed")


def subject_paths(name, digest):
    require(isinstance(digest, str) and re.fullmatch(HEX, digest), f"invalid subject digest: {name}")
    if name in NATIVE:
        path = f"bin/{name}"
        return path, path, "sha256", digest
    path = f"oci/{name}"
    return f"{path}/blobs/sha256/{digest}", path, "digest", "sha256:" + digest


def verify_subjects(helpers, key, spki, sidecars, index, request, policy, files, metadata):
    decode = helpers["decode"]
    release = decode(metadata["release.json"])
    require(files["release.json"] == PACKAGE["releaseSha256"] and files["SHA256SUMS"] == PACKAGE["checksumsSha256"],
            "release.json or package SHA256SUMS digest mismatch")
    components = index["components"]
    require(type(release["version"]) is int and release["version"] == PACKAGE["version"]
            and release["artifact"] == "iori-release-components" and release["sourceRevision"] == REVISION
            and release["goVersion"] == PACKAGE["toolchain"] and release["platform"] == PLATFORM
            and set(release["components"]) == components.keys(), "unexpected package release metadata")

    request_subjects = []
    for name, entry in sorted(components.items()):
        sbom = f"sbom/{name}.spdx.json"
        bundle = f"provenance/{name}.sigstore.json"
        digest = entry["sha256"]
        subject, path, field, value = subject_paths(name, digest)
        require(entry == {"sha256": digest, "spdxSha256": sha256(sidecars[sbom]),
                          "provenanceSha256": sha256(sidecars[bundle])}, f"signed sidecar digests mismatch: {name}")
        component = release["components"][name]
        require(component["path"] == path and component[field] == value
                and files.get(subject) == digest, f"subject bytes or release path mismatch: {name}")
        if name not in NATIVE:
            oci_index = decode(metadata[path + "/index.json"])
            descriptor, = oci_index["manifests"]
            require(type(oci_index["schemaVersion"]) is int and oci_index["schemaVersion"] == 2
                    and descriptor["digest"] == value and descriptor["platform"] == PLATFORM
                    and descriptor["mediaType"] == "application/vnd.oci.image.manifest.v1+json"
                    and descriptor["annotations"]["org.opencontainers.image.ref.name"] == name,
                    f"OCI manifest is not the component subject: {name}")
        request_subjects.append({
            "digest": {"sha256": digest}, "name": name, "requestedBundle": bundle, "spdxFile": sbom,
            "spdxSha256": entry["spdxSha256"], "subjectFile": subject,
        })
        helpers["verify_sbom"](sidecars[sbom], name, digest)
        envelope = local_bundle(helpers, sidecars[bundle], name, "dsseEnvelope", spki)
        verify_dsse(helpers, key, envelope, name, digest, policy)
    require(request["subjects"] == request_subjects, "build request subject inventory or paths mismatch")


def verify_dsse(helpers, key, envelope, name, digest, policy):
    require(set(envelope) == {"payloadType", "payload", "signatures"}
            and envelope["payloadType"] == helpers["DSSE_TYPE"], f"unexpected DSSE envelope: {name}")
    signature, = envelope["signatures"]
    require(set(signature) == {"sig"}, f"unexpected DSSE signature fields: {name}")
    payload = strict_b64(envelope["payload"])
    kind = envelope["payloadType"].encode("ascii")
    pae = b" ".join((b"DSSEv1", str(len(kind)).encode("ascii"), kind, str(len(payload)).encode("ascii"), payload))
    verify_signature(key, strict_b64(signature["sig"]), name, data=pae)
    helpers["verify_statement"](envelope, name, digest, REVISION, policy)
    predicate = helpers["decode"](payload)["predicate"]
    definition = predicate["buildDefinition"]
    require(definition["resolvedDependencies"] == [{"uri": SOURCE["uri"], "digest": {"gitCommit": REVISION}}]
            and definition["internalParameters"] == {
                "goCache": "empty", "goVersion": PACKAGE["toolchain"], "sourceTree": TREE,
            } and predicate["runDetails"]["byproducts"] == [
                {"digest": {"sha256": PACKAGE["releaseSha256"]}, "name": "release.json"},
                {"digest": {"sha256": PACKAGE["archive"]["sha256"]}, "name": ARCHIVE},
            ], f"SLSA source tree or build byproducts mismatch: {name}")


def verify(directory, spki):
    helpers = release_helpers(Path(__file__).resolve().parents[4] / "scripts/release-evidence.py")
    components = helpers["COMPONENTS"][PACKAGE["version"]]
    with open_directory(directory) as root, open_directory(BUILDER_DIR, root) as sidecar_dir:
        sidecars = read_sidecars(sidecar_dir, components)
        pem = canonical_key(sidecars["local-builder.pub"], spki)
        with memory_file("builder-key", pem) as key:
            index_raw = sidecars["local-build.json"]
            verify_message_bundle(helpers, sidecars["local-build.sigstore.json"], "local index", spki,
                                  sha256(index_raw), sidecars["local-build.sig"])
            verify_signature(key, sidecars["local-build.sig"], "local index", data=index_raw)
            index, request, policy = verify_claims(helpers, sidecars, components, spki)
            verify_acceptance(root, helpers["decode"])

            pinned = PACKAGE["archive"]
            with open_archive(root, ARCHIVE, pinned["sha256"], pinned["bytes"]) as stream:
                verify_message_bundle(helpers, sidecars["archive.sigstore.json"], "component archive", spki,
                                      pinned["sha256"], sidecars["archive.sig"])
                verify_signature(key, sidecars["archive.sig"], "component archive", stream=stream)
                stream.seek(0)
                wanted = {"release.json", "SHA256SUMS"} | {f"oci/{name}/index.json" for name in components - NATIVE}
                files, metadata = read_tar(stream, wanted)
            verify_subjects(helpers, key, spki, sidecars, index, request, policy, files, metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    args = parser.parse_args()
    try:
        verify(args.directory, fingerprint())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError,
            RecursionError, tarfile.TarError, EOFError) as error:
        parser.exit(1, f"Local evidence rejected: {error}\n")
    print(f"LOCAL ONLY: verified Iori {REVISION}, 20 subjects, productionApproval=false")


if __name__ == "__main__":
    main()
