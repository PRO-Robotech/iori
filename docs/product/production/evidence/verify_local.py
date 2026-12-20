#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify local Iori builder evidence for a pinned source revision offline."""

import argparse
import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
from types import MappingProxyType


SOURCE_URI = "https://github.com/PRO-Robotech/iori.git"
PLATFORM = {"architecture": "amd64", "os": "linux"}
NATIVE = {"iori", "iori-launch", "iori-runtime-guard"}
CONTROL_FILES = {
    "README.md", "SHA256SUMS", "archive.sig", "archive.sigstore.json", "build-request.json",
    "local-build.json", "local-build.sig", "local-build.sigstore.json", "local-builder.pub",
}
HEX = r"[0-9a-f]{64}"
GIT_SHA = r"[0-9a-f]{40}"
PATH = r"[a-zA-Z0-9_.+/-]+"
META_LIMIT = 1 << 20
NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
SPKI_ENV = "IORI_LOCAL_BUILDER_SPKI_SHA256"


@dataclass(frozen=True, slots=True)
class CandidatePin:
    revision: str
    tree: str
    runbook_commit: str
    builder_dir: str
    acceptance_root: str
    acceptance_kind: str
    acceptance_sha256: str
    request_sha256: str
    helper_sha256: str
    archive_file: str
    archive_bytes: int
    archive_sha256: str
    checksums_sha256: str
    release_sha256: str
    package_version: int
    toolchain: str
    component_count: int

    @property
    def acceptance_file(self):
        return self.acceptance_root + ".tar.gz"

    @property
    def source(self):
        return {"gitCommit": self.revision, "gitTree": self.tree, "uri": SOURCE_URI}

    @property
    def package(self):
        return {
            "archive": {"bytes": self.archive_bytes, "file": self.archive_file, "sha256": self.archive_sha256},
            "checksumsSha256": self.checksums_sha256, "releaseSha256": self.release_sha256,
            "platform": PLATFORM.copy(), "toolchain": self.toolchain, "version": self.package_version,
        }


# Authenticate the exact verifier executed from this checkout. The v61 profile
# keeps the v60 component set. Pinned v58 and v59 claims remain unchanged.
HELPER_SHA256 = "09b2941e7b12f9dde3020cdf64695dff02b4522819dfd50bbb54526e11751478"
HELPER_PATH = Path(__file__).resolve().parents[4] / "scripts/testdata/release-evidence-v73.py"


BC521284 = CandidatePin(
    revision="bc521284f39296e5b19db46963e9dfec7020f747",
    tree="cd2184ed8a552fe1b3beba48fcbc538a8b57350e",
    runbook_commit="8cc031689b3ce2c8f248303f595bcd7e5bf17b3b",
    builder_dir="local-builder-bc521284",
    acceptance_root="iori-bc521284-evidence",
    acceptance_kind="iori-bao41-01a27eab",
    acceptance_sha256="be29a805f7bceccca17591b8d10f665b74bd4ac59e2293f8adeafbde913405d9",
    request_sha256="4379577e5f53bfcc6b00d57ca9e3fd59e3f58d93f0e8f6f9c9b551b942ad9e39",
    helper_sha256=HELPER_SHA256,
    archive_file="iori-components-linux-amd64-bc521284.tar.gz",
    archive_bytes=296990121,
    archive_sha256="3ba6a902416e26b795b4a575427baf99ee3ddb5dafd092c7a23747b074773ec5",
    checksums_sha256="848d418d23d88a137aa8cd8d911d3e55a523c8066fc0c256e7dbc75f58ed61d3",
    release_sha256="572304355a3bb11df842ab12e07413e256577509b8a4bd7a51ce313b830c3f27",
    package_version=58,
    toolchain="go1.26.12",
    component_count=20,
)
KIND_83FCF8DD = CandidatePin(
    revision="83fcf8dd1a379eff5e311716913bbd8d14404e29",
    tree="3fdbc79a1f1d8de56f00a49c7f5c5190f84855d5",
    runbook_commit="61a36b50d87f181cc4d730a41f85a1e6cb592151",
    builder_dir="local-builder-83fcf8dd",
    acceptance_root="iori-83fcf8dd-evidence",
    acceptance_kind="iori-bao50-01a27eab",
    acceptance_sha256="9c73642bb01112359cb08d55550aab2c6292b9c288e898b0a32e4f92d3c34852",
    request_sha256="287393d43b589eb6c90e700e5a129a1ef212b15fb3d547f2e993cb7ba711b629",
    helper_sha256=HELPER_SHA256,
    archive_file="iori-components-linux-amd64-83fcf8dd.tar.gz",
    archive_bytes=297249911,
    archive_sha256="353a05a7acf42edb06343b1eb652a5740a820b41ee4258c330980e0094b3d2eb",
    checksums_sha256="9f4d5d183c1ff7b68137211064f58aacf6113011acf14f8f586e76300cc3e32e",
    release_sha256="311669271be5fe717d8d252050a486c4097f647c4c2dd89adfc4d519597bb289",
    package_version=59,
    toolchain="go1.26.12",
    component_count=20,
)
PINS = MappingProxyType({pin.revision: pin for pin in (BC521284, KIND_83FCF8DD)})


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def select_pin(revision):
    require(re.fullmatch(GIT_SHA, revision), "expected a full lowercase source commit SHA")
    require(revision in PINS, f"unknown candidate revision: {revision}")
    return PINS[revision]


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


def release_helpers(path, expected_digest):
    with open_regular(path) as stream:
        raw = read_small(stream, META_LIMIT, "release-evidence.py")
    require(sha256(raw) == expected_digest, "release-evidence.py SHA-256 mismatch")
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


def verify_claims(helpers, files, components, spki, pin):
    decode, encode = helpers["decode"], helpers["encode"]
    require(sha256(files["build-request.json"]) == pin.request_sha256, "pinned build request digest mismatch")
    index = decode(files["local-build.json"])
    request = decode(files["build-request.json"])
    package, source = pin.package, pin.source
    policy = {
        "buildType": f"urn:iori:local:build-release-components:v{pin.package_version}",
        "builderId": "urn:iori:local-build:ecdsa-p256:" + spki,
        "externalParameters": {
            "entryPoint": "scripts/build-release-components.sh", "platform": "linux/amd64", "revision": pin.revision,
        },
        "sourceUri": SOURCE_URI,
    }
    expected_index = {
        "archiveSignatureSha256": sha256(files["archive.sigstore.json"]),
        "authority": "local-builder-only", "builderSPKISha256": spki, "components": index["components"],
        "kind": "IoriLocalBuilderEvidence", "observedBuild": policy, "package": package,
        "productionApproval": False, "releaseOwnerSignature": None, "requestSha256": pin.request_sha256,
        "signatureLog": "private", "source": source, "trustedBuild": False, "version": 1,
    }
    require(encode(index) == encode(expected_index), "unexpected signed index metadata or authority")
    require(set(index["components"]) == components and len(components) == pin.component_count,
            "unexpected signed component inventory")
    verification = {
        "bundleMediaType": helpers["BUNDLE_TYPE"], "distinctBuildAndReleaseKeys": True,
        "dssePayloadType": helpers["DSSE_TYPE"], "indexRequiresVerifiedProvenance": True, "ownerApproval": None,
        "policy": None, "predicateType": helpers["PROVENANCE_TYPE"], "signatureLog": "required",
        "statement": helpers["STATEMENT_TYPE"], "trustedRun": None,
    }
    stand = request["stand"]
    require(encode(request) == encode({
        "kind": "IoriBuildReviewRequest", "package": package, "productionApproval": False,
        "requestedVerification": verification, "source": source, "stand": stand,
        "state": "PENDING_TRUSTED_BUILD", "subjects": request["subjects"], "version": 1,
    }), "unexpected build request metadata or authority")
    require(stand["acceptanceFile"] == pin.acceptance_file and stand["acceptanceSha256"] == pin.acceptance_sha256
            and stand["runbookCommit"] == pin.runbook_commit, "unexpected acceptance request")
    for name, digest in stand["bootstrapDigests"].items():
        require(re.fullmatch(rf"sha256:{HEX}", digest)
                and (name not in components or digest == "sha256:" + index["components"][name]["sha256"]),
                f"bootstrap digest mismatch: {name}")
    return index, request, policy


def verify_acceptance(root, decode, pin):
    with open_archive(root, pin.acceptance_file, pin.acceptance_sha256) as stream:
        _, metadata = read_tar(stream, {"candidate.json", "SHA256SUMS"}, pin.acceptance_root)
    candidate = decode(metadata["candidate.json"])
    require(candidate == {
        "format": pin.package_version, "install_commit": pin.runbook_commit, "kind": pin.acceptance_kind,
        "package": pin.archive_file, "release_approved": False, "revision": pin.revision,
        "sha256": pin.archive_sha256, "tree": pin.tree,
    } and candidate["release_approved"] is False and type(candidate["format"]) is int,
            "acceptance candidate mismatch or release approval claimed")


def subject_paths(name, digest):
    require(isinstance(digest, str) and re.fullmatch(HEX, digest), f"invalid subject digest: {name}")
    if name in NATIVE:
        path = f"bin/{name}"
        return path, path, "sha256", digest
    path = f"oci/{name}"
    return f"{path}/blobs/sha256/{digest}", path, "digest", "sha256:" + digest


def verify_subjects(helpers, key, spki, sidecars, index, request, policy, files, metadata, pin):
    decode = helpers["decode"]
    release = decode(metadata["release.json"])
    require(files["release.json"] == pin.release_sha256 and files["SHA256SUMS"] == pin.checksums_sha256,
            "release.json or package SHA256SUMS digest mismatch")
    components = index["components"]
    require(type(release["version"]) is int and release["version"] == pin.package_version
            and release["artifact"] == "iori-release-components" and release["sourceRevision"] == pin.revision
            and release["goVersion"] == pin.toolchain and release["platform"] == PLATFORM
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
        verify_dsse(helpers, key, envelope, name, digest, policy, pin)
    require(request["subjects"] == request_subjects, "build request subject inventory or paths mismatch")


def verify_dsse(helpers, key, envelope, name, digest, policy, pin):
    require(set(envelope) == {"payloadType", "payload", "signatures"}
            and envelope["payloadType"] == helpers["DSSE_TYPE"], f"unexpected DSSE envelope: {name}")
    signature, = envelope["signatures"]
    require(set(signature) == {"sig"}, f"unexpected DSSE signature fields: {name}")
    payload = strict_b64(envelope["payload"])
    kind = envelope["payloadType"].encode("ascii")
    pae = b" ".join((b"DSSEv1", str(len(kind)).encode("ascii"), kind, str(len(payload)).encode("ascii"), payload))
    verify_signature(key, strict_b64(signature["sig"]), name, data=pae)
    helpers["verify_statement"](envelope, name, digest, pin.revision, policy)
    predicate = helpers["decode"](payload)["predicate"]
    definition = predicate["buildDefinition"]
    require(definition["resolvedDependencies"] == [{"uri": SOURCE_URI, "digest": {"gitCommit": pin.revision}}]
            and definition["internalParameters"] == {
                "goCache": "empty", "goVersion": pin.toolchain, "sourceTree": pin.tree,
            } and predicate["runDetails"]["byproducts"] == [
                {"digest": {"sha256": pin.release_sha256}, "name": "release.json"},
                {"digest": {"sha256": pin.archive_sha256}, "name": pin.archive_file},
            ], f"SLSA source tree or build byproducts mismatch: {name}")


def verify(directory, spki, pin):
    helpers = release_helpers(HELPER_PATH, pin.helper_sha256)
    components = helpers["COMPONENTS"][pin.package_version]
    with open_directory(directory) as root, open_directory(pin.builder_dir, root) as sidecar_dir:
        sidecars = read_sidecars(sidecar_dir, components)
        pem = canonical_key(sidecars["local-builder.pub"], spki)
        with memory_file("builder-key", pem) as key:
            index_raw = sidecars["local-build.json"]
            verify_message_bundle(helpers, sidecars["local-build.sigstore.json"], "local index", spki,
                                  sha256(index_raw), sidecars["local-build.sig"])
            verify_signature(key, sidecars["local-build.sig"], "local index", data=index_raw)
            index, request, policy = verify_claims(helpers, sidecars, components, spki, pin)
            verify_acceptance(root, helpers["decode"], pin)

            with open_archive(root, pin.archive_file, pin.archive_sha256, pin.archive_bytes) as stream:
                verify_message_bundle(helpers, sidecars["archive.sigstore.json"], "component archive", spki,
                                      pin.archive_sha256, sidecars["archive.sig"])
                verify_signature(key, sidecars["archive.sig"], "component archive", stream=stream)
                stream.seek(0)
                wanted = {"release.json", "SHA256SUMS"} | {f"oci/{name}/index.json" for name in components - NATIVE}
                files, metadata = read_tar(stream, wanted)
            verify_subjects(helpers, key, spki, sidecars, index, request, policy, files, metadata, pin)


def main(*, fixed_pin=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    if fixed_pin is None:
        parser.add_argument("--revision", required=True, help="full source commit SHA from the built-in trust pins")
    args = parser.parse_args()
    try:
        pin = select_pin(args.revision) if fixed_pin is None else fixed_pin
        verify(args.directory, fingerprint(), pin)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError,
            RecursionError, tarfile.TarError, EOFError) as error:
        parser.exit(1, f"Local evidence rejected: {error}\n")
    print(f"LOCAL ONLY: verified Iori {pin.revision}, {pin.component_count} subjects, productionApproval=false")


if __name__ == "__main__":
    main()
