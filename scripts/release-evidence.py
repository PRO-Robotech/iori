#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Prepare builder inputs or verify signed evidence for an Iori component bundle."""

import argparse
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


COSIGN_SHA256 = "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6"
HEX_SHA = r"[a-f0-9]{40}"
HEX_SHA256 = r"[a-f0-9]{64}"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"
DSSE_TYPE = "application/vnd.in-toto+json"
BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
V2_COMPONENTS = {"iori", "iori-migrate", "iori-portal", "iori-registry-owner"}
V3_COMPONENTS = V2_COMPONENTS | {"iori-wal-owner"}
V4_COMPONENTS = V3_COMPONENTS | {"iori-vault-role-owner"}
V5_COMPONENTS = V4_COMPONENTS | {"iori-workload-readback"}
V6_COMPONENTS = V5_COMPONENTS | {"iori-admin"}
V7_COMPONENTS = V6_COMPONENTS | {"iori-launch"}
V8_COMPONENTS = V7_COMPONENTS | {"iori-launch-init"}
V9_COMPONENTS = V8_COMPONENTS | {"iori-launch-admission"}
V10_COMPONENTS = V9_COMPONENTS | {"iori-workload-plan-owner"}
V11_COMPONENTS = V10_COMPONENTS | {"iori-workload-effect-owner"}
V12_COMPONENTS = V11_COMPONENTS | {"iori-job-effect-owner"}
V13_COMPONENTS = V12_COMPONENTS | {"iori-api"}
V14_COMPONENTS = V13_COMPONENTS | {"iori-placement-owner"}
V15_COMPONENTS = V14_COMPONENTS | {"iori-retired-route-owner"}
V16_COMPONENTS = V15_COMPONENTS | {"iori-route-effect-owner"}
V17_COMPONENTS = V16_COMPONENTS | {"iori-runtime-guard"}
V18_COMPONENTS = V17_COMPONENTS | {"iori-vault-route"}
V19_COMPONENTS = V18_COMPONENTS | {"iori-workload-delivery-owner"}
V21_COMPONENTS = V19_COMPONENTS | {"iori-vault-projection-owner"}
V22_COMPONENTS = V21_COMPONENTS | {"iori-workload-profile-owner"}
V23_COMPONENTS = V22_COMPONENTS | {"iori-kaname-history-owner"}
V25_COMPONENTS = V23_COMPONENTS | {"iori-controller"}
V29_COMPONENTS = V25_COMPONENTS - {"iori-admin", "iori-migrate"}
V30_COMPONENTS = (V29_COMPONENTS - {"iori-registry-owner", "iori-vault-route", "iori-workload-delivery-owner"}) | {"iori-adapter"}
V31_COMPONENTS = V30_COMPONENTS - {"iori-kaname-history-owner"}
V32_COMPONENTS = V31_COMPONENTS - {"iori-launch-admission"}
V79_COMPONENTS = (V32_COMPONENTS - {"iori-vault-role-owner", "iori-workload-effect-owner", "iori-job-effect-owner"}) | {"iori-admin", "iori-notes"}
COMPONENTS = {
    2: V2_COMPONENTS, 3: V3_COMPONENTS, 4: V4_COMPONENTS, 5: V5_COMPONENTS,
    6: V6_COMPONENTS, 7: V7_COMPONENTS, 8: V8_COMPONENTS, 9: V9_COMPONENTS,
    10: V10_COMPONENTS, 11: V11_COMPONENTS, 12: V12_COMPONENTS, 13: V13_COMPONENTS,
    14: V14_COMPONENTS, 15: V15_COMPONENTS, 16: V16_COMPONENTS,
    17: V17_COMPONENTS, 18: V18_COMPONENTS, 19: V19_COMPONENTS, 20: V19_COMPONENTS,
    21: V21_COMPONENTS, 22: V22_COMPONENTS, 23: V23_COMPONENTS, 24: V23_COMPONENTS, 25: V25_COMPONENTS,
    26: V25_COMPONENTS, 27: V25_COMPONENTS, 28: V25_COMPONENTS, 29: V29_COMPONENTS, 30: V30_COMPONENTS,
    31: V31_COMPONENTS,
    32: V32_COMPONENTS,
    33: V32_COMPONENTS,
    34: V32_COMPONENTS,
    35: V32_COMPONENTS,
    36: V32_COMPONENTS,
    37: V32_COMPONENTS,
    38: V32_COMPONENTS,
    39: V32_COMPONENTS,
    40: V32_COMPONENTS,
    41: V32_COMPONENTS | {"iori-admin"},
    42: V32_COMPONENTS | {"iori-admin"},
    43: V32_COMPONENTS | {"iori-admin"},
    44: V32_COMPONENTS | {"iori-admin"},
    45: V32_COMPONENTS | {"iori-admin"},
    46: V32_COMPONENTS | {"iori-admin"},
    47: V32_COMPONENTS | {"iori-admin"},
    48: V32_COMPONENTS | {"iori-admin"},
    49: V32_COMPONENTS | {"iori-admin"},
    50: V32_COMPONENTS | {"iori-admin"},
    51: V32_COMPONENTS | {"iori-admin"},
    52: V32_COMPONENTS | {"iori-admin"},
    53: V32_COMPONENTS | {"iori-admin"},
    54: V32_COMPONENTS | {"iori-admin"},
    55: V32_COMPONENTS | {"iori-admin"},
    56: V32_COMPONENTS | {"iori-admin"},
    57: V32_COMPONENTS | {"iori-admin"},
    58: V32_COMPONENTS | {"iori-admin"},
    59: V32_COMPONENTS | {"iori-admin"},
    60: V32_COMPONENTS | {"iori-admin"},
    61: V32_COMPONENTS | {"iori-admin"},
    62: V32_COMPONENTS | {"iori-admin"},
    63: V32_COMPONENTS | {"iori-admin"},
    64: V32_COMPONENTS | {"iori-admin"},
    65: V32_COMPONENTS | {"iori-admin"},
    66: V32_COMPONENTS | {"iori-admin"},
    67: V32_COMPONENTS | {"iori-admin"},
    68: V32_COMPONENTS | {"iori-admin"},
    69: V32_COMPONENTS | {"iori-admin"},
    70: V32_COMPONENTS | {"iori-admin"},
    71: V32_COMPONENTS | {"iori-admin"},
    72: V32_COMPONENTS | {"iori-admin"},
    73: V32_COMPONENTS | {"iori-admin"},
    74: V32_COMPONENTS | {"iori-admin"},
    75: V32_COMPONENTS | {"iori-admin"},
    76: V32_COMPONENTS | {"iori-admin"},
    77: V32_COMPONENTS | {"iori-admin"},
    78: (V32_COMPONENTS - {"iori-vault-role-owner"}) | {"iori-admin", "iori-notes"},
    79: V79_COMPONENTS,
    80: V79_COMPONENTS,
    81: V79_COMPONENTS,
    82: V79_COMPONENTS,
    83: V79_COMPONENTS,
    84: V79_COMPONENTS,
    85: V79_COMPONENTS,
    86: V79_COMPONENTS,
    87: V79_COMPONENTS,
    88: V79_COMPONENTS,
}
POLICY_FIELDS = {
    "version", "sourceUri", "builderId", "buildType", "externalParameters",
    "buildKeyFile", "releaseKeyFile", "signatureLog",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def invalid_number(_value):
    raise ValueError("invalid JSON number")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_number)


def encode(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode()


def read_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "expected a regular file")
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "invalid evidence file size")
    return raw


def checked_output(arguments, reason, *, input_data=None):
    try:
        result = subprocess.run(arguments, input=input_data, capture_output=True, timeout=35, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError(reason) from exc
    require(result.returncode == 0, reason)
    return result.stdout


def read_policy(path):
    policy = decode(read_regular(path, 64 << 10))
    require(isinstance(policy, dict) and (set(policy) - {"trustedRootFile"}) == POLICY_FIELDS,
            "invalid release policy fields")
    require(type(policy["version"]) is int and policy["version"] == 1
            and isinstance(policy["externalParameters"], dict), "invalid release policy version or parameters")
    for field in ("sourceUri", "builderId", "buildType", "buildKeyFile", "releaseKeyFile"):
        value = policy[field]
        require(isinstance(value, str) and value.strip() == value and value and len(value) <= 4096,
                "invalid release policy value")
    match policy["signatureLog"]:
        case "required":
            require(isinstance(policy.get("trustedRootFile"), str), "signature log requires pinned Sigstore roots")
        case "private":
            require("trustedRootFile" not in policy, "private key-only policy does not accept log roots")
        case _:
            raise ValueError("unknown signature log policy")
    for field in ("buildKeyFile", "releaseKeyFile", "trustedRootFile"):
        if field in policy:
            require(Path(policy[field]).is_absolute(), "trust material paths must be absolute")
    return policy


def load_policy(path, stage):
    policy = read_policy(path)

    def material(field, limit):
        return read_regular(Path(policy[field]), limit)

    keys = {}
    for key in ("build", "release"):
        public_key = material(key + "KeyFile", 64 << 10)
        spki = checked_output(["openssl", "pkey", "-pubin", "-outform", "DER"],
                              "invalid release trust key", input_data=public_key)
        keys[key] = (stage / (key + ".pub"), spki)
        # Use the same canonical key for comparison and verification.
        pem = checked_output(["openssl", "pkey", "-pubin", "-inform", "DER"],
                             "could not encode release trust key", input_data=spki)
        keys[key][0].write_bytes(pem)
    require(keys["build"][1] != keys["release"][1], "build and release trust keys must be distinct")

    if policy["signatureLog"] == "required":
        root = stage / "trusted-root.json"
        root.write_bytes(material("trustedRootFile", 2 << 20))
        flags = ["--trusted-root", str(root)]
    else:
        flags = ["--insecure-ignore-tlog=true"]
    return policy, keys["build"][0], keys["release"][0], flags


def verify_sbom(raw, name, digest):
    data = decode(raw)
    require(data["spdxVersion"] == "SPDX-2.3" and data["SPDXID"] == "SPDXRef-DOCUMENT"
            and data["dataLicense"] == "CC0-1.0", f"unexpected SPDX version or document identity: {name}")
    packages = data["packages"]
    identifiers = [package["SPDXID"] for package in packages]
    described = data["documentDescribes"]
    require(isinstance(described, list) and len(described) == 1 and len(identifiers) == len(set(identifiers)),
            f"ambiguous SPDX subject: {name}")
    relationships = {item["relatedSpdxElement"] for item in data["relationships"]
                     if item["spdxElementId"] == "SPDXRef-DOCUMENT" and item["relationshipType"] == "DESCRIBES"}
    require(relationships == set(described), f"conflicting SPDX subject relationship: {name}")
    subject = next((package for package in packages if package["SPDXID"] == described[0]), {})
    checksum = [entry["checksumValue"] for entry in subject.get("checksums", []) if entry["algorithm"] == "SHA256"]
    require(subject.get("name") == name and checksum == [digest], f"SPDX subject digest mismatch: {name}")


def bundle_content(raw, name, kind):
    bundle = decode(raw)
    require(set(bundle) == {"mediaType", "verificationMaterial", kind} and bundle["mediaType"] == BUNDLE_TYPE,
            f"unexpected Sigstore bundle format: {name}")
    material = bundle["verificationMaterial"]
    require(isinstance(material.get("publicKey"), dict)
            and set(material) <= {"publicKey", "tlogEntries", "timestampVerificationData"},
            f"Sigstore bundle must use key-based verification: {name}")
    return bundle[kind]


def verify_statement(envelope, name, digest, revision, policy):
    require(envelope["payloadType"] == DSSE_TYPE and len(envelope["signatures"]) == 1,
            f"unexpected provenance envelope: {name}")
    statement = decode(base64.b64decode(envelope["payload"], validate=True))
    require(statement["_type"] == STATEMENT_TYPE and statement["predicateType"] == PROVENANCE_TYPE
            and statement["subject"] == [{"name": name, "digest": {"sha256": digest}}],
            f"provenance subject mismatch: {name}")
    verify_build_claims(statement["predicate"], revision, policy, name)


def verify_build_claims(predicate, revision, policy, name):
    definition = predicate["buildDefinition"]
    builder = predicate["runDetails"]["builder"]["id"]
    require(builder == policy["builderId"] and definition["buildType"] == policy["buildType"]
            and encode(definition["externalParameters"]) == encode(policy["externalParameters"]),
            f"provenance builder or parameters mismatch: {name}")
    source = [dependency for dependency in definition["resolvedDependencies"] if dependency["uri"] == policy["sourceUri"]]
    require(len(source) == 1 and source[0]["digest"].get("gitCommit") == revision,
            f"provenance source revision mismatch: {name}")


def component_digest(component):
    return component["digest"].removeprefix("sha256:") if "digest" in component else component["sha256"]


def publish_directory(staging, destination):
    # POSIX rename can replace an empty directory. Use Linux's no-replace
    # variant so a concurrent publisher cannot overwrite the destination.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    require(rename is not None, "atomic builder output requires renameat2")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    at_fdcwd, rename_noreplace = -100, 1
    if rename(at_fdcwd, os.fsencode(staging), at_fdcwd, os.fsencode(destination), rename_noreplace):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def prepare_builder_inputs(args):
    destination = args.evidence.parent.resolve(strict=True) / args.evidence.name
    require(not destination.is_relative_to(args.bundle.resolve()), "builder output must be outside the component bundle")
    require(not os.path.lexists(destination), "builder output already exists")
    policy = read_policy(args.policy)
    predicate = decode(read_regular(args.build_metadata, 1 << 20))
    require(isinstance(predicate, dict) and set(predicate) == {"buildDefinition", "runDetails"}
            and all(isinstance(value, dict) for value in predicate.values()), "invalid builder run metadata fields")
    definition = predicate["buildDefinition"]
    details = predicate["runDetails"]
    dependencies = definition.get("resolvedDependencies")
    builder = details.get("builder")
    require(isinstance(dependencies, list) and isinstance(builder, dict)
            and all(isinstance(dependency, dict) and isinstance(dependency.get("uri"), str)
                    for dependency in dependencies), "invalid builder run metadata structure")
    for document, field, expected_type in (
        (definition, "internalParameters", dict), (details, "metadata", dict), (details, "byproducts", list),
        (builder, "version", dict), (builder, "builderDependencies", list),
    ):
        require(field not in document or isinstance(document[field], expected_type),
                f"invalid builder run metadata field: {field}")
    verify_build_claims(predicate, args.revision, policy, "builder run metadata")

    # Use the inventory returned by the verifier, without reopening release.json.
    verifier = runpy.run_path(str(Path(__file__).resolve().with_name("verify-release-components.py")))
    components = verifier["verify"](args.bundle, args.revision)
    require(set(components) in COMPONENTS.values(), "unsupported signed component inventory")
    index = {"version": 1, "sourceRevision": args.revision, "components": {}}
    with tempfile.TemporaryDirectory(prefix=".iori-builder-", dir=destination.parent) as temporary:
        staging = Path(temporary) / "output"
        staging.mkdir(mode=0o700)
        for name, component in sorted(components.items()):
            digest = component_digest(component)
            path = component["path"]
            if "digest" in component:
                require(component["digest"] == "sha256:" + digest and path == f"oci/{name}",
                        f"invalid OCI component subject: {name}")
                path += f"/blobs/sha256/{digest}"
            else:
                require(path == f"bin/{name}", f"invalid native component subject: {name}")
            require(re.fullmatch(HEX_SHA256, digest), f"invalid component SHA-256: {name}")
            statement = {
                "_type": STATEMENT_TYPE, "predicateType": PROVENANCE_TYPE,
                "subject": [{"name": name, "digest": {"sha256": digest}}], "predicate": predicate,
            }
            filename = name + ".json"
            raw = encode(statement)
            require(len(raw) <= 1 << 20, "builder Statement exceeds size limit")
            (staging / filename).write_bytes(raw)
            index["components"][name] = {"path": path, "sha256": digest, "statement": filename}
        (staging / "builder-inputs.json").write_bytes(encode(index))
        publish_directory(staging, destination)
    print(destination / "builder-inputs.json")


def prepare_index(args, policy, build_key, cosign_flags, stage):
    verifier = Path(__file__).with_name("verify-release-components.py")
    checked_output([sys.executable, "-I", str(verifier), str(args.bundle), "--revision", args.revision],
                   "component bundle verification failed")
    release_raw = read_regular(args.bundle / "release.json", 1 << 20)
    release = decode(release_raw)
    version = release["version"]
    components = release["components"]
    require(type(version) is int and version in COMPONENTS and isinstance(components, dict)
            and set(components) == COMPONENTS[version], "unsupported signed component inventory")
    for directory, suffix in (("sbom", ".spdx.json"), ("provenance", ".sigstore.json")):
        expected = {name + suffix for name in components}
        actual = {path.name for path in (args.evidence / directory).glob("*" + suffix)}
        require(actual == expected, f"unexpected {directory} inventory")
    checksums = read_regular(args.bundle / "SHA256SUMS", 1 << 20)
    index = {
        "version": 1, "sourceRevision": args.revision, "releaseSha256": hashlib.sha256(release_raw).hexdigest(),
        "checksumsSha256": hashlib.sha256(checksums).hexdigest(), "components": {},
    }
    for name, component in sorted(components.items()):
        subject = component_digest(component)
        raw_sbom = read_regular(args.evidence / "sbom" / (name + ".spdx.json"), 8 << 20)
        raw_bundle = read_regular(args.evidence / "provenance" / (name + ".sigstore.json"), 2 << 20)
        envelope = bundle_content(raw_bundle, name, "dsseEnvelope")
        saved_bundle = stage / (name + ".sigstore.json")
        saved_bundle.write_bytes(raw_bundle)
        checked_output([
            str(args.cosign), "verify-blob-attestation", "--key", str(build_key),
            "--bundle", str(saved_bundle), "--type", PROVENANCE_TYPE,
            "--digest", subject, "--digestAlg", "sha256", "--check-claims=true", *cosign_flags,
        ], f"provenance signature or artifact digest rejected: {name}")
        verify_statement(envelope, name, subject, args.revision, policy)
        verify_sbom(raw_sbom, name, subject)
        index["components"][name] = {
            "sha256": subject, "sbomSha256": hashlib.sha256(raw_sbom).hexdigest(),
            "provenanceSha256": hashlib.sha256(raw_bundle).hexdigest(),
        }
    return index


def run(args):
    require(re.fullmatch(HEX_SHA, args.revision), "expected a full Git commit SHA")
    if args.operation == "prepare-builder-inputs":
        prepare_builder_inputs(args)
        return
    args.cosign = args.cosign.resolve(strict=True)
    require(args.cosign.is_file(), "Cosign must be a regular file")
    require(not args.evidence.resolve().is_relative_to(args.bundle.resolve()), "evidence must be outside the component bundle")
    for directory in (args.evidence, args.evidence / "sbom", args.evidence / "provenance"):
        require(directory.is_dir() and not directory.is_symlink(), "invalid evidence directory")
    destination = args.evidence / "release-evidence.json"
    with tempfile.TemporaryDirectory(prefix="iori-evidence-") as tmp:
        stage = Path(tmp)
        cosign = stage / "cosign"
        shutil.copyfile(args.cosign, cosign)
        with cosign.open("rb") as tool:
            require(hashlib.file_digest(tool, "sha256").hexdigest() == COSIGN_SHA256, "untrusted Cosign binary")
        cosign.chmod(0o500)
        args.cosign = cosign
        policy, build_key, release_key, flags = load_policy(args.policy, stage)
        index = prepare_index(args, policy, build_key, flags, stage)
        index_file = stage / "release-evidence.json"
        if args.operation == "prepare":
            with tempfile.NamedTemporaryFile(prefix=".iori-index-", dir=args.evidence) as output:
                output.write(encode(index))
                output.flush()
                os.link(output.name, destination)
            print(destination)
            return

        raw_index = read_regular(destination, 64 << 10)
        require(encode(decode(raw_index)) == encode(index), "signed release index differs from verified evidence")
        index_file.write_bytes(raw_index)
        signature = stage / "release.sigstore.json"
        raw_signature = read_regular(args.evidence / "release.sigstore.json", 2 << 20)
        bundle_content(raw_signature, "release index", "messageSignature")
        signature.write_bytes(raw_signature)
        checked_output([
            str(args.cosign), "verify-blob", "--key", str(release_key), "--bundle", str(signature),
            *flags, str(index_file),
        ], "release index signature rejected")
    print(f"Verified signed evidence for Iori {args.revision}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "verify", "prepare-builder-inputs"))
    parser.add_argument("bundle", type=Path)
    parser.add_argument("evidence", type=Path, help="signed evidence directory or new builder output directory")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--cosign", type=Path, help="pinned Cosign executable for prepare and verify")
    parser.add_argument("--build-metadata", type=Path, help="actual SLSA predicate JSON for prepare-builder-inputs")
    parser.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args()
    if args.operation == "prepare-builder-inputs":
        if args.build_metadata is None or args.cosign is not None:
            parser.error("prepare-builder-inputs requires --build-metadata and does not use --cosign")
    elif args.cosign is None or args.build_metadata is not None:
        parser.error("prepare and verify require --cosign and do not use --build-metadata")
    try:
        run(args)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, tarfile.TarError, EOFError) as error:
        parser.exit(1, f"release evidence rejected: {error}\n")


if __name__ == "__main__":
    main()
