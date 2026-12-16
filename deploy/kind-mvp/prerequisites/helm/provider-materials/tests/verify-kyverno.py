#!/usr/bin/env python3
"""Verify the Kyverno Zot materials and the pinned Kind admission render offline."""

import argparse
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import yaml


CHART = Path(__file__).resolve().parents[1]
PREREQUISITES = CHART.parents[1]
ARCHIVE_DIGEST = "55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301"
REGISTRY = "zot.prt-zot.svc.cluster.local:5000"
READER_SECRET = "iori-zot-admission-read"
CA_CONFIGMAP = "iori-zot-admission-ca"
NAMESPACE = "prt-kyverno"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def render(*args, refusal=None):
    result = subprocess.run(["helm", "template", *args], capture_output=True, timeout=25)
    if refusal:
        require(result.returncode != 0 and refusal.encode() in result.stderr, "expected Helm refusal was not observed")
        return []
    require(result.returncode == 0, "Helm failed during offline verification")
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def decode(data):
    return base64.b64decode(data, validate=True)


def verify_materials(root):
    zot = {doc["metadata"]["name"]: doc for doc in
           render("zot-materials", CHART, "-n", "prt-zot", "--set", "profile=zot")}
    source = {"reader": zot["zot-iori-reader"], "ca": zot["zot-ca"]}
    fixture = root / "provider-materials"
    shutil.copytree(CHART, fixture, ignore=shutil.ignore_patterns("tests"))
    template = fixture / "templates/kyverno.yaml"
    body = template.read_text()
    for lookup, field in (
        ('lookup "v1" "Secret" "prt-zot" "zot-iori-reader"', "reader"),
        ('lookup "v1" "ConfigMap" "prt-zot" "zot-ca"', "ca"),
    ):
        require(body.count(lookup) == 1, "the scoped Zot lookup changed")
        body = body.replace(lookup, "get .Values.lookupFixture " + json.dumps(field))
    template.write_text(body)
    schema = fixture / "values.schema.json"
    properties = json.loads(schema.read_bytes())
    properties["properties"]["lookupFixture"] = {"type": "object"}
    schema.write_text(json.dumps(properties))
    values = root / "lookup.private.json"
    values.write_text(json.dumps({"lookupFixture": source}))
    args = ("iori-kyverno-zot-materials", fixture, "-n", NAMESPACE, "--set", "profile=kyverno", "-f", values)
    documents = render(*args)
    require(len(documents) == 2 and all(doc["metadata"]["namespace"] == NAMESPACE and doc["immutable"]
            for doc in documents), "unexpected Kyverno materials render")
    secret, ca = sorted(documents, key=lambda document: document["kind"], reverse=True)
    require(secret["kind"] == "Secret" and secret["metadata"]["name"] == READER_SECRET
            and secret["type"] == "kubernetes.io/dockerconfigjson" and set(secret["data"]) == {".dockerconfigjson"},
            "unexpected Kyverno registry Secret")
    require(ca["kind"] == "ConfigMap" and ca["metadata"]["name"] == CA_CONFIGMAP and ca["data"] == source["ca"]["data"],
            "the public Zot CA was changed")
    credential = json.loads(decode(secret["data"][".dockerconfigjson"]))
    password = decode(source["reader"]["data"]["password"])
    require(credential == {"auths": {REGISTRY: {"auth": base64.b64encode(b"iori-reader:" + password).decode()}}},
            "Kyverno must use the read-only identity only for the exact Zot host")

    values.write_text(json.dumps({"lookupFixture": {"reader": zot["zot-iori-publisher"], "ca": source["ca"]}}))
    render(*args, refusal="installed read-only Zot identity")
    values.write_text(json.dumps({"lookupFixture": {"reader": source["reader"]}}))
    render(*args, refusal="Install the Zot CA and scoped reader")

    render("materials", CHART, "-n", "default", "--set", "profile=kyverno",
           refusal="Install the Kyverno materials in prt-kyverno")
    return ca["data"]["ca.crt"]


def verify_admission(archive, certificate, root):
    require(sha256(archive.read_bytes()).hexdigest() == ARCHIVE_DIGEST, "expected the pinned official Kyverno archive")
    documents = render("iori-kyverno", archive, "-n", NAMESPACE, "-f", PREREQUISITES / "kyverno.yaml", "--set",
                       "crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false",
                       "--show-only", "templates/admission-controller/deployment.yaml")
    pod = documents[0]["spec"]["template"]["spec"]
    container, = pod["containers"]
    require(pod["serviceAccountName"] == "kyverno-admission-controller"
            and "--imageVerifyCacheEnabled=false" in container["args"], "the admission lane changed")
    require({"name": CA_CONFIGMAP, "configMap": {"name": CA_CONFIGMAP}} in pod["volumes"], "missing Zot CA volume")
    require({"name": CA_CONFIGMAP, "mountPath": "/etc/ssl/certs/iori-zot-ca.crt", "subPath": "ca.crt", "readOnly": True}
            in container["volumeMounts"], "missing read-only Zot CA mount")
    require(not any(item["mountPath"] == "/etc/ssl/certs/ca-certificates.crt" for item in container["volumeMounts"]),
            "the Zot CA mount must preserve system trust")

    public_key = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=certificate.encode(),
                                capture_output=True, check=True, timeout=10).stdout.decode()
    values = root / "image-trust.values.json"
    values.write_text(json.dumps({"imageAdmission": {"base": {
        "enabled": True, "publicKey": public_key, "trustedRoot": "{}", "tufRoot": "{}",
        "rekorURL": "https://rekor.example.test", "tufMirror": "https://tuf.example.test",
        "registrySecrets": [READER_SECRET],
    }}}))
    policy, = render("iori", PREREQUISITES.parents[1] / "iori", "-n", "prt-iori", "-f", values,
                     "--set", "postgresql.enabled=false,walAdmission.enabled=false",
                     "--show-only", "templates/image-admission.yaml")
    spec = policy["spec"]
    ctlog = spec["attestors"][0]["cosign"]["ctlog"]
    require(spec["failurePolicy"] == "Fail" and spec["validationActions"] == ["Deny"]
            and spec["credentials"] == {"allowInsecureRegistry": False, "secrets": [READER_SECRET]}
            and not ctlog["insecureIgnoreTlog"] and not ctlog["insecureIgnoreSCT"],
            "the policy must require signature and transparency checks with trusted registry TLS")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream_chart", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iori-kyverno-materials.") as directory:
        root = Path(directory)
        verify_admission(args.upstream_chart, verify_materials(root), root)
    print("Kyverno Zot CA, scoped reader and fail-closed admission render passed")


if __name__ == "__main__":
    main()
