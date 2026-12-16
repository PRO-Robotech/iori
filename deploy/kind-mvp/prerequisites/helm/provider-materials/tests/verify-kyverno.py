#!/usr/bin/env python3
"""Verify pinned Kind Kyverno admission and Zot materials offline."""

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
    registry_values = yaml.safe_load((PREREQUISITES / "zot-workload-identity.yaml").read_bytes())
    bearer = json.loads(registry_values["configFiles"]["config.json"])["http"]["auth"]["bearer"]
    require(bearer["realm"] == f"https://{REGISTRY}/zot/auth/token"
            and bearer["service"] == REGISTRY.split(":")[0],
            "the Zot token endpoint must share the registry's canonical HTTPS authority")
    zot = {doc["metadata"]["name"]: doc for doc in
           render("zot-materials", CHART, "-n", "prt-zot", "--set", "profile=zot")}
    source = {"reader": zot["zot-iori-reader"], "ca": zot["zot-ca"]}
    require("iori-zot-issuer-discovery" not in zot, "default Zot exposes no anonymous issuer read")
    site_tls = zot["zot-tls"]["data"]
    supplied = []
    for option, key in (("caCertificate", "ca.crt"), ("certificate", "tls.crt"), ("privateKey", "tls.key")):
        data = root / ("site-" + key)
        data.write_bytes(decode(site_tls[key]))
        data.chmod(0o600)
        supplied.extend(["--set-file", f"zotTLS.{option}={data}"])
    imported = {document["metadata"]["name"]: document for document in
                render("zot-materials", CHART, "-n", "prt-zot", "--set", "profile=zot,zotWorkloadIdentity=true", *supplied)}
    issuer = imported["iori-zot-issuer-discovery"]
    require(issuer["kind"] == "ClusterRoleBinding" and issuer["roleRef"] == {
            "kind": "ClusterRole", "apiGroup": "rbac.authorization.k8s.io",
            "name": "system:service-account-issuer-discovery",
        } and issuer["subjects"] == [{
            "kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "system:anonymous",
        }], "Zot materials must expose only the public issuer discovery role")
    render("zot-materials", CHART, "-n", "prt-zot", "--set", "profile=zot,zotWorkloadIdentity=true",
           refusal="zotTLS")
    require(imported["zot-tls"]["data"] == site_tls, "changed supplied Zot TLS material")
    require(imported["zot-tls"]["immutable"] and imported["zot-ca"]["immutable"]
            and imported["zot-ca"]["data"] == zot["zot-ca"]["data"], "changed pinned Zot CA")
    render("zot-materials", CHART, "-n", "prt-zot", "--set", "profile=zot",
           *supplied[:2], refusal="certificate")
    render("openbao-materials", CHART, "-n", "prt-openbao", "--set", "profile=openbao",
           *supplied, refusal="zot")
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
    render(*args, refusal="Install the Zot CA")

    values.write_text(json.dumps({"lookupFixture": {"ca": source["ca"]}}))
    rotating, = render(*args, "--set", "kyvernoWorkloadIdentity=true")
    require(rotating["kind"] == "ConfigMap" and rotating["metadata"]["name"] == CA_CONFIGMAP
            and set(rotating["data"]) == {"ca.crt", "docker-config.json"}
            and rotating["data"]["ca.crt"] == ca["data"]["ca.crt"]
            and json.loads(rotating["data"]["docker-config.json"]) == {"credHelpers": {REGISTRY: "iori-zot"}},
            "rotating mode must produce only CA and scoped public Docker configuration")

    render("materials", CHART, "-n", "default", "--set", "profile=kyverno",
           refusal="Install the Kyverno materials in prt-kyverno")
    return ca["data"]["ca.crt"]


def verify_admission(archive, certificate, root):
    require(sha256(archive.read_bytes()).hexdigest() == ARCHIVE_DIGEST, "expected the pinned official Kyverno archive")
    documents = render("iori-kyverno", archive, "-n", NAMESPACE, "-f", PREREQUISITES / "kyverno.yaml", "--set",
                       "crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false",
                       "--show-only", "templates/admission-controller/deployment.yaml")
    deployment, = documents
    template = deployment["spec"]["template"]
    require(template["metadata"]["labels"]["app.kubernetes.io/name"] == "kyverno-admission-controller",
            "unexpected Kyverno admission controller label")
    pod = template["spec"]
    container, = pod["containers"]
    require(pod["serviceAccountName"] == "kyverno-admission-controller"
            and "--imageVerifyCacheEnabled=false" in container["args"], "the admission lane changed")
    require({"name": CA_CONFIGMAP, "configMap": {"name": CA_CONFIGMAP}} in pod["volumes"], "missing Zot CA volume")
    ca_mount = {"name": CA_CONFIGMAP, "mountPath": "/etc/ssl/certs/iori-zot-ca.crt", "subPath": "ca.crt", "readOnly": True}
    require([mount for mount in container["volumeMounts"] if mount["name"] == CA_CONFIGMAP] == [ca_mount],
            "standard Kyverno must mount the registry CA read-only")
    require(not any(item["mountPath"] == "/etc/ssl/certs/ca-certificates.crt" for item in container["volumeMounts"]),
            "the Zot CA mount must preserve system trust")
    require(not any(value["name"] == "SSL_CERT_FILE" for value in container.get("env", [])),
            "standard Kyverno must use its existing CA discovery")

    public_key = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=certificate.encode(),
                                capture_output=True, check=True, timeout=10).stdout.decode()
    values = root / "image-trust.values.json"
    values.write_text(json.dumps({"imageAdmission": {"base": {
        "enabled": True, "publicKey": public_key,
        "registrySecrets": [READER_SECRET],
    }}}))
    policy, = render("iori", PREREQUISITES.parents[1] / "iori", "-n", "prt-iori", "-f", values,
                     "--set", "postgresql.enabled=false,walAdmission.enabled=false",
                     "--show-only", "templates/image-admission.yaml")
    spec = policy["spec"]
    cosign = spec["attestors"][0]["cosign"]
    require(cosign == {
        "key": {"data": public_key.strip()},
        "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True},
    }, "admission must use the pinned signing key without a Sigstore service dependency")
    require(spec["failurePolicy"] == "Fail" and spec["validationActions"] == ["Deny"]
            and spec["credentials"] == {"allowInsecureRegistry": False, "secrets": [READER_SECRET]}
            and spec["validationConfigurations"] == {"mutateDigest": False, "verifyDigest": True, "required": True}
            and spec["attestations"] == [{"name": "imageSignature", "intoto": {"type": "https://sigstore.dev/cosign/sign/v1"}}]
            and any("verifyAttestationSignatures(ref, attestations.imageSignature, [attestors.build]) > 0" in v["expression"]
                    for v in spec["validations"]),
            "the policy must require a signature for an exact digest and preserve registry TLS verification")

    admin = "fixture.test/iori-admin@sha256:" + "a" * 64
    overlay = ("-f", PREREQUISITES / "kyverno-zot-workload-identity.yaml", "--set-string",
               f"admissionController.extraInitContainers[0].image={admin}")
    (rotating,) = render("iori-kyverno", archive, "-n", NAMESPACE, "-f", PREREQUISITES / "kyverno.yaml", *overlay,
                        "--set", "crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false",
                        "--show-only", "templates/admission-controller/deployment.yaml")
    pod = rotating["spec"]["template"]["spec"]
    init = next(c for c in pod["initContainers"] if c["name"] == "install-iori-registry-helper")
    volumes = {v["name"]: v for v in pod["volumes"]}
    mounts = {m["mountPath"]: m for m in pod["containers"][0]["volumeMounts"]}
    env = {v["name"]: v.get("value") for v in pod["containers"][0]["env"]}
    require(init["image"] == admin and init["command"] == ["/iori", "install-kyverno-registry-helper"]
            and [m["name"] for m in init["volumeMounts"]] == ["iori-zot-helper"]
            and pod["serviceAccountName"] == "kyverno-admission-controller"
            and pod["securityContext"]["fsGroup"] == 65532,
            "helper init must use the pinned Iori image with access to only the executable volume")
    require(volumes["iori-zot-verifier"]["projected"]["sources"] == [{"serviceAccountToken": {
        "path": "token", "audience": f"https://{REGISTRY}/verifier", "expirationSeconds": 600,
    }}] and volumes["iori-zot-helper"]["emptyDir"]["sizeLimit"] == "128Mi"
        and mounts["/var/run/secrets/iori-registry"].get("subPath") is None
        and all(mounts[path]["readOnly"] for path in ("/var/run/secrets/iori-registry", "/run/iori/registry-helper",
                                                      "/etc/iori/registry-auth/config.json"))
        and env["DOCKER_CONFIG"] == "/etc/iori/registry-auth" and env["PATH"].startswith("/run/iori/registry-helper:"),
        "admission must read the live projection and registry helper without writable mounts")
    require(mounts[ca_mount["mountPath"]] == ca_mount and "SSL_CERT_FILE" not in env
            and {path for path, mount in mounts.items() if mount["name"] == CA_CONFIGMAP} ==
                {ca_mount["mountPath"], "/etc/iori/registry-auth/config.json"},
            "rotating mode must preserve the registry CA and scoped Docker configuration")

    policy_args = ("iori", PREREQUISITES.parents[1] / "iori", "-n", "prt-iori", "-f", values,
                   "--set", "postgresql.enabled=false,walAdmission.enabled=false,imageAdmission.base.registryCredentialHelper=true",
                   "--show-only", "templates/image-admission.yaml")
    render(*policy_args, refusal="requires empty registrySecrets")
    updated, = render(*policy_args, "--set-json", "imageAdmission.base.registrySecrets=[]")
    expected = dict(spec)
    expected["credentials"] = {"allowInsecureRegistry": False, "providers": ["default"]}
    require(updated["spec"] == expected, "rotating mode must preserve the admission policy and only change credential delivery")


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
