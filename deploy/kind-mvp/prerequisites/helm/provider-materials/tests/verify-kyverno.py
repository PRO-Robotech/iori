#!/usr/bin/env python3
"""Verify pinned Kind Kyverno and optional private Rekor renders offline."""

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
REKOR_NAMESPACE = "prt-rekor"
REKOR_HOST = f"rekor-tiles.{REKOR_NAMESPACE}.svc.cluster.local"
REKOR_ARCHIVE_DIGEST = "dc4fbeea14cafa1595ad03ce776f20b43a230c6590846c6eade7d5af56bd496b"
REKOR_IMAGE = ("ghcr.io/sigstore/rekor-tiles/posix:v2.4.2@"
               "sha256:37f06fe2d495b57372ff1221be4fa25beaf6479a11f1c5006532c45752e5b89d")
SIGSTORE_CA_PATH = "/etc/iori/kyverno/sigstore-ca.crt"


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


def verify_materials(root, sigstore_ca):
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

    if sigstore_ca is not None:
        private_materials = render(*args, "--set-file", f"sigstoreCABundle={sigstore_ca}")
        with_sigstore, = (document for document in private_materials if document["kind"] == "ConfigMap")
        require(with_sigstore["data"] == {
            "ca.crt": ca["data"]["ca.crt"],
            "sigstore-ca.crt": ca["data"]["ca.crt"] + sigstore_ca.read_text(),
        }, "private Sigstore transport needs both the Zot CA and the site's CA bundle")
        render(*args, "--set-string", "sigstoreCABundle=invalid", refusal="must contain public PEM certificates")

    values.write_text(json.dumps({"lookupFixture": {"reader": zot["zot-iori-publisher"], "ca": source["ca"]}}))
    render(*args, refusal="installed read-only Zot identity")
    values.write_text(json.dumps({"lookupFixture": {"reader": source["reader"]}}))
    render(*args, refusal="Install the Zot CA")

    values.write_text(json.dumps({"lookupFixture": {"ca": source["ca"]}}))
    rotating, = render(*args, "--set", "kyvernoWorkloadIdentity=true")
    require(rotating["kind"] == "ConfigMap" and rotating["metadata"]["name"] == CA_CONFIGMAP
            and rotating["data"]["ca.crt"] == ca["data"]["ca.crt"]
            and json.loads(rotating["data"]["docker-config.json"]) == {"credHelpers": {REGISTRY: "iori-zot"}},
            "rotating mode must produce only CA and scoped public Docker configuration")

    render("materials", CHART, "-n", "default", "--set", "profile=kyverno",
           refusal="Install the Kyverno materials in prt-kyverno")
    return ca["data"]["ca.crt"]


def verify_admission(archive, certificate, root, private_sigstore):
    require(sha256(archive.read_bytes()).hexdigest() == ARCHIVE_DIGEST, "expected the pinned official Kyverno archive")
    tls_values = ("-f", PREREQUISITES / "kyverno-private-sigstore.yaml") if private_sigstore else ()
    documents = render("iori-kyverno", archive, "-n", NAMESPACE, "-f", PREREQUISITES / "kyverno.yaml", *tls_values, "--set",
                       "crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false",
                       "--show-only", "templates/admission-controller/deployment.yaml")
    deployment, = documents
    template = deployment["spec"]["template"]
    require(template["metadata"]["labels"]["app.kubernetes.io/name"] == "kyverno-admission-controller",
            "the admission deployment must match the Rekor network policy")
    pod = template["spec"]
    container, = pod["containers"]
    require(pod["serviceAccountName"] == "kyverno-admission-controller"
            and "--imageVerifyCacheEnabled=false" in container["args"], "the admission lane changed")
    require({"name": CA_CONFIGMAP, "configMap": {"name": CA_CONFIGMAP}} in pod["volumes"], "missing Zot CA volume")
    require({"name": CA_CONFIGMAP, "mountPath": "/etc/ssl/certs/iori-zot-ca.crt", "subPath": "ca.crt", "readOnly": True}
            in container["volumeMounts"], "missing read-only Zot CA mount")
    require(not any(item["mountPath"] == "/etc/ssl/certs/ca-certificates.crt" for item in container["volumeMounts"]),
            "the Zot CA mount must preserve system trust")
    sigstore_ca_env = [value for value in container.get("env", []) if value["name"] == "SSL_CERT_FILE"]
    if private_sigstore:
        require(sigstore_ca_env == [{"name": "SSL_CERT_FILE", "value": SIGSTORE_CA_PATH}]
                and {"name": CA_CONFIGMAP, "mountPath": SIGSTORE_CA_PATH,
                     "subPath": "sigstore-ca.crt", "readOnly": True} in container["volumeMounts"],
                "private Sigstore needs the mounted combined CA bundle with verification enabled")
    else:
        require(not sigstore_ca_env, "standard Kyverno must use its existing CA discovery")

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
    if private_sigstore:
        overlay += ("--set-string", "admissionController.container.extraEnvVars[2].name=SSL_CERT_FILE,"
                    f"admissionController.container.extraEnvVars[2].value={SIGSTORE_CA_PATH},"
                    f"admissionController.extraVolumeMounts[4].name={CA_CONFIGMAP},"
                    f"admissionController.extraVolumeMounts[4].mountPath={SIGSTORE_CA_PATH},"
                    "admissionController.extraVolumeMounts[4].subPath=sigstore-ca.crt",
                    "--set", "admissionController.extraVolumeMounts[4].readOnly=true")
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
    require(private_sigstore == (env.get("SSL_CERT_FILE") == SIGSTORE_CA_PATH and mounts.get(SIGSTORE_CA_PATH, {}).get("readOnly")),
            "rotating mode must compose with private Sigstore trust")

    policy_args = ("iori", PREREQUISITES.parents[1] / "iori", "-n", "prt-iori", "-f", values,
                   "--set", "postgresql.enabled=false,walAdmission.enabled=false,imageAdmission.base.registryCredentialHelper=true",
                   "--show-only", "templates/image-admission.yaml")
    render(*policy_args, refusal="requires empty registrySecrets")
    updated, = render(*policy_args, "--set-json", "imageAdmission.base.registrySecrets=[]")
    expected = dict(spec)
    expected["credentials"] = {"allowInsecureRegistry": False, "providers": ["default"]}
    require(updated["spec"] == expected, "rotating mode must preserve the admission policy and only change credential delivery")


def verify_rekor(archive, root):
    require(sha256(archive.read_bytes()).hexdigest() == REKOR_ARCHIVE_DIGEST,
            "expected the pinned official Rekor Tiles archive")
    tls_key = root / "rekor-tls.key"
    signing_key = root / "rekor-signer.key"
    certificate = root / "rekor-tls.pem"
    for key in (tls_key, signing_key):
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", key], capture_output=True, check=True, timeout=10)
    subprocess.run(["openssl", "req", "-new", "-x509", "-key", tls_key, "-subj", f"/CN={REKOR_HOST}",
                    "-days", "1", "-addext", f"subjectAltName=DNS:{REKOR_HOST}", "-out", certificate],
                   capture_output=True, check=True, timeout=10)
    material_args = ("rekor-materials", CHART, "-n", REKOR_NAMESPACE, "--set", "profile=rekor",
                     "--set-string", "rekor.publisher.namespace=prt-build",
                     "--set-file", f"rekor.tlsCertificate={certificate}",
                     "--set-file", f"rekor.tlsPrivateKey={tls_key}",
                     "--set-file", f"rekor.signingPrivateKey={signing_key}")
    render(*material_args, refusal="podLabels")
    material_args += ("--set-string", r"rekor.publisher.podLabels.app\.kubernetes\.io/name=image-publisher")
    render(*material_args, "--set-file", f"rekor.signingPrivateKey={tls_key}", refusal="separate unencrypted PEM private keys")
    materials = {doc["metadata"]["name"]: doc for doc in render(*material_args)}
    tls = materials["rekor-tiles-tls"]
    signer = materials["rekor-tiles-signer"]
    storage = materials["rekor-tiles-storage"]
    policy = materials["rekor-tiles"]["spec"]
    require(storage["kind"] == "PersistentVolumeClaim"
            and storage["metadata"]["namespace"] == REKOR_NAMESPACE
            and storage["spec"] == {"storageClassName": "standard", "accessModes": ["ReadWriteOnce"],
                                    "resources": {"requests": {"storage": "1Gi"}}},
            "Rekor needs a durable POSIX volume from the Kind StorageClass")
    require(tls["kind"] == signer["kind"] == "Secret" and tls["immutable"] and signer["immutable"]
            and tls["type"] == "kubernetes.io/tls"
            and {key: decode(data) for key, data in tls["data"].items()} ==
                {"tls.crt": certificate.read_bytes(), "tls.key": tls_key.read_bytes()}
            and {key: decode(data) for key, data in signer["data"].items()} ==
                {"signer.pem": signing_key.read_bytes()}, "private Rekor material must preserve its separate keys")

    composed = root / "private-rekor"
    dependencies = composed / "charts"
    dependencies.mkdir(parents=True)
    shutil.copyfile(CHART.parent / "private-rekor/Chart.yaml", composed / "Chart.yaml")
    shutil.copytree(CHART, dependencies / "provider-materials")
    shutil.copyfile(archive, dependencies / "rekor-tiles-1.3.3.tgz")
    docs = render(
        "rekor-tiles", composed, "-n", REKOR_NAMESPACE, "-f", PREREQUISITES / "rekor-posix.yaml",
        "--set-string", "provider-materials.rekor.publisher.namespace=prt-build",
        "--set-string", r"provider-materials.rekor.publisher.podLabels.app\.kubernetes\.io/name=image-publisher",
        "--set-file", f"provider-materials.rekor.tlsCertificate={certificate}",
        "--set-file", f"provider-materials.rekor.tlsPrivateKey={tls_key}",
        "--set-file", f"provider-materials.rekor.signingPrivateKey={signing_key}",
    )
    by_identity = {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}
    require(len(docs) == len(by_identity) == 7 and all(
        by_identity.get((doc["kind"], name)) == doc for name, doc in materials.items()
    ), "the stock Rekor workload, durable claim and private materials must be installed in one release")
    require(not any("helm.sh/hook" in doc["metadata"].get("annotations", {}) for doc in docs),
            "Rekor must have no installation hooks")
    upstream = {doc["kind"]: doc for doc in docs if doc["kind"] in {"Service", "Deployment", "ServiceAccount"}}
    require(set(upstream) == {"Service", "Deployment", "ServiceAccount"},
            "the composed release must keep the stock upstream service and workload")
    deployment = upstream["Deployment"]["spec"]
    pod = deployment["template"]["spec"]
    container, = pod["containers"]
    service = upstream["Service"]["spec"]
    require(service["type"] == "ClusterIP" and service["ports"] ==
            [{"name": "https", "port": 443, "targetPort": 3000, "protocol": "TCP"}]
            and "externalIPs" not in service, "Rekor must expose only private HTTPS")
    require(deployment["replicas"] == 1 and container["image"] == REKOR_IMAGE
            and pod["nodeSelector"] == {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"}
            and not upstream["ServiceAccount"]["automountServiceAccountToken"],
            "Rekor must use the pinned one-replica POSIX workload without Pod API credentials")
    volume = {"name": "rekor-storage", "persistentVolumeClaim": {"claimName": storage["metadata"]["name"]}}
    require(volume in pod["volumes"] and pod["securityContext"]["fsGroup"] == 65533
            and {item["secret"]["secretName"] for item in pod["volumes"] if "secret" in item} ==
                {"rekor-tiles-tls", "rekor-tiles-signer"}, "Rekor must mount the exact materials and writable POSIX storage")
    require(container["args"][:2] == ["rekor-server", "serve"]
            and {"--storage-dir=/storage", f"--hostname={REKOR_HOST}", "--signer-filepath=/pki/signer.pem",
                 "--http-tls-cert-file=/var/run/grpc-tls/cert.pem",
                 "--http-tls-key-file=/var/run/grpc-tls/key.pem"} <= set(container["args"])
            and all(container[probe]["httpGet"]["scheme"] == "HTTPS" for probe in ("livenessProbe", "readinessProbe")),
            "Rekor must serve HTTPS and use its literal checkpoint origin")
    expected_peers = [
        {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-build"}},
         "podSelector": {"matchLabels": {"app.kubernetes.io/name": "image-publisher"}}},
        {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prt-kyverno"}},
         "podSelector": {"matchLabels": {"app.kubernetes.io/name": "kyverno-admission-controller"}}},
    ]
    require(policy == {"podSelector": deployment["selector"], "policyTypes": ["Ingress", "Egress"],
                       "ingress": [{"from": expected_peers, "ports": [{"port": 3000, "protocol": "TCP"}]}],
                       "egress": []}, "the network policy must cover only the intended Rekor workload and peers")
    return certificate


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream_chart", type=Path)
    parser.add_argument("--rekor-chart", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iori-kyverno-materials.") as directory:
        root = Path(directory)
        sigstore_ca = verify_rekor(args.rekor_chart, root) if args.rekor_chart else None
        verify_admission(args.upstream_chart, verify_materials(root, sigstore_ca), root, sigstore_ca is not None)
    print("Kyverno Zot CA, scoped reader and fail-closed admission render passed")
    if args.rekor_chart:
        print("Pinned native HTTPS Rekor POSIX, private trust and traffic scopes rendered successfully")


if __name__ == "__main__":
    main()
