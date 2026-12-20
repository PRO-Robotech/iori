#!/usr/bin/env python3
"""Verify pinned Kind Kyverno workload identity and OpenBao materials offline."""

import argparse
from copy import deepcopy
from datetime import datetime, timedelta, timezone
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


def verify_openbao_shamir(documents, render_args, values, objects, ca_pem):
    resources = {(item["kind"], item["metadata"]["name"]): item for item in documents}
    name = "openbao-shamir"
    namespace = "prt-openbao"
    policy_name = "iori-openbao-shamir-create"
    require(len(documents) == 7 and set(resources) == {
        ("ConfigMap", "openbao-ca"), ("ConfigMap", "openbao-bootstrap-ca"), ("ConfigMap", "openbao-pki"),
        ("Role", name), ("RoleBinding", name),
        ("ValidatingAdmissionPolicy", policy_name), ("ValidatingAdmissionPolicyBinding", policy_name),
    }, "unexpected OpenBao provider materials")
    ca = resources["ConfigMap", "openbao-ca"]
    ownership = {
        "meta.helm.sh/release-name": "openbao-materials",
        "meta.helm.sh/release-namespace": namespace,
    }
    require(not ca.get("data") and not ca.get("immutable") and ca["metadata"]["annotations"] == ownership
            and ca["metadata"]["labels"] == {"app.kubernetes.io/managed-by": "Helm"},
            "first install must reserve an empty public CA ConfigMap")
    bootstrap = resources["ConfigMap", "openbao-bootstrap-ca"]
    require(not bootstrap.get("data") and not bootstrap.get("immutable") and bootstrap["metadata"]["annotations"] == ownership
            and bootstrap["metadata"]["namespace"] == namespace, "first install must reserve an independent renewal CA")
    pki = resources["ConfigMap", "openbao-pki"]
    require(not pki.get("data") and not pki.get("immutable") and pki["metadata"]["annotations"] == ownership
            and pki["metadata"]["namespace"] == namespace, "first install must reserve an empty PKI ConfigMap")
    role, binding = resources["Role", name], resources["RoleBinding", name]
    require(all(item["metadata"]["namespace"] == namespace for item in (ca, role, binding))
            and role["rules"] == [
                {"apiGroups": [""], "resources": ["secrets"], "resourceNames": [name], "verbs": ["get", "patch"]},
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]},
                {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["openbao-ca", "openbao-bootstrap-ca", "openbao-pki"], "verbs": ["get", "patch"]},
            ]
            and binding["roleRef"] == {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}
            and binding["subjects"] == [{"kind": "ServiceAccount", "name": "openbao", "namespace": namespace}],
            "OpenBao runtime rights must be limited to the named material and a guarded Secret create")
    admit = resources["ValidatingAdmissionPolicy", policy_name]["spec"]
    require(admit["failurePolicy"] == "Fail" and admit["matchConstraints"] == {
        "matchPolicy": "Exact", "resourceRules": [
            {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["secrets"], "scope": "Namespaced"},
        ],
    } and admit["matchConditions"] == [{
        "name": "exact-openbao-service-account",
        "expression": "request.userInfo.username == 'system:serviceaccount:prt-openbao:openbao'",
    }] and resources["ValidatingAdmissionPolicyBinding", policy_name]["spec"] == {
        "policyName": policy_name, "validationActions": ["Deny"],
    }, "the OpenBao ServiceAccount must fail closed when creating other Secrets")
    identity, shape = [rule["expression"] for rule in admit["validations"]]
    require(all(subject in identity for subject in (
        "request.namespace == 'prt-openbao'", "object.metadata.namespace == 'prt-openbao'",
        "object.metadata.name == 'openbao-shamir'", "object.metadata.generateName",
        "object.metadata.ownerReferences", "object.metadata.finalizers",
    )) and all(field in shape for field in (
        "object.type == 'Opaque'", "!object.immutable", "size(object.data) == 0", "size(object.stringData) == 0",
        "size(object.metadata.labels) == 1", "size(object.metadata.annotations) == 1",
        "object.metadata.labels['app.kubernetes.io/managed-by'] == 'iori-openbao'",
        "object.metadata.annotations['iori.pro-robotech.io/shamir-format'] == '1'",
    )), "admission must accept only the empty, writable, exact runtime reservation")

    retained = deepcopy(ca)
    retained["metadata"].update({"uid": "fixture-ca-uid", "resourceVersion": "2"})
    retained["immutable"] = True
    retained["data"] = {"ca.crt": ca_pem}
    values.write_text(json.dumps({"lookupFixture": dict(objects, ca=retained)}))
    reused = {(item["kind"], item["metadata"]["name"]): item for item in render(*render_args)}
    expected = deepcopy(resources)
    expected["ConfigMap", "openbao-ca"].update({"immutable": True, "data": {"ca.crt": ca_pem}})
    require(reused == expected, "reinstall must preserve the immutable public CA without any Secret lookup")

    inventory = yaml.safe_load((CHART.parent / "bao-certificates/files/inventory.yaml").read_text())
    issuers = {entry["authority"] for profile in inventory.values() for entry in profile["certificates"].values()}
    issuers.add("operator-client")
    keys = {"root.crt"} | {f"{name}.ca.crt" for name in issuers}
    keys.update(f"{name}.anchor.crt" for name in issuers if name.endswith("-postgres"))
    retained_pki = deepcopy(pki)
    retained_pki["metadata"].update({"uid": "fixture-pki-uid", "resourceVersion": "2"})
    retained_pki.update({"immutable": True, "data": dict.fromkeys(keys, ca_pem)})
    values.write_text(json.dumps({"lookupFixture": dict(objects, ca=retained, pki=retained_pki)}))
    reused = {(item["kind"], item["metadata"]["name"]): item for item in render(*render_args)}
    expected["ConfigMap", "openbao-pki"].update({"immutable": True, "data": retained_pki["data"]})
    require(reused == expected, "reinstall must preserve all current public authorities")

    invalid_pki = deepcopy(retained_pki)
    invalid_pki["data"]["unregistered.ca.crt"] = invalid_pki["data"].pop("cnpg-webhook.ca.crt")
    values.write_text(json.dumps({"lookupFixture": dict(objects, pki=invalid_pki)}))
    render(*render_args, refusal="Expected public CA in prt-openbao/openbao-pki cnpg-webhook.ca.crt")

    for invalid_field, message in (
        ("owner", "without its OpenBao materials owner"),
        ("deleting", "without its OpenBao materials owner"),
        ("mutable-payload", "empty reservation or an immutable public CA"),
        ("immutable-empty", "empty reservation or an immutable public CA"),
    ):
        invalid = deepcopy(retained)
        if invalid_field == "owner":
            invalid["metadata"]["annotations"]["meta.helm.sh/release-name"] = "other-release"
        elif invalid_field == "deleting":
            invalid["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
        elif invalid_field == "mutable-payload":
            del invalid["immutable"]
        else:
            invalid["data"] = {}
        values.write_text(json.dumps({"lookupFixture": dict(objects, ca=invalid)}))
        render(*render_args, refusal=message)


def verify_openbao_server(namespace, tls):
    image = "registry.example.test/iori-adapter@sha256:" + "a" * 64
    args = ("openbao", CHART.parent / "openbao-0.30.8.tgz", "-n", namespace, "--dry-run=client",
            "-f", PREREQUISITES / "openbao.yaml", "-f", PREREQUISITES / "openbao-kind.yaml")
    documents = render(*args, "--set-string", f"ioriAdapterImage={image}")
    require(not any(item["kind"] == "Secret" for item in documents), "the OpenBao chart must not create Secrets")
    resources = {(item["kind"], item["metadata"]["name"]): item for item in documents}
    statefulset = resources["StatefulSet", "openbao"]["spec"]
    require(statefulset["updateStrategy"]["type"] == "RollingUpdate", "Helm must wait for a ready OpenBao Pod")
    pod = statefulset["template"]["spec"]
    install, = [container for container in pod["initContainers"] if container["name"] == "install-openbao-hook"]
    require(install["image"] == image and install["args"] == ["install-openbao-hook"]
            and install["volumeMounts"] == [
                {"name": "iori-hook", "mountPath": "/var/run/iori/hook"},
                {"name": "audit", "mountPath": "/bao/audit"},
                {"name": "no-api-token", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": True},
            ],
            "the postStart installer must run the pinned adapter in the shared hook volume")
    server, = [container for container in pod["containers"] if container["name"] == "openbao"]
    require(server["lifecycle"]["postStart"]["exec"]["command"] == [
        "/var/run/iori/hook/iori-adapter", "openbao-post-start",
    ], "the stock container must run the native Shamir postStart hook")
    mounts = {mount["name"]: mount for mount in server["volumeMounts"]}
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    require(mounts["iori-hook"] == {"name": "iori-hook", "mountPath": "/var/run/iori/hook", "readOnly": True}
            and "emptyDir" in volumes["iori-hook"] and "bootstrap" not in mounts
            and "bootstrap" not in volumes and "seal-key" not in volumes,
            "the Shamir hook must use its read-only executable without projected bootstrap requests or a static seal key")
    require(any(volume.get("secret", {}).get("secretName") == tls for volume in volumes.values()),
            "OpenBao must mount the issued TLS Secret directly")
    require(resources["ClusterRole", "prt-openbao-token-review"]["rules"] == [
        {"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]},
    ] and resources["ClusterRoleBinding", "prt-openbao-token-review"]["subjects"] == [
        {"kind": "ServiceAccount", "name": "openbao", "namespace": namespace},
    ], "OpenBao requires limited Kubernetes TokenReview access")
    render(*args, "--set-string", "ioriAdapterImage=registry.example.test/iori-adapter:latest",
           refusal="ioriAdapterImage must be pinned by digest")


def verify_openbao_tls(root):
    declarations = root / "cert-manager-declarations"
    # The readiness Job requires live API discovery, which its own tests model.
    shutil.copytree(CHART.parent / "kind-certificates", declarations, ignore=shutil.ignore_patterns("tests", "readiness.yaml"))
    fixture = root / "cert-manager-observed"
    shutil.copytree(CHART, fixture, ignore=shutil.ignore_patterns("tests"))
    template = fixture / "templates/materials.yaml"
    body = template.read_text()
    certificate_lookup = 'lookup "cert-manager.io/v1" "Certificate" $namespace $name'
    ca_lookup = 'lookup "v1" "ConfigMap" $.Release.Namespace $name'
    require(body.count(certificate_lookup) == 1 and body.count(ca_lookup) == 1
            and 'lookup "v1" "Secret"' not in body, "the scoped OpenBao lookups changed")
    configmaps = '(dict "openbao-ca" "ca" "openbao-bootstrap-ca" "bootstrapCA" "openbao-pki" "pki")'
    body = body.replace(certificate_lookup, 'get .Values.lookupFixture "certificate"')
    template.write_text(body.replace(ca_lookup, f'get $.Values.lookupFixture (get {configmaps} $name)'))
    schema = fixture / "values.schema.json"
    parameters = json.loads(schema.read_bytes())
    parameters["properties"]["lookupFixture"] = {"type": "object"}
    schema.write_text(json.dumps(parameters))

    namespace = "prt-openbao"
    name = "tls-openbao-bootstrap-server"
    issuer = "iori-kind-openbao-ca"
    tls = "openbao-tls"
    dns = {"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"}
    all_certificates = render("iori-kind-certificates", declarations, "-n", namespace)
    certificate = next(item for item in all_certificates if item["kind"] == "Certificate" and item["metadata"]["name"] == name)
    spec = certificate["spec"]
    require(certificate["metadata"]["namespace"] == namespace and spec["secretName"] == tls
            and spec["issuerRef"] == {"name": issuer, "kind": "Issuer", "group": "cert-manager.io"}
            and set(spec["dnsNames"]) == dns and "server auth" in spec["usages"],
            "OpenBao Certificate and service TLS contract differ")
    require(any(item["kind"] == "Issuer" and item["metadata"]["name"] == issuer
                and item["spec"]["ca"]["secretName"] == issuer for item in all_certificates),
            "OpenBao issuer missing")
    verify_openbao_server(namespace, tls)

    ca_key, ca_pem = root / "openbao-fixture-ca.key", root / "openbao-fixture-ca.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-noenc", "-subj", "/CN=openbao-fixture-root", "-days", "2", "-keyout", str(ca_key),
                    "-out", str(ca_pem)], capture_output=True, check=True, timeout=10)
    leaf_key, csr, leaf = (root / f"openbao-fixture.{suffix}" for suffix in ("key", "csr", "pem"))
    sans = ",".join(f"DNS:{host}" for host in sorted(dns))
    subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                    "-subj", "/CN=openbao", "-addext", "subjectAltName=" + sans,
                    "-addext", "extendedKeyUsage=serverAuth", "-keyout", str(leaf_key), "-out", str(csr)],
                   capture_output=True, check=True, timeout=10)
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
                    "-set_serial", "1", "-days", "1", "-copy_extensions", "copy", "-out", str(leaf)],
                   capture_output=True, check=True, timeout=10)
    for host in sorted(dns):
        subprocess.run(["openssl", "verify", "-CAfile", str(ca_pem), "-purpose", "sslserver",
                        "-verify_hostname", host, str(leaf)], capture_output=True, check=True, timeout=10)

    now = datetime.now(timezone.utc)
    certificate["metadata"].update({"uid": "fixture-openbao-certificate", "generation": 2})
    certificate["status"] = {
        "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
        "notBefore": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "notAfter": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    objects = {"certificate": certificate}
    values = root / "openbao-observed.json"
    values.write_text(json.dumps({"lookupFixture": objects}))
    args = ("openbao-materials", fixture, "-n", namespace, "--set", "profile=openbao", "-f", values)
    verify_openbao_shamir(render(*args), args, values, objects, ca_pem.read_text())

    for case, message in (
        ("not-ready", "current generation"), ("expired", "valid lifetime"),
        ("wrong-secret", "exact TLS Secret"), ("wrong-issuer", "exact TLS Secret"), ("wrong-dns", "service DNS name"),
    ):
        invalid = deepcopy(certificate)
        if case == "not-ready":
            invalid["status"]["conditions"][0]["observedGeneration"] = 1
        elif case == "expired":
            invalid["status"]["notAfter"] = (now - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        elif case == "wrong-secret":
            invalid["spec"]["secretName"] = "foreign"
        elif case == "wrong-issuer":
            invalid["spec"]["issuerRef"]["name"] = "foreign"
        else:
            invalid["spec"]["dnsNames"] = ["unrelated.example"]
        values.write_text(json.dumps({"lookupFixture": {"certificate": invalid}}))
        render(*args, refusal=message)
    render("openbao-materials", CHART, "-n", namespace, "--set", "profile=openbao", refusal="requires Certificate")
    render("other-openbao", CHART, "-n", namespace, "--set", "profile=openbao", refusal="release openbao-materials")
    render("openbao-materials", CHART, "-n", "prt-zot", "--set", "profile=openbao", refusal="installed in prt-openbao")
    return ca_pem.read_text()


def verify_admission(archive, certificate, root):
    require(sha256(archive.read_bytes()).hexdigest() == ARCHIVE_DIGEST, "expected the pinned official Kyverno archive")
    admin = "fixture.test/iori-admin@sha256:" + "a" * 64
    mirror = "bootstrap-registry.fixture:30555"
    mirror_overrides = (
        "--set-string", f"admissionController.container.image.registry={mirror}",
        "--set-string", f"admissionController.initContainer.image.registry={mirror}",
        "--set-string", f"backgroundController.image.registry={mirror}",
        "--set-string", f"cleanupController.image.registry={mirror}",
        "--set-string", f"reportsController.image.registry={mirror}",
    )
    documents = render("iori-kyverno", archive, "-n", NAMESPACE, "-f", PREREQUISITES / "kyverno.yaml",
                       "-f", PREREQUISITES / "kyverno-zot-workload-identity.yaml",
                       "--set-string", f"admissionController.extraInitContainers[0].image={admin}",
                       "--set", "crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false",
                       *mirror_overrides)
    require(not any(doc["kind"] in ("Secret", "Certificate", "Issuer", "ClusterIssuer") for doc in documents),
            "Kyverno must use the externally provisioned webhook TLS and projected registry identity")
    hooks = [doc["spec"]["containers"] for doc in documents if doc["kind"] == "Pod"
             and doc["metadata"].get("annotations", {}).get("helm.sh/hook") == "test"]
    require(len(hooks) == 5 and all(len(pod) == 1 and pod[0]["image"] ==
            "ghcr.io/kyverno/readiness-checker:v1.20.0@sha256:"
            "6079a30d75fe7ba868a5a7e5dfa71ee92a3a8bae97adcea1c8cfb1009280ee6c" for pod in hooks),
            "all five Kyverno tests must use the pinned readiness checker")
    deployments = {doc["metadata"]["name"]: doc["spec"]["template"]
                   for doc in documents if doc["kind"] == "Deployment"}
    mirrors = (
        ("admission", "containers", "kyverno", "kyverno",
         "sha256:60c02e59bc914bee8eea21534720fff45fc8c81a3ceff09bdc84c3ab53fa4e90"),
        ("admission", "initContainers", "kyverno-pre", "kyvernopre",
         "sha256:0b3ef40d1570c36b5f00c2847e48c1be80130af2eb97712f78f6fb225a064625"),
        ("background", "containers", "controller", "background-controller",
         "sha256:a487519fe607c3ff01f7e1d1493d7c7bc84cb4118a2b5edc24611b1a507cb6f3"),
        ("cleanup", "containers", "controller", "cleanup-controller",
         "sha256:2c3356d8aa2d2b3001c804a5168d0d6604201b03694dd5bceb0e2db7a3520dcf"),
        ("reports", "containers", "controller", "reports-controller",
         "sha256:a9b9bec641d46ef51d010769aac2bf4b6a2df1ff073bc8004a4ae970d6ebaf1b"),
    )
    for controller, slot, name, repository, digest in mirrors:
        candidates = deployments[f"kyverno-{controller}-controller"]["spec"][slot]
        image, = (candidate["image"] for candidate in candidates if candidate["name"] == name)
        require(image == f"{mirror}/iori/upstream/reg.kyverno.io/kyverno/{repository}:v1.20.0@{digest}",
                f"Kyverno {controller}/{name} must pull the pinned mirror image")
    require(all(not template["spec"].get("imagePullSecrets") for template in deployments.values()),
            "Kyverno must not require a registry pull Secret")
    for controller, service in (("admission", "iori-kyverno-svc"), ("cleanup", "kyverno-cleanup-controller")):
        template = deployments[f"kyverno-{controller}-controller"]
        webhook = f"{service}.{NAMESPACE}.svc.kyverno-tls"
        require({
            f"--tlsSecretName={webhook}-pair", f"--caSecretName={webhook}-ca", "--disableCertManagerController=true",
        } <= set(template["spec"]["containers"][0]["args"]), "Kyverno webhook TLS inputs changed")

    template = deployments["kyverno-admission-controller"]
    require(template["metadata"]["labels"]["app.kubernetes.io/name"] == "kyverno-admission-controller",
            "unexpected Kyverno admission controller label")
    pod = template["spec"]
    require("--imageVerifyCacheEnabled=false" in pod["containers"][0]["args"], "the admission lane changed")
    ca_mount = {"name": CA_CONFIGMAP, "mountPath": "/etc/ssl/certs/iori-zot-ca.crt", "subPath": "ca.crt", "readOnly": True}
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
            "workload identity must preserve the registry CA and scoped Docker configuration")

    public_key = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=certificate.encode(),
                                capture_output=True, check=True, timeout=10).stdout.decode()
    values = root / "image-trust.values.json"
    values.write_text(json.dumps({"imageAdmission": {"base": {
        "enabled": True, "publicKey": public_key, "registryCredentialHelper": True, "registrySecrets": [],
    }}}))
    policy_args = ("iori", PREREQUISITES.parents[1] / "iori", "-n", "prt-iori", "-f", values,
                   "--set", "postgresql.enabled=false,walAdmission.enabled=false",
                   "--show-only", "templates/image-admission.yaml")
    policy, = render(*policy_args)
    spec = policy["spec"]
    require(spec["attestors"][0]["cosign"] == {
        "key": {"data": public_key.strip()},
        "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True},
    }, "admission must use the pinned signing key without a Sigstore service dependency")
    require(spec["failurePolicy"] == "Fail" and spec["validationActions"] == ["Deny"]
            and spec["credentials"] == {"allowInsecureRegistry": False, "providers": ["default"]}
            and spec["validationConfigurations"] == {"mutateDigest": False, "verifyDigest": True, "required": True}
            and spec["attestations"] == [{"name": "imageSignature", "intoto": {"type": "https://sigstore.dev/cosign/sign/v1"}}]
            and any("verifyAttestationSignatures(ref, attestations.imageSignature, [attestors.build]) > 0" in v["expression"]
                    for v in spec["validations"]),
            "the policy must require a signature for an exact digest and use the credential helper over TLS")
    render(*policy_args, "--set-json", 'imageAdmission.base.registrySecrets=["fixture-reader"]',
           refusal="requires empty registrySecrets")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("upstream_chart", nargs="?", type=Path)
    mode.add_argument("--openbao-only", action="store_true", help="verify bootstrap TLS and Shamir without the Kyverno chart")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iori-kyverno-materials.") as directory:
        root = Path(directory)
        ca = verify_openbao_tls(root)
        if args.openbao_only:
            print("OpenBao bootstrap TLS and native Shamir renders passed")
            return
        verify_admission(args.upstream_chart, ca, root)
    print("OpenBao bootstrap TLS, Kyverno workload identity and fail-closed admission renders passed")


if __name__ == "__main__":
    main()
