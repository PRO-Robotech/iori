#!/usr/bin/env python3
"""Verify pinned Kind Kyverno admission and OpenBao/Zot materials offline."""

import argparse
import base64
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


def verify_provider_tls(root):
    declarations = root / "cert-manager-declarations"
    # The readiness Job requires live API discovery, which its own tests model.
    shutil.copytree(CHART.parent / "kind-certificates", declarations, ignore=shutil.ignore_patterns("tests", "readiness.yaml"))
    fixture = root / "cert-manager-observed"
    shutil.copytree(CHART, fixture, ignore=shutil.ignore_patterns("tests"))
    template = fixture / "templates/materials.yaml"
    body = template.read_text()
    for lookup, field in (
        ('lookup "cert-manager.io/v1" "Certificate" $namespace $name', "certificate"),
        ('lookup "v1" "Secret" $namespace $tlsName', "secret"),
        ('lookup "v1" "ConfigMap" $.Release.Namespace $name', "ca"),
    ):
        require(body.count(lookup) == 1, "the scoped provider TLS lookup changed")
        if field == "ca":
            keys = '(dict "openbao-ca" "ca" "openbao-bootstrap-ca" "bootstrapCA" "openbao-pki" "pki")'
            body = body.replace(lookup, f'get $.Values.lookupFixture (get {keys} $name)')
        else:
            body = body.replace(lookup, "get .Values.lookupFixture " + json.dumps(field))
    template.write_text(body)
    schema = fixture / "values.schema.json"
    parameters = json.loads(schema.read_bytes())
    parameters["properties"]["lookupFixture"] = {"type": "object"}
    schema.write_text(json.dumps(parameters))

    projections = {}
    for profile in ("openbao", "zot"):
        namespace = f"prt-{profile}"
        name = f"iori-kind-{profile}"
        issuer = f"{name}-ca"
        tls = f"{profile}-tls"
        dns = {profile, f"{profile}.{namespace}.svc", f"{profile}.{namespace}.svc.cluster.local"}
        all_certificates = render("iori-kind-certificates", declarations, "-n", namespace)
        certificate = next(item for item in all_certificates if item["kind"] == "Certificate" and item["metadata"]["name"] == name)
        spec = certificate["spec"]
        require(certificate["metadata"]["namespace"] == namespace and spec["secretName"] == tls and
                spec["issuerRef"] == {"name": issuer, "kind": "Issuer", "group": "cert-manager.io"} and
                set(spec["dnsNames"]) == dns and "server auth" in spec["usages"] and
                spec.get("ipAddresses", []) == (["10.96.0.50"] if profile == "zot" else []),
                "provider Certificate and service TLS contract differ")
        require(any(item["kind"] == "Issuer" and item["metadata"]["name"] == issuer and
                    item["spec"]["ca"]["secretName"] == issuer for item in all_certificates), "provider issuer missing")
        overlay = yaml.safe_load((PREREQUISITES / ("zot.yaml" if profile == "zot" else "openbao-kind.yaml")).read_bytes())
        volumes = overlay["extraVolumes"] if profile == "zot" else overlay["server"]["volumes"]
        require(any(volume.get("secret", {}).get("secretName") == tls for volume in volumes),
                "upstream workload does not mount the issued TLS Secret directly")
        if profile == "openbao":
            require(not any(v["name"] == "bootstrap" for v in volumes), "initial root must not consume application plans")
            reviewer = {obj["kind"]: obj for obj in overlay["extraObjects"] if obj["metadata"]["name"] == "prt-openbao-token-review"}
            require(reviewer["ClusterRole"]["rules"] == [
                {"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]},
            ] and reviewer["ClusterRoleBinding"]["subjects"] == [
                {"kind": "ServiceAccount", "name": "openbao", "namespace": "prt-openbao"},
            ], "OpenBao requires limited Kubernetes TokenReview access")

        ca_key, ca_pem = root / f"{profile}-fixture-ca.key", root / f"{profile}-fixture-ca.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-noenc", "-subj", f"/CN={profile}-fixture-root", "-days", "2", "-keyout", str(ca_key),
                        "-out", str(ca_pem)], capture_output=True, check=True, timeout=10)
        leaf_key, csr, leaf = (root / f"{profile}-fixture.{suffix}" for suffix in ("key", "csr", "pem"))
        sans = [f"DNS:{host}" for host in sorted(dns)] + [f"IP:{ip}" for ip in spec.get("ipAddresses", [])]
        subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                        "-subj", f"/CN={profile}", "-addext", "subjectAltName=" + ",".join(sans),
                        "-addext", "extendedKeyUsage=serverAuth", "-keyout", str(leaf_key), "-out", str(csr)],
                       capture_output=True, check=True, timeout=10)
        subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
                        "-set_serial", "1", "-days", "1", "-copy_extensions", "copy", "-out", str(leaf)],
                       capture_output=True, check=True, timeout=10)
        for option, value in [("-verify_hostname", host) for host in sorted(dns)] + [
                ("-verify_ip", ip) for ip in spec.get("ipAddresses", [])]:
            subprocess.run(["openssl", "verify", "-CAfile", str(ca_pem), "-purpose", "sslserver", option, value, str(leaf)],
                           capture_output=True, check=True, timeout=10)

        now = datetime.now(timezone.utc)
        certificate["metadata"].update({"uid": f"fixture-{profile}-certificate", "generation": 2})
        certificate["status"] = {
            "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
            "notBefore": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "notAfter": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        secret = {"type": "kubernetes.io/tls", "metadata": {"name": tls, "namespace": namespace,
                  "uid": f"fixture-{profile}-secret", "annotations": {"cert-manager.io/certificate-name": name,
                  "cert-manager.io/issuer-name": issuer, "cert-manager.io/issuer-kind": "Issuer",
                  "cert-manager.io/issuer-group": "cert-manager.io"}}, "data": {
                      key: base64.b64encode(file.read_bytes()).decode() for key, file in
                      (("ca.crt", ca_pem), ("tls.crt", leaf), ("tls.key", leaf_key))}}
        objects = {"certificate": certificate}
        if profile == "zot":
            objects["secret"] = secret
        values = root / f"{profile}-observed.json"
        values.write_text(json.dumps({"lookupFixture": objects}))
        args = (f"{profile}-materials", fixture, "-n", namespace, "--set", f"profile={profile}", "-f", values)
        documents = render(*args)
        resources = {item["metadata"]["name"]: item for item in documents}
        ca = resources[f"{profile}-ca"]
        require(tls not in resources, "provider TLS must use cert-manager's serving Secret")
        if profile == "zot":
            require(ca["immutable"] and ca["data"] == {"ca.crt": ca_pem.read_text()},
                    "Zot must project only the matching public CA")
        require(not any(secret["data"]["tls.key"] in json.dumps(item) for item in documents),
                "provider material projections contain a TLS key")
        if profile == "openbao":
            verify_openbao_shamir(documents, args, values, objects, ca_pem.read_text())
        projections[profile] = resources

        cases = [("not-ready", "current generation"), ("expired", "valid lifetime"),
                 ("wrong-secret", "exact TLS Secret"), ("wrong-dns", "service DNS name")]
        if profile == "zot":
            cases.extend([("wrong-owner", "cert-manager TLS Secret"), ("immutable-secret", "cert-manager TLS Secret")])
        for case, message in cases:
            invalid = deepcopy(objects)
            cert, tls_secret = invalid["certificate"], invalid.get("secret")
            if case == "not-ready":
                cert["status"]["conditions"][0]["observedGeneration"] = 1
            elif case == "expired":
                cert["status"]["notAfter"] = (now - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            elif case == "wrong-secret":
                cert["spec"]["secretName"] = "foreign"
            elif case == "wrong-owner":
                tls_secret["metadata"]["annotations"]["cert-manager.io/certificate-name"] = "foreign"
            elif case == "wrong-dns":
                cert["spec"]["dnsNames"] = ["unrelated.example"]
            else:
                tls_secret["immutable"] = True
            values.write_text(json.dumps({"lookupFixture": invalid}))
            render(*args, refusal=message)
        values.write_text(json.dumps({"lookupFixture": objects}))
        if profile == "zot":
            workload = {item["metadata"]["name"]: item for item in render(*args, "--set", "zotWorkloadIdentity=true")}
            require(workload["zot-ca"]["data"] == ca["data"] and tls not in workload, "workload overlay changed the Zot TLS trust")
            projections["zot-workload"] = workload
            missing_ip = deepcopy(objects)
            missing_ip["certificate"]["spec"].pop("ipAddresses")
            values.write_text(json.dumps({"lookupFixture": missing_ip}))
            render(*args, "--set", "zotWorkloadIdentity=true", refusal="10.96.0.50")
    return projections


def verify_materials(root):
    registry_values = yaml.safe_load((PREREQUISITES / "zot-workload-identity.yaml").read_bytes())
    bearer = json.loads(registry_values["configFiles"]["config.json"])["http"]["auth"]["bearer"]
    require(bearer["realm"] == f"https://{REGISTRY}/zot/auth/token"
            and bearer["service"] == REGISTRY.split(":")[0],
            "the Zot token endpoint must share the registry's canonical HTTPS authority")
    providers = verify_provider_tls(root)
    zot, imported = providers["zot"], providers["zot-workload"]
    source = {"reader": zot["zot-iori-reader"], "ca": zot["zot-ca"]}
    require("iori-zot-issuer-discovery" not in zot, "default Zot exposes no anonymous issuer read")
    issuer = imported["iori-zot-issuer-discovery"]
    require(issuer["kind"] == "ClusterRoleBinding" and issuer["roleRef"] == {
            "kind": "ClusterRole", "apiGroup": "rbac.authorization.k8s.io",
            "name": "system:service-account-issuer-discovery",
        } and issuer["subjects"] == [{
            "kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "system:anonymous",
        }], "Zot materials must expose only the public issuer discovery role")
    render("zot-materials", CHART, "-n", "prt-zot", "--set", "profile=zot,zotWorkloadIdentity=true",
           refusal="requires Certificate")
    render("zot-materials", CHART, "-n", "prt-zot", "--set", "profile=zot,zotTLS.privateKey=unused",
           refusal="zotTLS")
    render("openbao-materials", CHART, "-n", "prt-openbao", "--set", "profile=openbao,zotTLS.privateKey=unused",
           refusal="zotTLS")
    render("other-openbao", CHART, "-n", "prt-openbao", "--set", "profile=openbao", refusal="release openbao-materials")
    render("openbao-materials", CHART, "-n", "prt-zot", "--set", "profile=openbao", refusal="installed in prt-openbao")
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
    trust_template = fixture / "templates/zot-public.yaml"
    source_lookup = 'lookup "v1" "ConfigMap" "prt-zot" "bao-certificates-trust"'
    trust_body = trust_template.read_text()
    require(trust_body.count(source_lookup) == 1, "the public workload trust lookup changed")
    trust_template.write_text(trust_body.replace(source_lookup, 'get .Values.lookupFixture "baoTrust"'))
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

    trust = {
        "immutable": True,
        "metadata": {
            "name": "bao-certificates-trust", "namespace": "prt-zot",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {
                "meta.helm.sh/release-name": "bao-certificates",
                "meta.helm.sh/release-namespace": "prt-zot",
            },
        },
        "data": {"zot-server.ca.crt": source["ca"]["data"]["ca.crt"], "unrelated.ca.crt": "not projected"},
    }
    values.write_text(json.dumps({"lookupFixture": {"baoTrust": trust}}))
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
