#!/usr/bin/env python3
"""Verify the pinned Envoy Gateway materials and job-free Helm render offline."""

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
ENVOY_VALUES = CHART.parents[1] / "envoy-gateway.yaml"
CERTIFICATES = CHART.parent / "kind-certificates"
CA_NAME = "iori-kind-envoy-ca"
ARCHIVE_DIGEST = "dfbd40989c21e3a75434e45c5bbf0ecd4cdf5a05443861eaa4f1d80782cc3148"
CONTROLLER_IMAGE = "fixture.test/iori-envoy-gateway:v1.10.1@sha256:" + "e" * 64
CONTROLLER_PLACEHOLDER = "invalid.invalid/iori-envoy-gateway-image-required:v1.10.1"
PROXY_IMAGE = "docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"
RELEASE = "envoy-materials"
NAMESPACE = "prt-envoy"
TLS_SECRETS = {"envoy-gateway", "envoy", "envoy-rate-limit"}
TLS_KEYS = {"ca.crt", "tls.crt", "tls.key"}
HMAC_SECRET = "envoy-oidc-hmac"
CONTROLLER_NAMES = {"envoy-gateway", "envoy-gateway.prt-envoy", "envoy-gateway.prt-envoy.svc",
                    "envoy-gateway.prt-envoy.svc.cluster.local"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, expected_error=None):
    result = subprocess.run(args, capture_output=True, check=False, timeout=20)
    if expected_error is not None:
        require(result.returncode != 0 and expected_error.encode() in result.stderr,
                f"expected refusal was not observed for {args[0]}: {expected_error}")
    else:
        require(result.returncode == 0, f"{args[0]} failed during offline verification")
    return result.stdout


def rendered(*args):
    return [doc for doc in yaml.safe_load_all(run("helm", "template", *args)) if doc]


def ready_status():
    now = datetime.now(timezone.utc)
    return {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
            "notBefore": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "notAfter": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}


def encode(files):
    return {name: base64.b64encode(file.read_bytes()).decode() for name, file in files.items()}


def cert_manager_fixture(path):
    # The separate readiness Job needs live Kubernetes discovery. Keep the
    # actual Certificate declarations and their inventory for this offline render.
    declarations = path / "cert-manager-declarations"
    shutil.copytree(CERTIFICATES, declarations, ignore=shutil.ignore_patterns("tests", "readiness.yaml"))
    objects = rendered("iori-kind-certificates", declarations, "-n", NAMESPACE)
    certificates = {doc["metadata"]["name"]: doc for doc in objects if doc["kind"] == "Certificate"}
    issuer = next(doc for doc in objects if doc["kind"] == "Issuer" and doc["metadata"]["name"] == CA_NAME)
    require(issuer["metadata"]["namespace"] == NAMESPACE and issuer["spec"] == {"ca": {"secretName": CA_NAME}},
            "Envoy has a different cert-manager CA Issuer")
    require(certificates[CA_NAME]["spec"]["isCA"] is True and
            set(certificates[CA_NAME]["spec"]["usages"]) == {"cert sign", "crl sign", "server auth", "client auth"} and
            certificates[CA_NAME]["spec"]["issuerRef"]["name"] == "iori-kind-selfsigned" and
            certificates[CA_NAME]["spec"]["secretName"] == CA_NAME,
            "the released Envoy root does not authorize server and client TLS")
    ca_config = path / "ca.cnf"
    ca_config.write_text("""[req]
  prompt = no
  distinguished_name = dn
  x509_extensions = ca
[dn]
  CN = envoy-ca
[ca]
  basicConstraints = critical, CA:TRUE
  keyUsage = critical, keyCertSign, cRLSign
  extendedKeyUsage = serverAuth, clientAuth
  subjectKeyIdentifier = hash
  authorityKeyIdentifier = keyid:always
""")
    ca, ca_key = path / "ca.pem", path / "ca.key"
    run("openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-noenc", "-days", "2", "-config", ca_config, "-keyout", ca_key, "-out", ca)
    run("openssl", "verify", "-x509_strict", "-check_ss_sig", "-CAfile", ca, ca)

    secrets = {}
    for index, secret in enumerate([CA_NAME, *sorted(TLS_SECRETS)], 2):
        name = CA_NAME if secret == CA_NAME else f"iori-kind-{secret}"
        certificate = certificates[name]
        certificate["metadata"].update(uid=f"certificate-fixture-{index}", generation=2)
        certificate["status"] = ready_status()
        spec = certificate["spec"]
        issuer_ref = spec["issuerRef"]
        require(issuer_ref == {"name": "iori-kind-selfsigned" if secret == CA_NAME else CA_NAME,
                               "kind": "Issuer", "group": "cert-manager.io"} and
                spec["secretName"] == secret and certificate["metadata"]["namespace"] == NAMESPACE,
                f"incorrect released Certificate identity for {secret}")
        template = spec["secretTemplate"]
        metadata = {"name": secret, "namespace": NAMESPACE, "uid": f"secret-fixture-{index}",
                    "labels": template.get("labels", {}), "annotations": dict(template["annotations"], **{
                        "cert-manager.io/certificate-name": name, "cert-manager.io/issuer-name": issuer_ref["name"],
                        "cert-manager.io/issuer-kind": issuer_ref["kind"], "cert-manager.io/issuer-group": issuer_ref["group"],
                    })}
        if secret == CA_NAME:
            material = encode({"tls.crt": ca, "tls.key": ca_key})
        else:
            expected = CONTROLLER_NAMES if secret == "envoy-gateway" else {"*.prt-envoy"}
            common_name = "envoy-gateway" if secret == "envoy-gateway" else "*"
            require(set(spec["dnsNames"]) == expected and spec["commonName"] == common_name and
                    set(spec["usages"]) == {"digital signature", "server auth", "client auth"} and
                    metadata["labels"].get("control-plane") == "envoy-gateway", f"wrong names or purposes for {secret}")
            leaf, key, csr, config = (path / f"{secret}.{suffix}" for suffix in ("crt", "key", "csr", "cnf"))
            config.write_text("basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\n"
                              "extendedKeyUsage = serverAuth, clientAuth\nsubjectKeyIdentifier = hash\n"
                              "authorityKeyIdentifier = keyid:always\nsubjectAltName = " +
                              ",".join(f"DNS:{dns}" for dns in sorted(expected)) + "\n")
            run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                "-subj", f"/CN={common_name}", "-keyout", key, "-out", csr)
            run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
                "-set_serial", str(index), "-days", "1", "-extfile", config, "-out", leaf)
            detail = run("openssl", "x509", "-in", leaf, "-noout", "-ext", "subjectAltName").decode()
            actual = {part.strip() for part in "".join(detail.splitlines()[1:]).split(",")}
            require(actual == {f"DNS:{dns}" for dns in expected}, f"unexpected TLS SANs for {secret}")
            if secret == "envoy-gateway":
                for dns in sorted(expected):
                    run("openssl", "verify", "-x509_strict", "-CAfile", ca, "-purpose", "sslserver",
                        "-verify_hostname", dns, leaf)
            else:
                run("openssl", "verify", "-x509_strict", "-CAfile", ca, "-purpose", "sslserver", leaf)
            run("openssl", "verify", "-x509_strict", "-CAfile", ca, "-purpose", "sslclient", leaf)
            require(run("openssl", "pkey", "-in", key, "-pubout") == run("openssl", "x509", "-in", leaf, "-noout", "-pubkey"),
                    f"wrong TLS key for {secret}")
            material = encode({"tls.crt": leaf, "tls.key": key, "ca.crt": ca})
        secrets[secret] = {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
                           "metadata": metadata, "data": material}
    require(len({secrets[name]["data"]["tls.key"] for name in TLS_SECRETS | {CA_NAME}}) == 4 and
            all(set(secrets[name]["data"]) == TLS_KEYS for name in TLS_SECRETS), "Envoy TLS key or field inventory changed")

    issuer["metadata"].update(uid="issuer-fixture", generation=2)
    issuer["status"] = ready_status()
    secrets[HMAC_SECRET] = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": True,
        "metadata": {"name": HMAC_SECRET, "namespace": NAMESPACE, "uid": "hmac-fixture",
                     "labels": {"app.kubernetes.io/managed-by": "Helm", "control-plane": "envoy-gateway"},
                     "annotations": {"meta.helm.sh/release-name": "iori-kind-certificates",
                                     "meta.helm.sh/release-namespace": NAMESPACE,
                                     "iori.pro-robotech.io/key-source": "cert-manager.io"}},
        "data": {"hmac-secret": base64.b64encode(bytes(range(32))).decode()},
    }
    return {"certificates": certificates, "secrets": secrets, "issuer": issuer}


def verify_provider(snapshot, path):
    # A temporary copy replaces only the API lookups with these API objects.
    fixture_chart = path / "lookup-fixture"
    shutil.copytree(CHART, fixture_chart, ignore=shutil.ignore_patterns("tests"))
    template = fixture_chart / "templates/envoy.yaml"
    source = template.read_text()
    for lookup, replacement in (
        ('lookup "cert-manager.io/v1" "Certificate" "prt-envoy" $name', 'get .fixture.certificates $name'),
        ('lookup "cert-manager.io/v1" "Issuer" "prt-envoy" $caName', '$.Values.lookupFixture.issuer'),
        ('lookup "v1" "Secret" "prt-envoy" $secret', 'get $.Values.lookupFixture.secrets $secret'),
        ('lookup "v1" "Secret" "prt-envoy" $hmacName', 'get $.Values.lookupFixture.secrets $hmacName'),
    ):
        require(source.count(lookup) == 1, "the scoped Envoy resource lookup changed")
        source = source.replace(lookup, replacement)
    source = source.replace('(dict "name" $caName', '(dict "fixture" $.Values.lookupFixture "name" $caName')
    source = source.replace('(dict "name" $certificateName', '(dict "fixture" $.Values.lookupFixture "name" $certificateName')
    template.write_text(source)
    schema = fixture_chart / "values.schema.json"
    config = json.loads(schema.read_bytes())
    config["properties"]["lookupFixture"] = {"type": "object"}
    schema.write_text(json.dumps(config))
    values = path / "lookup-fixture.private.json"
    args = (RELEASE, fixture_chart, "-n", NAMESPACE, "--set", "profile=envoy", "-f", values)
    values.write_text(json.dumps({"lookupFixture": snapshot}))
    require(rendered(*args) == [], "Envoy materials must validate installed credentials without creating or copying them")

    for case, error in (
        ("foreign", "cert-manager-owned TLS Secret"), ("partial", "immutable 32-byte"),
        ("cross-signed", "shared cert-manager CA"), ("changed-key", "separate private keys"),
        ("wrong-issuer", "exact cert-manager Issuer"), ("stale-issuer", "CA Issuer to be Ready"),
        ("stale-certificate", "at its current generation"), ("expired", "valid lifetime"),
        ("wrong-san", "exact Secret, Issuer, SANs and key usages"),
        ("wrong-usage", "exact Secret, Issuer, SANs and key usages"),
        ("short-hmac", "immutable 32-byte"), ("hmac-owner", "immutable 32-byte"),
    ):
        incompatible = deepcopy(snapshot)
        controller = incompatible["certificates"]["iori-kind-envoy-gateway"]
        envoy = incompatible["secrets"]["envoy"]
        hmac = incompatible["secrets"][HMAC_SECRET]
        if case == "foreign":
            envoy["metadata"]["annotations"]["iori.pro-robotech.io/certificate-release"] = "other-release"
        elif case == "partial":
            del incompatible["secrets"][HMAC_SECRET]
        elif case == "cross-signed":
            envoy["data"]["ca.crt"] = snapshot["secrets"]["envoy-gateway"]["data"]["tls.crt"]
        elif case == "changed-key":
            envoy["data"]["tls.key"] = snapshot["secrets"]["envoy-rate-limit"]["data"]["tls.key"]
        elif case == "wrong-issuer":
            incompatible["issuer"]["spec"]["ca"]["secretName"] = "other-ca"
        elif case == "stale-issuer":
            incompatible["issuer"]["status"]["conditions"][0]["observedGeneration"] = 1
        elif case == "stale-certificate":
            controller["status"]["conditions"][0]["observedGeneration"] = 1
        elif case == "expired":
            controller["status"]["notAfter"] = "2000-01-01T00:00:00Z"
        elif case == "wrong-san":
            controller["spec"]["dnsNames"] = ["wrong.example"]
        elif case == "wrong-usage":
            controller["spec"]["usages"] = ["server auth"]
        elif case == "short-hmac":
            hmac["data"]["hmac-secret"] = base64.b64encode(b"short").decode()
        elif case == "hmac-owner":
            hmac["metadata"]["annotations"]["meta.helm.sh/release-name"] = "other-release"
        values.write_text(json.dumps({"lookupFixture": incompatible}))
        run("helm", "template", *args, expected_error=error)


def verify_upstream(archive):
    require(sha256(archive.read_bytes()).hexdigest() == ARCHIVE_DIGEST, "expected the pinned official Envoy Gateway archive")
    args = ("envoy", archive, "-n", NAMESPACE, "-f", ENVOY_VALUES, "--kube-version", "1.36.1")
    placeholder = next(doc for doc in rendered(*args, "--no-hooks")
                       if doc["kind"] == "Deployment" and doc["metadata"]["name"] == "envoy-gateway")
    require(placeholder["spec"]["template"]["spec"]["containers"][0]["image"] == CONTROLLER_PLACEHOLDER,
            "Envoy rendered without a pin and selected a runnable default image")
    args += ("--set-string", f"global.images.envoyGateway.image={CONTROLLER_IMAGE}")
    hooks = rendered(*args)
    require(any(doc["kind"] == "Job" and "pre-install" in doc["metadata"]["annotations"]["helm.sh/hook"]
                for doc in hooks), "the expected upstream certgen hook has changed")
    # The install uses the same values plus the standard Helm --no-hooks flag.
    objects = rendered(*args, "--no-hooks")
    require(all(doc["kind"] not in {"Job", "CronJob", "MutatingWebhookConfiguration"}
                and "helm.sh/hook" not in doc["metadata"].get("annotations", {})
                and "-certgen" not in doc["metadata"]["name"] for doc in objects),
            "Envoy install still renders a bootstrap hook or topology webhook")
    deployment = next(doc for doc in objects if doc["kind"] == "Deployment" and doc["metadata"]["name"] == "envoy-gateway")
    pod = deployment["spec"]["template"]["spec"]
    controller = next(container for container in pod["containers"] if container["name"] == "envoy-gateway")
    require(controller["image"] == CONTROLLER_IMAGE and
            any(v.get("secret", {}).get("secretName") == "envoy-gateway" for v in pod["volumes"]),
            "Envoy Deployment does not use the pinned image and prepared TLS Secret")
    agent, = pod["initContainers"]
    require(agent["name"] == "openbao-agent" and agent["command"] == ["/usr/bin/bao"] and "restartPolicy" not in agent
            and agent["args"] == ["agent", "-config=/etc/iori-openbao-agent/agent.hcl"],
            "Envoy does not wait for the native reader Agent")
    hmac_mount = {"name": "envoy-hmac", "mountPath": "/run/iori/envoy-hmac"}
    require(hmac_mount in agent["volumeMounts"] and {**hmac_mount, "readOnly": True} in controller["volumeMounts"],
            "Envoy should only see the read-only HMAC output")
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    require(volumes["envoy-hmac"]["emptyDir"] == {"medium": "Memory", "sizeLimit": "1Mi"}
            and volumes["openbao-identity"]["projected"]["sources"] == [
                {"serviceAccountToken": {"audience": "iori://kind/envoy-reader", "expirationSeconds": 600, "path": "token"}},
                {"configMap": {"name": "bao-agent-keys-state", "items": [{"key": "phase", "path": "phase"}]}},
            ] and all(volume.get("secret", {}).get("secretName") != HMAC_SECRET for volume in volumes.values()),
            "Envoy HMAC delivery is not isolated to the Agent, scoped token and memory-backed output")
    config = next(doc for doc in objects if doc["kind"] == "ConfigMap" and doc["metadata"]["name"] == "envoy-gateway-config")
    settings = yaml.safe_load(config["data"]["envoy-gateway.yaml"])
    require(settings["provider"]["kubernetes"]["proxyTopologyInjector"]["disabled"] is True
            and settings["envoyProxy"]["provider"]["kubernetes"]["envoyDeployment"]["container"]["image"] == PROXY_IMAGE,
            "Envoy runtime topology or proxy image pin has changed")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream_chart", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="iori-envoy-materials.") as directory:
        path = Path(directory)
        materials = (RELEASE, CHART, "-n", NAMESPACE, "--set", "profile=envoy")
        run("helm", "template", *materials, expected_error="Envoy requires Certificate")
        verify_provider(cert_manager_fixture(path), path)
        verify_upstream(args.upstream_chart)
        run("helm", "template", *materials, "--is-upgrade", expected_error="require an install in prt-envoy")
        run("helm", "template", RELEASE, CHART, "-n", "default", "--set", "profile=envoy",
            expected_error="require an install in prt-envoy")
    print("Envoy cert-manager TLS, projected HMAC and upstream Helm render passed")


if __name__ == "__main__":
    main()
