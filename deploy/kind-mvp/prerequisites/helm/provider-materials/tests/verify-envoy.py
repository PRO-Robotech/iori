#!/usr/bin/env python3
"""Verify the pinned Envoy Gateway materials and job-free Helm render offline."""

import argparse
import base64
from copy import deepcopy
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
ARCHIVE_DIGEST = "dfbd40989c21e3a75434e45c5bbf0ecd4cdf5a05443861eaa4f1d80782cc3148"
CONTROLLER_IMAGE = "docker.io/envoyproxy/gateway:v1.10.1@sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd"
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


def verify_materials(objects, path):
    require(all(doc["kind"] == "Secret" and doc["metadata"]["namespace"] == NAMESPACE
                and doc["metadata"]["labels"]["control-plane"] == "envoy-gateway"
                and doc["immutable"] is True for doc in objects), "unexpected Envoy materials object")
    secrets = {doc["metadata"]["name"]: doc for doc in objects}
    require(len(objects) == 4 and secrets.keys() == TLS_SECRETS | {HMAC_SECRET}, "wrong Envoy Secret names")
    hmac = secrets[HMAC_SECRET]
    require(hmac["type"] == "Opaque" and set(hmac["data"]) == {"hmac-secret"}
            and len(base64.b64decode(hmac["data"]["hmac-secret"], validate=True)) == 32, "wrong OIDC HMAC shape")
    ca = path / "ca.crt"
    common_ca = secrets["envoy-gateway"]["data"]["ca.crt"]
    ca.write_bytes(base64.b64decode(common_ca, validate=True))
    run("openssl", "verify", "-x509_strict", "-check_ss_sig", "-CAfile", ca, ca)
    keys = set()
    for name in TLS_SECRETS:
        material = secrets[name]
        require(material["type"] == "kubernetes.io/tls" and set(material["data"]) == TLS_KEYS
                and material["data"]["ca.crt"] == common_ca, f"wrong shared CA or TLS shape for {name}")
        certificate, private_key = path / f"{name}.crt", path / f"{name}.key"
        for file, field in ((certificate, "tls.crt"), (private_key, "tls.key")):
            file.write_bytes(base64.b64decode(material["data"][field], validate=True))
        names = run("openssl", "x509", "-in", certificate, "-noout", "-ext", "subjectAltName").decode()
        actual = {value.strip() for value in "".join(names.splitlines()[1:]).split(",")}
        expected = CONTROLLER_NAMES if name == "envoy-gateway" else {"*.prt-envoy"}
        require(actual == {f"DNS:{host}" for host in expected}, f"unexpected DNS SANs for {name}")
        if name == "envoy-gateway":
            for host in sorted(expected):
                run("openssl", "verify", "-x509_strict", "-CAfile", ca, "-purpose", "sslserver",
                    "-verify_hostname", host, certificate)
        else:
            run("openssl", "verify", "-x509_strict", "-CAfile", ca, "-purpose", "sslclient", certificate)
        public_key = run("openssl", "pkey", "-in", private_key, "-pubout")
        require(public_key == run("openssl", "x509", "-in", certificate, "-noout", "-pubkey"), f"wrong TLS key for {name}")
        keys.add(public_key)
    require(len(keys) == len(TLS_SECRETS), "Envoy roles reuse a TLS key")
    return secrets


def verify_reuse(secrets, path):
    # Helm's client-only renderer has no lookup backend. Substitute the four
    # GET responses in a temporary copy of the provider chart to exercise the
    # unchanged readback and refusal logic with the actual generated materials.
    fixture_chart = path / "lookup-fixture"
    shutil.copytree(CHART, fixture_chart, ignore=shutil.ignore_patterns("tests"))
    template = fixture_chart / "templates/envoy.yaml"
    source = template.read_text()
    lookup = 'lookup "v1" "Secret" $.Release.Namespace $name'
    require(source.count(lookup) == 1, "Envoy Secret lookup changed")
    template.write_text(source.replace(lookup, "get $.Values.lookupFixture $name"))
    schema = fixture_chart / "values.schema.json"
    config = json.loads(schema.read_bytes())
    config["properties"]["lookupFixture"] = {"type": "object"}
    schema.write_text(json.dumps(config))
    snapshot = deepcopy(secrets)
    for item in snapshot.values():
        meta = item["metadata"]
        meta["uid"] = "48f55f2e-bd04-43ad-b008-96eca896ae26"
        meta["labels"]["app.kubernetes.io/managed-by"] = "Helm"
        meta["annotations"]["meta.helm.sh/release-name"] = RELEASE
        meta["annotations"]["meta.helm.sh/release-namespace"] = NAMESPACE
    values = path / "lookup-fixture.private.json"
    values.write_text(json.dumps({"lookupFixture": snapshot}))
    args = (RELEASE, fixture_chart, "-n", NAMESPACE, "--set", "profile=envoy", "-f", values)
    reused = {doc["metadata"]["name"]: doc for doc in rendered(*args)}
    require(reused == secrets, "reuse changed the installed Envoy credentials")

    cases = ("foreign", "partial", "cross-signed", "changed-key")
    for case in cases:
        incompatible = deepcopy(snapshot)
        if case == "foreign":
            incompatible["envoy"]["metadata"]["annotations"]["meta.helm.sh/release-name"] = "other-release"
            error = "expected immutable material owned by this release"
        elif case == "partial":
            del incompatible[HMAC_SECRET]
            error = "Cannot reuse an incomplete set"
        elif case == "cross-signed":
            incompatible["envoy"]["data"]["ca.crt"] = snapshot["envoy-gateway"]["data"]["tls.crt"]
            error = "expected the shared CA"
        else:
            incompatible["envoy"]["data"]["tls.key"] = snapshot["envoy-rate-limit"]["data"]["tls.key"]
            error = "differ from the sealed v1.10.1 set"
        values.write_text(json.dumps({"lookupFixture": incompatible}))
        run("helm", "template", *args, expected_error=error)


def verify_upstream(archive):
    require(sha256(archive.read_bytes()).hexdigest() == ARCHIVE_DIGEST, "expected the pinned official Envoy Gateway archive")
    args = ("envoy", archive, "-n", NAMESPACE, "-f", ENVOY_VALUES, "--kube-version", "1.36.1")
    hooks = rendered(*args)
    require(any(doc["kind"] == "Job" and "pre-install" in doc["metadata"]["annotations"]["helm.sh/hook"]
                for doc in hooks), "the expected upstream certgen hook has changed")
    objects = rendered(*args, "--no-hooks", "--set",
                       "topologyInjector.enabled=false,config.envoyGateway.provider.kubernetes.proxyTopologyInjector.disabled=true")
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
        secrets = verify_materials(rendered(*materials), path)
        verify_reuse(secrets, path)
        verify_upstream(args.upstream_chart)
        run("helm", "template", *materials, "--is-upgrade", expected_error="require an install in prt-envoy")
        run("helm", "template", RELEASE, CHART, "-n", "default", "--set", "profile=envoy",
            expected_error="require an install in prt-envoy")
    print("Envoy TLS, HMAC, material reuse and upstream Helm render passed")


if __name__ == "__main__":
    main()
