#!/usr/bin/env python3
"""Verify the pinned Envoy Gateway materials and job-free Helm render offline."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import subprocess

import yaml


CHART = Path(__file__).resolve().parents[1]
ENVOY_VALUES = CHART.parents[1] / "envoy-gateway.yaml"
ARCHIVE_DIGEST = "dfbd40989c21e3a75434e45c5bbf0ecd4cdf5a05443861eaa4f1d80782cc3148"
CONTROLLER_IMAGE = "fixture.test/iori-envoy-gateway:v1.10.1@sha256:" + "e" * 64
CONTROLLER_PLACEHOLDER = "invalid.invalid/iori-envoy-gateway-image-required:v1.10.1"
PROXY_IMAGE = "172.18.0.1:30555/iori/upstream/docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:16e0d4dac937ffa34103aa6ba1013dc2030b9de2a249273c8d23c7c5c2989664"
RATE_LIMIT_IMAGE = "docker.io/envoyproxy/ratelimit:a7a61514@sha256:0277b070ac7c1856d7bf430cecc413d84d7cb2023443e8560aaa12d30aba6e55"
RELEASE = "envoy-materials"
NAMESPACE = "prt-envoy"
HMAC_SECRET = "envoy-oidc-hmac"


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


def verify_upstream(archive):
    require(sha256(archive.read_bytes()).hexdigest() == ARCHIVE_DIGEST, "expected the pinned official Envoy Gateway archive")
    args = ("envoy", archive, "-n", NAMESPACE, "-f", ENVOY_VALUES, "--kube-version", "1.37.0")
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
    require(all(doc["kind"] != "Secret" for doc in objects),
            "the Envoy release must not contain a Secret")
    deployment = next(doc for doc in objects if doc["kind"] == "Deployment" and doc["metadata"]["name"] == "envoy-gateway")
    pod = deployment["spec"]["template"]["spec"]
    controller = next(container for container in pod["containers"] if container["name"] == "envoy-gateway")
    require(controller["image"] == CONTROLLER_IMAGE and
            any(v.get("secret", {}).get("secretName") == "envoy-gateway" for v in pod["volumes"]),
            "Envoy Deployment does not use the pinned image and prepared TLS Secret")
    agent, = pod["initContainers"]
    require(agent["name"] == "openbao-agent"
            and agent["image"] == "172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
            and agent["command"] == ["/usr/bin/bao"] and "restartPolicy" not in agent
            and agent["args"] == ["agent", "-config=/etc/iori-openbao-agent/agent.hcl"],
            "Envoy does not wait for the native reader Agent")
    hmac_mount = {"name": "envoy-hmac", "mountPath": "/run/iori/envoy-hmac"}
    require(hmac_mount in agent["volumeMounts"] and {**hmac_mount, "readOnly": True} in controller["volumeMounts"],
            "Envoy should only see the read-only HMAC output")
    require(all(mount["name"] != "openbao-identity" for mount in controller["volumeMounts"]),
            "the controller must not receive the Agent identity")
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
            and settings["envoyProxy"]["provider"]["kubernetes"]["envoyDeployment"]["container"]["image"] == PROXY_IMAGE
            and settings["provider"]["kubernetes"]["rateLimitDeployment"]["container"]["image"] == RATE_LIMIT_IMAGE
            and "rateLimit" not in settings,
            "Envoy topology, rate limit activation or runtime image pin has changed")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream_chart", type=Path)
    args = parser.parse_args()
    run("helm", "template", RELEASE, CHART, "-n", NAMESPACE, "--set", "profile=envoy",
        expected_error="profile")
    verify_upstream(args.upstream_chart)
    print("Envoy Agent, projected identity, TLS and upstream chart verified")


if __name__ == "__main__":
    main()
