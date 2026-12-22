#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Render Kubernetes resources from the metadata of a verified component bundle."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys


DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DNS_SUBDOMAIN = rf"{DNS_LABEL}(?:\.{DNS_LABEL})*"
LABEL_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?"
REPOSITORY_PATH = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
PLATFORM = {"os": "linux", "architecture": "amd64"}
API = "iori-api"
PLACEMENT_OWNER = "iori-placement-owner"
RETIRED_ROUTE_OWNER = "iori-retired-route-owner"
ROUTE_EFFECT_OWNER = "iori-route-effect-owner"
VAULT_ROUTE = "iori-vault-route"
VAULT_PROJECTION_OWNER = "iori-vault-projection-owner"
WORKLOAD_DELIVERY_OWNER = "iori-workload-delivery-owner"
LAUNCH_ADMISSION = "iori-launch-admission"
KUBERNETES_READBACK = "iori-kubernetes-readback"
WORKLOAD_PLAN_OWNER = "iori-workload-plan-owner"
WORKLOAD_PROFILE_OWNER = "iori-workload-profile-owner"
WAL_OWNER = "iori-wal-owner"
KANAME_HISTORY_OWNER = "iori-kaname-history-owner"
CONTROLLER = "iori-controller"
WORKLOAD_EFFECT_OWNER = "iori-workload-effect-owner"
JOB_EFFECT_OWNER = "iori-job-effect-owner"
V5_IMAGES = {
    "iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner", "iori-vault-role-owner", "iori-workload-readback",
}
V9_IMAGES = V5_IMAGES | {LAUNCH_ADMISSION}
V10_IMAGES = V9_IMAGES | {WORKLOAD_PLAN_OWNER}
V11_IMAGES = V10_IMAGES | {WORKLOAD_EFFECT_OWNER}
V12_IMAGES = V11_IMAGES | {JOB_EFFECT_OWNER}
V13_IMAGES = V12_IMAGES | {API}
V14_IMAGES = V13_IMAGES | {PLACEMENT_OWNER}
V15_IMAGES = V14_IMAGES | {RETIRED_ROUTE_OWNER}
V16_IMAGES = V15_IMAGES | {ROUTE_EFFECT_OWNER}
V19_IMAGES = V16_IMAGES | {VAULT_ROUTE, WORKLOAD_DELIVERY_OWNER}
V21_IMAGES = V19_IMAGES | {VAULT_PROJECTION_OWNER}
V23_IMAGES = V21_IMAGES | {WORKLOAD_PROFILE_OWNER, KANAME_HISTORY_OWNER}
V25_IMAGES = V23_IMAGES | {CONTROLLER}
V29_IMAGES = V25_IMAGES - {"iori-migrate"}
ADAPTER = "iori-adapter"
ADAPTER_COMPONENTS = {"iori-registry-owner", VAULT_ROUTE, WORKLOAD_DELIVERY_OWNER}
ADAPTER_MODES = {
    "registry-owner": "registry",
    "vault-route": "openbao-user",
    "vault-workload-route": "openbao-workload",
    "workload-delivery-owner": "workload-delivery",
}
AUTHORITY_MODES = {
    "wal-owner": "postgres-wal",
    "kaname-history-owner": "kaname-history",
}
V30_IMAGES = (V29_IMAGES - ADAPTER_COMPONENTS) | {ADAPTER}
V31_IMAGES = V30_IMAGES - {KANAME_HISTORY_OWNER}
V32_IMAGES = V31_IMAGES - {LAUNCH_ADMISSION}
RENDERABLE_IMAGES = {
    1: {"iori-portal", "iori-migrate"},
    2: {"iori-portal", "iori-migrate", "iori-registry-owner"},
    3: {"iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner"},
    4: {"iori-portal", "iori-migrate", "iori-registry-owner", "iori-wal-owner", "iori-vault-role-owner"},
    5: V5_IMAGES,
    6: V5_IMAGES,
    7: V5_IMAGES,
    8: V5_IMAGES,
    9: V9_IMAGES,
    10: V10_IMAGES,
    11: V11_IMAGES,
    12: V12_IMAGES,
    13: V13_IMAGES,
    14: V14_IMAGES,
    15: V15_IMAGES,
    16: V16_IMAGES,
    17: V16_IMAGES,
    18: V16_IMAGES | {VAULT_ROUTE},
    19: V19_IMAGES,
    20: V19_IMAGES,
    21: V21_IMAGES,
    22: V21_IMAGES | {WORKLOAD_PROFILE_OWNER},
    23: V23_IMAGES,
    24: V23_IMAGES,
    25: V25_IMAGES,
    26: V25_IMAGES,
    27: V25_IMAGES,
    28: V25_IMAGES,
    29: V29_IMAGES,
    30: V30_IMAGES,
    31: V31_IMAGES,
    32: V32_IMAGES,
    33: V32_IMAGES,
    34: V32_IMAGES,
    35: V32_IMAGES,
    36: V32_IMAGES,
    37: V32_IMAGES,
    38: V32_IMAGES,
    39: V32_IMAGES,
    40: V32_IMAGES,
    41: V32_IMAGES | {"iori-admin"},
    42: V32_IMAGES | {"iori-admin"},
    43: V32_IMAGES | {"iori-admin"},
    44: V32_IMAGES | {"iori-admin"},
    45: V32_IMAGES | {"iori-admin"},
    46: V32_IMAGES | {"iori-admin"},
    47: V32_IMAGES | {"iori-admin"},
    48: V32_IMAGES | {"iori-admin"},
    49: V32_IMAGES | {"iori-admin"},
    50: V32_IMAGES | {"iori-admin"},
    51: V32_IMAGES | {"iori-admin"},
    52: V32_IMAGES | {"iori-admin"},
    53: V32_IMAGES | {"iori-admin"},
    54: V32_IMAGES | {"iori-admin"},
    55: V32_IMAGES | {"iori-admin"},
    56: V32_IMAGES | {"iori-admin"},
    57: V32_IMAGES | {"iori-admin"},
    58: V32_IMAGES | {"iori-admin"},
    59: V32_IMAGES | {"iori-admin"},
    60: V32_IMAGES | {"iori-admin"},
    61: V32_IMAGES | {"iori-admin"},
    62: V32_IMAGES | {"iori-admin"},
    63: V32_IMAGES | {"iori-admin"},
    64: V32_IMAGES | {"iori-admin"},
    65: V32_IMAGES | {"iori-admin"},
    66: V32_IMAGES | {"iori-admin"},
    67: V32_IMAGES | {"iori-admin"},
    68: V32_IMAGES | {"iori-admin"},
    69: V32_IMAGES | {"iori-admin"},
    70: V32_IMAGES | {"iori-admin"},
    71: V32_IMAGES | {"iori-admin"},
    72: V32_IMAGES | {"iori-admin"},
    73: V32_IMAGES | {"iori-admin"},
    74: V32_IMAGES | {"iori-admin"},
    75: V32_IMAGES | {"iori-admin"},
    76: V32_IMAGES | {"iori-admin"},
    77: V32_IMAGES | {"iori-admin"},
    78: (V32_IMAGES - {"iori-vault-role-owner"}) | {"iori-admin", "iori-notes"},
    **dict.fromkeys(range(79, 89), (V32_IMAGES - {"iori-vault-role-owner", WORKLOAD_EFFECT_OWNER, JOB_EFFECT_OWNER})
                    | {"iori-admin", "iori-notes"}),
}
V7_NATIVE_COMPONENTS = {"iori", "iori-admin", "iori-launch"}
V17_NATIVE_COMPONENTS = V7_NATIVE_COMPONENTS | {"iori-runtime-guard"}
NATIVE_COMPONENTS = {
    6: {"iori", "iori-admin"}, 7: V7_NATIVE_COMPONENTS, 8: V7_NATIVE_COMPONENTS, 9: V7_NATIVE_COMPONENTS,
    10: V7_NATIVE_COMPONENTS, 11: V7_NATIVE_COMPONENTS, 12: V7_NATIVE_COMPONENTS, 13: V7_NATIVE_COMPONENTS,
    14: V7_NATIVE_COMPONENTS, 15: V7_NATIVE_COMPONENTS, 16: V7_NATIVE_COMPONENTS,
    17: V17_NATIVE_COMPONENTS, 18: V17_NATIVE_COMPONENTS, 19: V17_NATIVE_COMPONENTS,
    20: V17_NATIVE_COMPONENTS, 21: V17_NATIVE_COMPONENTS, 22: V17_NATIVE_COMPONENTS,
    23: V17_NATIVE_COMPONENTS, 24: V17_NATIVE_COMPONENTS, 25: V17_NATIVE_COMPONENTS, 26: V17_NATIVE_COMPONENTS,
    27: V17_NATIVE_COMPONENTS,
    28: V17_NATIVE_COMPONENTS,
    29: V17_NATIVE_COMPONENTS - {"iori-admin"},
    30: V17_NATIVE_COMPONENTS - {"iori-admin"},
    31: V17_NATIVE_COMPONENTS - {"iori-admin"},
    32: V17_NATIVE_COMPONENTS - {"iori-admin"},
    33: V17_NATIVE_COMPONENTS - {"iori-admin"},
    34: V17_NATIVE_COMPONENTS - {"iori-admin"},
    35: V17_NATIVE_COMPONENTS - {"iori-admin"},
    36: V17_NATIVE_COMPONENTS - {"iori-admin"},
    37: V17_NATIVE_COMPONENTS - {"iori-admin"},
    38: V17_NATIVE_COMPONENTS - {"iori-admin"},
    39: V17_NATIVE_COMPONENTS - {"iori-admin"},
    40: V17_NATIVE_COMPONENTS - {"iori-admin"},
    41: V17_NATIVE_COMPONENTS - {"iori-admin"},
    42: V17_NATIVE_COMPONENTS - {"iori-admin"},
    43: V17_NATIVE_COMPONENTS - {"iori-admin"},
    44: V17_NATIVE_COMPONENTS - {"iori-admin"},
    45: V17_NATIVE_COMPONENTS - {"iori-admin"},
    46: V17_NATIVE_COMPONENTS - {"iori-admin"},
    47: V17_NATIVE_COMPONENTS - {"iori-admin"},
    48: V17_NATIVE_COMPONENTS - {"iori-admin"},
    49: V17_NATIVE_COMPONENTS - {"iori-admin"},
    50: V17_NATIVE_COMPONENTS - {"iori-admin"},
    51: V17_NATIVE_COMPONENTS - {"iori-admin"},
    52: V17_NATIVE_COMPONENTS - {"iori-admin"},
    53: V17_NATIVE_COMPONENTS - {"iori-admin"},
    54: V17_NATIVE_COMPONENTS - {"iori-admin"},
    55: V17_NATIVE_COMPONENTS - {"iori-admin"},
    56: V17_NATIVE_COMPONENTS - {"iori-admin"},
    57: V17_NATIVE_COMPONENTS - {"iori-admin"},
    58: V17_NATIVE_COMPONENTS - {"iori-admin"},
    59: V17_NATIVE_COMPONENTS - {"iori-admin"},
    60: V17_NATIVE_COMPONENTS - {"iori-admin"},
    61: V17_NATIVE_COMPONENTS - {"iori-admin"},
    62: V17_NATIVE_COMPONENTS - {"iori-admin"},
    63: V17_NATIVE_COMPONENTS - {"iori-admin"},
    64: V17_NATIVE_COMPONENTS - {"iori-admin"},
    65: V17_NATIVE_COMPONENTS - {"iori-admin"},
    66: V17_NATIVE_COMPONENTS - {"iori-admin"},
    67: V17_NATIVE_COMPONENTS - {"iori-admin"},
    68: V17_NATIVE_COMPONENTS - {"iori-admin"},
    69: V17_NATIVE_COMPONENTS - {"iori-admin"},
    70: V17_NATIVE_COMPONENTS - {"iori-admin"},
    71: V17_NATIVE_COMPONENTS - {"iori-admin"},
    72: V17_NATIVE_COMPONENTS - {"iori-admin"},
    73: V17_NATIVE_COMPONENTS - {"iori-admin"},
    74: V17_NATIVE_COMPONENTS - {"iori-admin"},
    75: V17_NATIVE_COMPONENTS - {"iori-admin"},
    76: V17_NATIVE_COMPONENTS - {"iori-admin"},
    77: V17_NATIVE_COMPONENTS - {"iori-admin"},
    78: V17_NATIVE_COMPONENTS - {"iori-admin"},
    79: V17_NATIVE_COMPONENTS - {"iori-admin"},
    80: V17_NATIVE_COMPONENTS - {"iori-admin"},
    81: V17_NATIVE_COMPONENTS - {"iori-admin"},
    82: V17_NATIVE_COMPONENTS - {"iori-admin"},
    83: V17_NATIVE_COMPONENTS - {"iori-admin"},
    84: V17_NATIVE_COMPONENTS - {"iori-admin"},
    85: V17_NATIVE_COMPONENTS - {"iori-admin"},
    86: V17_NATIVE_COMPONENTS - {"iori-admin"},
    87: V17_NATIVE_COMPONENTS - {"iori-admin"},
    88: V17_NATIVE_COMPONENTS - {"iori-admin"},
}
RUN_AS = 65532
PORTAL_MOUNT = "/var/run/iori/portal"
API_MOUNT = "/var/run/iori/api"
API_SERVICE_PORTS = (("public", 8443, 443), ("private", 9443, 9443))
API_PROJECTION_PORT = ("projection", 11443, 11443)
PLACEMENT_OWNER_MOUNT = "/var/run/iori/placement-owner"
RETIRED_ROUTE_OWNER_MOUNT = "/var/run/iori/retired-route-owner"
ROUTE_EFFECT_OWNER_MOUNT = "/var/run/iori/route-effect-owner"
POSTGRES_OWNER_PORT = 8443
POSTGRES_OWNER_MATERIAL = (
    "tls.crt", "tls.key", "ca.crt", "postgres-dsn", "postgres-ca.crt",
    "wal-ca.crt", "wal-client.crt", "wal-client.key",
)
MIGRATION_MOUNT = "/var/run/iori/migrate"
MIGRATION_SECRET = "iori-migrate-material"
REGISTRY_OWNER_MOUNT = "/var/run/iori/registry-owner"
WAL_OWNER_MOUNT = "/var/run/iori/wal-owner"
KANAME_HISTORY_OWNER_MOUNT = "/var/run/iori/kaname-history-owner"
CONTROLLER_MOUNT = "/var/run/iori/controller"
CONTROLLER_STATE = "/var/lib/iori-controller"
KANAME_HISTORY_OWNER_MATERIAL = (
    "config.json", "tls.crt", "tls.key", "kaname-client-ca.pem",
    "etcd-ca.pem", "etcd-reader.crt", "etcd-reader.key", "signing.key",
)
VAULT_ROLE_OWNER_MOUNT = "/var/run/iori/vault-role-owner"
VAULT_ROUTE_MOUNT = "/var/run/iori/vault-route"
VAULT_PROJECTION_PROOF_MOUNT = "/run/iori/vault-projection-proof"
VAULT_PROJECTION_RECONCILE_MOUNT = "/run/iori/vault-projection-reconcile"
VAULT_WORKLOAD_ROUTE_MOUNT = "/var/run/iori/vault-workload-route"
WORKLOAD_DELIVERY_MOUNT = "/var/run/iori/workload-delivery-owner"
POD_AUDIT_MOUNT = "/var/run/iori/pod-audit"
WORKLOAD_READBACK_MOUNT = "/var/run/iori/workload-readback"
WORKLOAD_PLAN_OWNER_MOUNT = "/var/run/iori/workload-plan-owner"
WORKLOAD_PROFILE_OWNER_MOUNT = "/var/run/iori/workload-profile-owner"
WORKLOAD_PROFILE_OWNER_MATERIAL = (
    "config.json", "tls.crt", "tls.key", "guard-ca.crt", "coordinator-ca.crt",
    "coordinator-client.crt", "coordinator-client.key", "kubernetes-ca.crt", "receipt.seed",
)
WORKLOAD_PROFILE_API_MATERIAL = (
    *(key for key in WORKLOAD_PROFILE_OWNER_MATERIAL if key != "kubernetes-ca.crt"),
    "material-authority-ca.crt", "material-authority-client.crt", "material-authority-client.key",
)
WORKLOAD_EFFECT_OWNER_MOUNT = "/var/run/iori/workload-effect-owner"
JOB_EFFECT_OWNER_MOUNT = "/var/run/iori/job-effect-owner"
EFFECT_OWNER_TOKEN = "kubernetes-token"
EFFECT_OWNER_PORTS = (("reader", 8443, 8443), ("controller", 9443, 9443))
LAUNCH_ADMISSION_MOUNT = "/var/run/iori/launch-admission"
LAUNCH_ADMISSION_TLS_MOUNT = "/var/run/iori/launch-admission-tls"
KUBERNETES_READBACK_MOUNT = "/var/run/iori/kubernetes"
KUBERNETES_IDENTITY_MOUNT = "/var/run/iori/kubernetes-identity"


def checked_name(value, pattern, maximum, description):
    if len(value) > maximum or not re.fullmatch(pattern, value):
        raise argparse.ArgumentTypeError(f"expected {description}")
    return value


def namespace_name(value):
    return checked_name(value, DNS_LABEL, 63, "a DNS label for the namespace")


def secret_name(value):
    return checked_name(value, DNS_SUBDOMAIN, 253, "a DNS subdomain for the Secret name")


def token_audience(value):
    return checked_name(value, r"[\x21-\x7e]+", 1024, "a nonempty token audience without whitespace")


def service_name(value, maximum=63):
    return checked_name(value, rf"(?=[a-z]){DNS_LABEL}", maximum, "a DNS label beginning with a letter")


def attempt_name(value):
    return checked_name(value, DNS_LABEL, 12, "a DNS label of up to 12 characters for the attempt")


def replica_count(value):
    count = int(value)
    if not 1 <= count <= 2**31 - 1:
        raise argparse.ArgumentTypeError("expected a positive Kubernetes replica count")
    return count


def network_peer(value):
    namespace, colon, selector = value.partition(":")
    key, equals, label_value = selector.partition("=")
    if not colon or not equals:
        raise argparse.ArgumentTypeError("expected NAMESPACE:LABEL=VALUE")
    namespace_name(namespace)
    prefix, slash, name = key.rpartition("/")
    if slash:
        checked_name(prefix, DNS_SUBDOMAIN, 253, "a DNS subdomain for the label prefix")
    checked_name(name, LABEL_NAME, 63, "a Kubernetes label name")
    checked_name(label_value, LABEL_NAME, 63, "a nonempty Kubernetes label value")
    return {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}},
        "podSelector": {"matchLabels": {key: label_value}},
    }


def api_server_cidr(value):
    error = argparse.ArgumentTypeError("expected one API server address in /32 or /128 CIDR notation")
    try:
        network = ipaddress.ip_network(value)
    except ValueError:
        raise error from None
    if (value.rpartition("/")[2] != str(network.max_prefixlen) or network.prefixlen != network.max_prefixlen
            or network.network_address.is_unspecified or network.network_address.is_multicast or "%" in value):
        raise error
    return str(network)


def tcp_egress_endpoint(value):
    destination, separator, port = value.rpartition(":")
    error = argparse.ArgumentTypeError("expected NAMESPACE:LABEL=VALUE:PORT or a single IP address and TCP port")
    if not separator or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise error
    if "=" in destination:
        peer = network_peer(destination)
    else:
        if destination.startswith("[") and destination.endswith("]"):
            destination = destination[1:-1]
        try:
            address = ipaddress.ip_address(destination)
        except ValueError:
            raise error from None
        if address.is_unspecified or address.is_multicast or "%" in destination:
            raise error
        peer = {"ipBlock": {"cidr": f"{address}/{address.max_prefixlen}"}}
    return {"to": [peer], "ports": [{"protocol": "TCP", "port": int(port)}]}


def image_repository(value):
    registry, slash, path = value.partition("/")
    error = argparse.ArgumentTypeError("expected a registry and repository path without a tag or digest")
    if not slash or len(value) > 255 or not re.fullmatch(rf"{REPOSITORY_PATH}(?:/{REPOSITORY_PATH})*", path):
        raise error

    if registry.startswith("["):
        match = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::([0-9]+))?", registry)
        if match is None:
            raise error
        host, port = match.groups()
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise error from None
    else:
        match = re.fullmatch(rf"({DNS_SUBDOMAIN})(?::([0-9]+))?", registry)
        if match is None:
            raise error
        host, port = match.groups()
        if host != "localhost" and "." not in host and port is None:
            raise error
    if port is not None and not 1 <= int(port) <= 65535:
        raise error
    return value


def release_image(path, component, minimum_version=1):
    def unique_object(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON member")
        return result

    release = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    version = release["version"]
    if (type(version) is not int or version not in RENDERABLE_IMAGES
            or release["artifact"] != "iori-release-components" or release["platform"] != PLATFORM):
        raise ValueError("unsupported component release metadata")
    images = RENDERABLE_IMAGES[version]
    components = release["components"]
    executables = NATIVE_COMPONENTS.get(version, {"iori"})
    expected = executables | images
    if version >= 8:
        expected.add("iori-launch-init")
    if not isinstance(components, dict) or set(components) != expected:
        raise ValueError("unexpected release components")
    if component in ADAPTER_COMPONENTS and version >= 30:
        component = ADAPTER
    if component == KANAME_HISTORY_OWNER and version >= 31:
        component = WAL_OWNER
    if component == LAUNCH_ADMISSION and version >= 32:
        component = CONTROLLER
    if component == KUBERNETES_READBACK and version >= 30:
        component = ADAPTER
    if component not in images:
        raise ValueError(f"{component} is absent from component release metadata version {version}")
    if version < minimum_version:
        raise ValueError(f"service requires component release metadata version {minimum_version} or later")

    revision = release["sourceRevision"]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a complete lowercase Git commit ID")

    digest = components[component]["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError(f"invalid image digest for {component}")
    return revision, digest, version


def container_spec(name, image, command_args, *, volume_name, mount):
    return {
        "name": name,
        "image": image,
        "imagePullPolicy": "IfNotPresent",
        "args": command_args,
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": "50m", "memory": "32Mi"},
            "limits": {"cpu": "500m", "memory": "128Mi"},
        },
        "volumeMounts": [{"name": volume_name, "mountPath": mount, "readOnly": True}],
    }


def pod_spec(args, component, digest, mount, command_args):
    if args.image_mode is not None:
        command_args = [args.image_mode, *command_args]
    secret = {"secretName": args.secret, "defaultMode": 0o440}
    pod = {
        "automountServiceAccountToken": False,
        "nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": RUN_AS,
            "runAsGroup": RUN_AS,
            "fsGroup": RUN_AS,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [container_spec(component, f"{args.image_repository}@{digest}", command_args,
                                      volume_name="material", mount=mount)],
        "volumes": [{"name": "material", "secret": secret}],
    }
    if args.pull_secret:
        pod["imagePullSecrets"] = [{"name": args.pull_secret}]
    return pod


def https_service(args, revision, digest, *, ports=(("https", 8443, 443),), replicas=1, rolling_update=False,
                  config_option="--config", role=None):
    labels = {"app.kubernetes.io/name": args.component, "app.kubernetes.io/instance": args.name}
    if role is not None:
        labels["app.kubernetes.io/component"] = role
    metadata = {"name": args.name, "namespace": args.namespace, "labels": labels}
    # The configuration can refer to additional files within the Secret.
    pod = pod_spec(
        args, args.component, digest, args.mount, [config_option, f"{args.mount}/{args.config_file}"],
    )
    if args.image_mode is not None:
        pod["serviceAccountName"] = args.name
    primary_port = ports[0][0]
    pod["containers"][0].update({
        "ports": [{"name": name, "containerPort": container_port, "protocol": "TCP"} for name, container_port, _ in ports],
        "readinessProbe": {"tcpSocket": {"port": primary_port}, "periodSeconds": 5},
        "livenessProbe": {"tcpSocket": {"port": primary_port}, "periodSeconds": 10},
    })
    strategy = {"type": "Recreate"}
    if rolling_update:
        strategy = {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1}}
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": metadata,
        "spec": {
            "replicas": replicas,
            "strategy": strategy,
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": {**labels, "app.kubernetes.io/version": revision}},
                "spec": pod,
            },
        },
    }
    services = [{
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": metadata if name == primary_port else {**metadata, "name": f"{args.name}-{name}"},
        "spec": {
            "type": args.service_type,
            "selector": labels,
            "ports": [{"name": name, "port": service_port, "targetPort": name, "protocol": "TCP"}],
        },
    } for name, _, service_port in ports]
    resources = [deployment, *services]
    if args.image_mode is not None:
        resources.append({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": metadata,
            "automountServiceAccountToken": False,
        })
    return {"apiVersion": "v1", "kind": "List", "items": resources}


def workload_service(args, revision, digest):
    return https_service(args, revision, digest, ports=(("reader", 8443, 8443), ("publisher", 9443, 9443)))


def workload_profile_owner(args, revision, digest):
    resources = https_service(args, revision, digest, ports=(("reader", 8443, 8443),))
    deployment = resources["items"][0]
    pod = deployment["spec"]["template"]["spec"]
    keys = WORKLOAD_PROFILE_API_MATERIAL if args.release_version >= 78 else WORKLOAD_PROFILE_OWNER_MATERIAL
    sources = [{"secret": {"name": args.secret, "items": [{"key": key, "path": key} for key in keys]}}]
    if args.release_version < 78:
        sources.append({"serviceAccountToken": {
            "audience": args.kubernetes_token_audience, "expirationSeconds": 600, "path": "kubernetes-token",
        }})
    pod.update({
        "enableServiceLinks": False,
        "serviceAccountName": args.service_account,
        "volumes": [{"name": "material", "projected": {"defaultMode": 0o440, "sources": sources}}],
    })
    policy = private_ingress_policy(deployment["metadata"], deployment["spec"]["selector"]["matchLabels"], args.peer)
    resources["items"].insert(0, policy)
    return resources


def private_ingress_policy(metadata, labels, peers=()):
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": metadata,
        "spec": {
            "podSelector": {"matchLabels": labels},
            "policyTypes": ["Ingress"],
            "ingress": [{"ports": [{"port": 8443, "protocol": "TCP"}], "from": peers}] if peers else [],
        },
    }


def private_mtls_service(args, revision, digest, *, config_option="--config", secret_keys=()):
    resources = https_service(args, revision, digest, config_option=config_option)
    deployment = resources["items"][0]
    pod = deployment["spec"]["template"]["spec"]
    secret = {"name": args.secret}
    if secret_keys:
        secret["items"] = [{"key": key, "path": key} for key in secret_keys]
    pod.update({
        "enableServiceLinks": False,
        "volumes": [{"name": "material", "projected": {
            "defaultMode": 0o440, "sources": [{"secret": secret}],
        }}],
    })
    policy = private_ingress_policy(deployment["metadata"], deployment["spec"]["selector"]["matchLabels"], args.peer)
    resources["items"].insert(0, policy)
    return resources


def kaname_history_owner(args, revision, digest):
    return private_mtls_service(args, revision, digest, secret_keys=KANAME_HISTORY_OWNER_MATERIAL)


def kubernetes_readback(args, revision, digest):
    resources = private_mtls_service(args, revision, digest)
    deployment = next(item for item in resources["items"] if item["kind"] == "Deployment")
    pod = deployment["spec"]["template"]["spec"]
    project_kubernetes_read_token(pod, args.kubernetes_token_audience)
    resources["items"].extend(workload_read_rbac(args))
    return resources


def project_kubernetes_read_token(pod, audience, *, include_root_ca=False):
    sources = [{"serviceAccountToken": {
        "audience": audience, "expirationSeconds": 600, "path": "token",
    }}]
    if include_root_ca:
        sources.append({"configMap": {
            "name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}],
        }})
    pod["volumes"].append({"name": "kubernetes-identity", "projected": {
        "defaultMode": 0o440, "sources": sources,
    }})
    pod["containers"][0]["volumeMounts"].append({
        "name": "kubernetes-identity", "mountPath": KUBERNETES_IDENTITY_MOUNT, "readOnly": True,
    })


def workload_read_rbac(args, *, role_suffix="iori-readback", nodes=(), watch_pods=False):
    resources = []
    api_version = "rbac.authorization.k8s.io/v1"
    subject = {"kind": "ServiceAccount", "name": args.name, "namespace": args.namespace}
    # The delimiter cannot appear in either name, so different installations cannot share a binding.
    role_name = f"{args.name}.{args.namespace}.{role_suffix}"
    cluster_rules = [
        {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"],
         "resourceNames": [args.workload_namespace]},
    ]
    if nodes:
        cluster_rules.append({"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"],
                              "resourceNames": sorted(set(nodes))})
    namespace_rules = [
        {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["get"],
         "resourceNames": [args.workload_service_account]},
        {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get"],
         "resourceNames": [args.workload_deployment]},
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"] if watch_pods else ["list"]},
        {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["list"]},
    ]
    for scope, role, binding, rules in (
        ({}, "ClusterRole", "ClusterRoleBinding", cluster_rules),
        ({"namespace": args.workload_namespace}, "Role", "RoleBinding", namespace_rules),
    ):
        metadata = {"name": role_name, **scope}
        resources.extend([
            {"apiVersion": api_version, "kind": role, "metadata": metadata, "rules": rules},
            {"apiVersion": api_version, "kind": binding, "metadata": metadata, "subjects": [subject],
             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role, "name": role_name}},
        ])
    return resources


def ordinary_workload_sampler(args, revision, digest):
    resources = private_mtls_service(args, revision, digest, config_option="--native-sampler-config")
    policy, deployment, _ = resources["items"]
    pod = deployment["spec"]["template"]["spec"]
    pod["serviceAccountName"] = args.name
    pod["containers"][0]["args"].append("--native-sampler-serve")
    project_kubernetes_read_token(pod, args.kubernetes_token_audience)

    policy["spec"]["policyTypes"].append("Egress")
    policy["spec"]["egress"] = args.egress_endpoint
    if args.dns_peer:
        policy["spec"]["egress"].append({
            "to": args.dns_peer,
            "ports": [{"protocol": protocol, "port": 53} for protocol in ("UDP", "TCP")],
        })
    resources["items"].append({
        "apiVersion": "v1", "kind": "ServiceAccount", "metadata": deployment["metadata"],
        "automountServiceAccountToken": False,
    })
    resources["items"].extend(workload_read_rbac(
        args, role_suffix="iori-ordinary-sampler", nodes=args.workload_node, watch_pods=args.watch_pods,
    ))
    return resources


def assignment_controller(args, revision, digest):
    labels = {
        "app": args.component,
        "app.kubernetes.io/name": args.component,
        "app.kubernetes.io/instance": args.name,
    }
    pod = pod_spec(args, args.component, digest, CONTROLLER_MOUNT, ["--config", f"{CONTROLLER_MOUNT}/config.json"])
    pod["enableServiceLinks"] = False
    # Use fsGroup for the Secret while preserving the private journal directory on the prepared PVC.
    pod["securityContext"]["fsGroupChangePolicy"] = "OnRootMismatch"
    pod["volumes"].append({"name": "state", "persistentVolumeClaim": {"claimName": args.state_claim}})
    pod["containers"][0]["volumeMounts"].append({
        "name": "state", "mountPath": CONTROLLER_STATE, "subPath": "journal",
    })
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": args.name, "namespace": args.namespace, "labels": labels},
        "spec": {
            "replicas": 1,
            "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": {**labels, "app.kubernetes.io/version": revision}},
                "spec": pod,
            },
        },
    }


def vault_projection_proof(args, revision, digest):
    resources = https_service(args, revision, digest, role=args.operation)
    deployment = resources["items"][0]
    pod = deployment["spec"]["template"]["spec"]
    pod["enableServiceLinks"] = False
    pod["containers"][0]["args"][:0] = ["--mode", "proof"]
    policy = private_ingress_policy(deployment["metadata"], deployment["spec"]["selector"]["matchLabels"], args.peer)
    resources["items"].insert(0, policy)
    return resources


def vault_projection_reconcile(args, revision, digest):
    name = f"{args.name}-{args.attempt}"
    labels = {
        "app.kubernetes.io/name": args.component,
        "app.kubernetes.io/instance": name,
        "app.kubernetes.io/component": args.operation,
    }
    metadata = {"name": name, "namespace": args.namespace, "labels": labels}
    pod = pod_spec(
        args, args.component, digest, args.mount, ["--mode", "reconcile", "--config", f"{args.mount}/{args.config_file}"],
    )
    pod.update({"enableServiceLinks": False, "restartPolicy": "Never"})
    job = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": metadata,
        "spec": {
            "parallelism": 1,
            "completions": 1,
            "backoffLimit": 0,
            "podReplacementPolicy": "Failed",
            "template": {
                "metadata": {"labels": {**labels, "app.kubernetes.io/version": revision}},
                "spec": pod,
            },
        },
    }
    return {"apiVersion": "v1", "kind": "List", "items": [private_ingress_policy(metadata, labels), job]}


def protected_workload_service(args, revision, digest):
    resources = private_mtls_service(args, revision, digest, config_option=args.config_option)
    pod = resources["items"][1]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    if args.release_version < 78:
        pod["volumes"].append({"name": "pod-audit", "persistentVolumeClaim": {"claimName": args.audit_claim, "readOnly": True}})
        container["volumeMounts"].append({"name": "pod-audit", "mountPath": POD_AUDIT_MOUNT, "readOnly": True})
    container["resources"] = {
        "requests": {"cpu": "100m", "memory": "64Mi"},
        "limits": {"cpu": "1", "memory": "512Mi"},
    }
    return resources


def topology_spread(selector, topology_key, minimum_domains):
    return {
        "maxSkew": 1,
        "minDomains": minimum_domains,
        "topologyKey": topology_key,
        "whenUnsatisfiable": "DoNotSchedule",
        "nodeTaintsPolicy": "Honor",
        "labelSelector": selector,
        # Keep replicas of the incoming ReplicaSet spread during a rolling update.
        "matchLabelKeys": ["pod-template-hash"],
    }


def api_service(args, revision, digest):
    ports = API_SERVICE_PORTS
    if args.projection_authority_peer:
        ports += (API_PROJECTION_PORT,)
    resources = https_service(args, revision, digest, ports=ports,
                              replicas=args.replicas, rolling_update=True)
    deployment = resources["items"][0]
    pod = deployment["spec"]["template"]["spec"]
    pod.update({
        "enableServiceLinks": False,
        "terminationGracePeriodSeconds": 30,
        "volumes": [{"name": "material", "projected": {
            "defaultMode": 0o440, "sources": [{"secret": {"name": args.secret}}],
        }}],
    })
    container = pod["containers"][0]
    migration_volume = "migration-material"
    pod["volumes"].append({"name": migration_volume, "secret": {
        "secretName": args.migration_secret,
        "defaultMode": 0o440,
        "items": [{"key": key, "path": key} for key in ("dsn", "ca.crt")],
    }})
    pod["initContainers"] = [container_spec(
        "iori-migrate", container["image"],
        ["migrate", "--dsn-file", f"{MIGRATION_MOUNT}/dsn", "--ca-file", f"{MIGRATION_MOUNT}/ca.crt"],
        volume_name=migration_volume, mount=MIGRATION_MOUNT,
    )]
    container["args"].append("--kubernetes")
    if args.profile == "production-ha":
        capacity = {"cpu": "4", "memory": "4Gi"}
        container["resources"] = {"requests": capacity, "limits": capacity}
        selector = deployment["spec"]["selector"]
        pod["topologySpreadConstraints"] = [topology_spread(selector, "topology.kubernetes.io/zone", 3)]
        resources["items"].append({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": deployment["metadata"],
            "spec": {"maxUnavailable": 1, "selector": selector},
        })
    else:
        container["resources"] = {
            "requests": {"cpu": "100m", "memory": "128Mi"},
            "limits": {"cpu": "1", "memory": "512Mi"},
        }
    container["ports"].append({"name": "ops", "containerPort": 8081, "protocol": "TCP"})
    if args.with_maintenance:
        container["ports"].append({"name": "maintenance", "containerPort": 10443, "protocol": "TCP"})
    for name, path, period, failures in (
        ("startupProbe", "/livez", 5, 24),
        ("livenessProbe", "/livez", 10, 3),
        ("readinessProbe", "/readyz", 5, 2),
    ):
        container[name] = {
            "httpGet": {"port": "ops", "path": path, "scheme": "HTTP"},
            "periodSeconds": period, "timeoutSeconds": 2, "failureThreshold": failures,
        }

    peers_by_lane = {"public": args.public_peer, "private": args.private_peer,
                     "projection": args.projection_authority_peer}
    # При первой установке политика должна появиться до Deployment.
    resources["items"].insert(0, {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": deployment["metadata"],
        "spec": {
            "podSelector": deployment["spec"]["selector"],
            "policyTypes": ["Ingress"],
            "ingress": [{"ports": [{"port": port, "protocol": "TCP"}], "from": peers_by_lane[lane]}
                        for lane, port, _ in ports if peers_by_lane[lane]],
        },
    })
    return resources


def postgres_owner(args, revision, digest, material, optional_material=()):
    resources = https_service(args, revision, digest, ports=(("https", POSTGRES_OWNER_PORT, 443),))
    deployment = resources["items"][0]
    pod = deployment["spec"]["template"]["spec"]
    pod["enableServiceLinks"] = False
    pod["containers"][0]["args"].append("--kubernetes")
    sources = [{"secret": {
        "name": args.secret,
        "items": [{"key": key, "path": key} for key in material],
    }}]
    if optional_material:
        sources.append({"secret": {
            "name": args.secret, "optional": True,
            "items": [{"key": key, "path": key} for key in optional_material],
        }})
    pod["volumes"] = [{
        "name": "material", "projected": {"defaultMode": 0o440, "sources": sources},
    }]
    ingress = [{"ports": [{"port": POSTGRES_OWNER_PORT, "protocol": "TCP"}], "from": args.peer}] if args.peer else []
    resources["items"].insert(0, {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": deployment["metadata"],
        "spec": {
            "podSelector": deployment["spec"]["selector"],
            "policyTypes": ["Ingress", "Egress"],
            "ingress": ingress,
            "egress": [],
        },
    })
    return resources


def placement_owner(args, revision, digest):
    return postgres_owner(args, revision, digest, ("config.json", "policy.json", *POSTGRES_OWNER_MATERIAL))


def retired_route_owner(args, revision, digest):
    return postgres_owner(args, revision, digest, ("config.json", *POSTGRES_OWNER_MATERIAL),
                          optional_material=("capture-postgres-dsn", "probe-ca.crt"))


def route_effect_owner(args, revision, digest):
    return postgres_owner(args, revision, digest, (
        "config.json", *POSTGRES_OWNER_MATERIAL, "iori-target-ca.crt", "iori-target-client.crt",
        "iori-target-client.key", "controller-bearer", "fence-signing-seed",
    ), optional_material=(
        "pool-placement-ca.crt", "pool-placement-client.crt", "pool-placement-client.key",
        "pool-workload-ca.crt", "pool-workload-client.crt", "pool-workload-client.key",
    ))


def effect_owner_services(args, revision, digest, ports, *, config_option="--config"):
    resources = https_service(args, revision, digest, ports=ports, config_option=config_option)
    pod = resources["items"][0]["spec"]["template"]["spec"]
    sources = [{"secret": {"name": args.secret}}]
    pod["volumes"] = [{"name": "material", "projected": {"defaultMode": 0o440, "sources": sources}}]
    if args.kubernetes_token_audience:
        pod["serviceAccountName"] = args.service_account
        sources.append({"serviceAccountToken": {
            "audience": args.kubernetes_token_audience,
            "expirationSeconds": 600,
            "path": EFFECT_OWNER_TOKEN,
        }})
    return resources


def workload_effect_owner(args, revision, digest):
    return effect_owner_services(args, revision, digest, EFFECT_OWNER_PORTS)


def routed_workload_sampler(args, revision, digest):
    resources = effect_owner_services(args, revision, digest, (("https", 8443, 443),),
                                      config_option="--sampler-config")
    deployment = resources["items"][0]
    resources["items"].insert(0, {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": deployment["metadata"],
        "spec": {
            "podSelector": deployment["spec"]["selector"],
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"ports": [{"port": 8443, "protocol": "TCP"}], "from": args.peer}],
            "egress": [],
        },
    })
    return resources


def job_effect_owner(args, revision, digest):
    ports = EFFECT_OWNER_PORTS
    if args.with_webhook:
        ports = (*ports, ("webhook", 10443, 443))
    return effect_owner_services(args, revision, digest, ports)


def launch_admission(args, revision, digest):
    resources = https_service(args, revision, digest, replicas=2, rolling_update=True)
    deployment = resources["items"][0]
    pod = deployment["spec"]["template"]["spec"]
    if args.image_mode == "admission":
        pod["enableServiceLinks"] = False
    if args.release_version < 59:
        return resources

    certificate_name = args.certificate_name
    pod["volumes"].append({"name": "server-tls", "secret": {
        "secretName": certificate_name, "defaultMode": 0o440,
        "items": [{"key": key, "path": key} for key in ("tls.crt", "tls.key")],
    }})
    pod["containers"][0]["volumeMounts"].append(
        {"name": "server-tls", "mountPath": LAUNCH_ADMISSION_TLS_MOUNT, "readOnly": True},
    )
    certificate = {
        "apiVersion": "cert-manager.io/v1",
        "kind": "Certificate",
        "metadata": {"namespace": args.namespace, "name": certificate_name},
        "spec": {
            "secretName": certificate_name,
            "dnsNames": [f"{args.name}.{args.namespace}.svc"],
            "issuerRef": {"group": "cert-manager.io", "kind": args.issuer_kind, "name": args.issuer},
            "usages": ["server auth"],
            "privateKey": {"rotationPolicy": "Always"},
        },
    }
    labels = deployment["spec"]["selector"]["matchLabels"]
    peers = [{"ipBlock": {"cidr": cidr}} for cidr in dict.fromkeys(args.api_server_cidr)]
    resources["items"][:0] = [private_ingress_policy(deployment["metadata"], labels, peers), certificate]
    resources["items"].extend(launch_admission_webhooks(args, certificate_name))
    return resources


def launch_admission_webhooks(args, certificate_name):
    profile = (
        "{obj} != null && has({obj}.spec.initContainers) && "
        "{obj}.spec.initContainers.exists(c, c.name == 'iori-launch-init') && "
        "((has({obj}.spec.volumes) && {obj}.spec.volumes.exists(v, v.name == 'vault-auth')) || "
        "(has({obj}.metadata.annotations) && 'vault.hashicorp.com/agent-inject' in {obj}.metadata.annotations) || "
        "(has({obj}.metadata.annotations) && 'iori.pro-robotech.io/vault-delivery' in {obj}.metadata.annotations) || "
        "{obj}.spec.containers.exists(c, c.name == 'app' && has(c.args) && size(c.args) > 0 && c.args[0] == '--value-file'))"
    )
    object_name = "iori-launcher" if args.name == LAUNCH_ADMISSION else args.name
    namespaces = args.admission_config["namespaces"]
    for mode, kind, operations, resources in (
        ("mutate", "MutatingWebhookConfiguration", ["CREATE"], ["pods"]),
        ("validate", "ValidatingWebhookConfiguration", ["CREATE", "UPDATE"], ["pods", "pods/ephemeralcontainers"]),
    ):
        mutating = mode == "mutate"
        webhook = {
            "name": f"{mode}.launcher.iori.example",
            "admissionReviewVersions": ["v1"],
            "sideEffects": "NoneOnDryRun" if not mutating and args.admission_config.get("jobPodRegistrations") else "None",
            "failurePolicy": "Fail",
            "matchPolicy": "Exact",
            "timeoutSeconds": 3,
            "clientConfig": {"service": {
                "name": args.name, "namespace": args.namespace, "path": f"/{mode}", "port": 443,
            }},
            "namespaceSelector": {"matchExpressions": [
                {"key": "kubernetes.io/metadata.name", "operator": "In", "values": namespaces},
            ]},
            "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": operations,
                       "resources": resources, "scope": "Namespaced"}],
        }
        if args.release_version < 78 and args.admission_config.get("vaultAgentImage"):
            match = profile.format(obj="object")
            if not mutating:
                match = f"({match}) || ({profile.format(obj='oldObject')})"
            webhook["matchConditions"] = [{"name": "launcher-with-vault", "expression": match}]
        if mutating:
            webhook["reinvocationPolicy"] = "IfNeeded"
        yield {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": f"{object_name}-{mode}", "annotations": {
                "cert-manager.io/inject-ca-from": f"{args.namespace}/{certificate_name}",
            }},
            "webhooks": [webhook],
        }


def read_launch_admission_config(path, operator_namespace, release_version):
    config = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(config, dict) or type(config.get("version")) is not int
            or config["version"] != 1 or "callerUri" in config):
        raise ValueError("expected a version 1 launcher admission profile for server TLS")
    listen = config.get("listen")
    if (not isinstance(listen, dict) or "clientCAFile" in listen
            or listen.get("certificateFile") != f"{LAUNCH_ADMISSION_TLS_MOUNT}/tls.crt"
            or listen.get("keyFile") != f"{LAUNCH_ADMISSION_TLS_MOUNT}/tls.key"
            or not isinstance(listen.get("address"), str) or not listen["address"].endswith(":8443")):
        raise ValueError("launcher admission profile must use the server TLS mount and listen on port 8443")
    namespaces = config.get("namespaces")
    if (not isinstance(namespaces, list) or not namespaces
            or any(not isinstance(name, str) or not re.fullmatch(DNS_LABEL, name) for name in namespaces)
            or operator_namespace in namespaces or len(set(namespaces)) != len(namespaces)):
        raise ValueError("launcher admission profile requires unique managed namespaces distinct from --namespace")
    agent_image = config.get("vaultAgentImage", "")
    if not isinstance(agent_image, str):
        raise ValueError("launcher admission profile expects a string vaultAgentImage")
    if release_version >= 78:
        if agent_image:
            raise ValueError("vaultAgentImage is retired from Iori launcher admission in v78")
        approvals = config.get("directApprovals")
        if not isinstance(approvals, list) or not approvals:
            raise ValueError("Iori launcher admission in v78 requires nonempty directApprovals")
        for approval in approvals:
            if not isinstance(approval, dict) or approval.get("namespace") not in namespaces:
                raise ValueError("each direct approval must name an installed launcher namespace")
            audiences = [approval.get(key) for key in ("subjectTokenAudience", "federationTokenAudience", "vaultAudience")]
            if (not all(isinstance(value, str) and value and len(value.encode("utf-8")) <= 1024
                        and not any(ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value)
                        for value in audiences) or len(set(audiences)) != 3):
                raise ValueError("each direct approval requires distinct subject, federation and Vault audiences")
    registrations = config.get("jobPodRegistrations")
    if registrations is not None and (not isinstance(registrations, list) or not registrations or agent_image):
        raise ValueError("Job Pod registration requires a nonempty owner map in a direct-only profile")
    return config


def wal_owner(args, revision, digest):
    resources = https_service(args, revision, digest, replicas=args.replicas, rolling_update=True)
    deployment = resources["items"][0]
    spec = deployment["spec"]
    if args.kubernetes_token_audience:
        pod = spec["template"]["spec"]
        pod["serviceAccountName"] = args.name
        project_kubernetes_read_token(pod, args.kubernetes_token_audience, include_root_ca=True)
    if args.replicas > 1:
        spec["template"]["spec"]["topologySpreadConstraints"] = [
            topology_spread(spec["selector"], "kubernetes.io/hostname", 2),
        ]
    resources["items"].append({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": deployment["metadata"],
        "spec": {"minAvailable": 1 if args.replicas > 1 else 0, "selector": spec["selector"]},
    })
    return resources


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="operation", required=True)
    api_parser = subparsers.add_parser("api", help="render the API Deployment, isolated ClusterIP Services and ingress policy")
    api_parser.add_argument("--name", type=lambda value: service_name(value, 63 - len("-private")), default=API,
                            help="public Service and Deployment name, up to 55 characters")
    api_parser.add_argument("--profile", choices=("default", "production-ha"), default="default",
                            help="API placement and capacity profile")
    api_parser.add_argument("--replicas", type=replica_count,
                            help="number of replicas (default: 2, or 3 for production-ha)")
    for lane in ("public", "private"):
        api_parser.add_argument(f"--{lane}-peer", type=network_peer, action="append", default=[],
                                metavar="NAMESPACE:LABEL=VALUE", help=f"allow a pod selector to reach the {lane} listener")
    api_parser.add_argument("--projection-authority-peer", type=network_peer, action="append", default=[],
                            metavar="NAMESPACE:LABEL=VALUE",
                            help="expose the configured Vault projection authority only to the selected pods")
    api_parser.add_argument("--with-maintenance", action="store_true",
                            help="declare the configured loopback maintenance port for pod port-forwarding")
    api_parser.add_argument("--secret", type=secret_name, required=True,
                            help="operator-created versioned Secret containing config.json and referenced files")
    api_parser.add_argument("--migration-secret", type=secret_name, default=MIGRATION_SECRET,
                            help="separate Secret containing the administrative DSN and PostgreSQL CA (default: %(default)s)")
    api_parser.set_defaults(service_type="ClusterIP", mount=API_MOUNT, config_file="config.json",
                            minimum_release_version=29)
    placement_parser = subparsers.add_parser(
        "placement-owner", help="render the private placement policy Deployment, Service and NetworkPolicy",
    )
    retired_route_parser = subparsers.add_parser(
        "retired-route-owner", help="render the private retired route evidence Deployment, Service and NetworkPolicy",
    )
    retired_route_parser.add_argument("--name", type=service_name, default=RETIRED_ROUTE_OWNER)
    route_effect_parser = subparsers.add_parser(
        "route-effect-owner", help="render the private route fence control Deployment, Service and NetworkPolicy",
    )
    route_effect_parser.add_argument("--name", type=service_name, default=ROUTE_EFFECT_OWNER)
    for owner_parser, name, mount in (
        (placement_parser, PLACEMENT_OWNER, PLACEMENT_OWNER_MOUNT),
        (retired_route_parser, RETIRED_ROUTE_OWNER, RETIRED_ROUTE_OWNER_MOUNT),
        (route_effect_parser, ROUTE_EFFECT_OWNER, ROUTE_EFFECT_OWNER_MOUNT),
    ):
        owner_parser.add_argument("--peer", type=network_peer, action="append", default=[],
                                  metavar="NAMESPACE:LABEL=VALUE", help="allow selected pods to reach the mTLS listener")
        owner_parser.add_argument("--secret", type=secret_name, required=True,
                                  help="operator-created immutable, versioned Secret with owner configuration and TLS files")
        owner_parser.set_defaults(name=name, service_type="ClusterIP", mount=mount, config_file="config.json")
    portal_parser = subparsers.add_parser("portal", help="render the portal Deployment and Service")
    portal_parser.add_argument("--name", type=service_name, default="iori-portal")
    portal_parser.add_argument("--service-type", choices=("ClusterIP", "LoadBalancer"), default="ClusterIP")
    portal_parser.set_defaults(mount=PORTAL_MOUNT, config_file="portal.json")
    registry_parser = subparsers.add_parser("registry-owner", help="render the private OCI metadata owner")
    registry_parser.add_argument("--name", type=service_name, default="iori-registry-owner")
    registry_parser.set_defaults(service_type="ClusterIP", mount=REGISTRY_OWNER_MOUNT, config_file="oci-owner.json")
    wal_parser = subparsers.add_parser("wal-owner", help="render the private WAL admission owner")
    wal_parser.add_argument("--name", type=service_name, default=WAL_OWNER)
    wal_parser.add_argument("--replicas", type=replica_count, default=2, help="number of replicas (default: 2)")
    wal_parser.add_argument("--kubernetes-token-audience", type=token_audience,
                            help="project an expiring identity token and the cluster CA for reading WALAdmission")
    wal_parser.set_defaults(service_type="ClusterIP", mount=WAL_OWNER_MOUNT, config_file="wal-owner.json")
    kaname_history_parser = subparsers.add_parser(
        "kaname-history-owner", help="render the private Kaname registration history confirmation owner",
    )
    kaname_history_parser.add_argument("--name", type=service_name, default=KANAME_HISTORY_OWNER)
    kaname_history_parser.add_argument("--secret", type=secret_name, required=True,
                                       help="operator-created versioned Secret with quorum, listener and signature material")
    kaname_history_parser.add_argument("--peer", type=network_peer, action="append", required=True,
                                       metavar="NAMESPACE:LABEL=VALUE", help="allow the exact Kaname caller pods")
    kaname_history_parser.set_defaults(service_type="ClusterIP", mount=KANAME_HISTORY_OWNER_MOUNT, config_file="config.json")
    controller_parser = subparsers.add_parser("controller", help="render the outbound-only assignment controller Deployment")
    controller_parser.add_argument("--name", type=service_name, default=CONTROLLER)
    controller_parser.add_argument("--secret", type=secret_name, required=True,
                                   help="operator-created versioned Secret with the controller configuration and trust files")
    controller_parser.add_argument(
        "--state-claim", type=lambda value: checked_name(value, DNS_SUBDOMAIN, 253, "a DNS subdomain for the claim name"),
        required=True, help="existing filesystem claim containing the prepared private journal directory",
    )
    vault_parser = subparsers.add_parser("vault-role-owner", help="render the private Vault role proof owner")
    vault_parser.add_argument("--name", type=service_name, default="iori-vault-role-owner")
    vault_parser.set_defaults(service_type="ClusterIP", mount=VAULT_ROLE_OWNER_MOUNT, config_file="vault-role-owner.json")
    vault_route_parser = subparsers.add_parser(
        "vault-route", help="render the protected Vault route Deployment, ClusterIP Service and ingress policy",
    )
    vault_route_parser.add_argument("--name", type=service_name, default=VAULT_ROUTE)
    vault_route_parser.add_argument("--peer", type=network_peer, action="append", default=[],
                                    metavar="NAMESPACE:LABEL=VALUE", help="allow selected Iori pods to reach the mTLS listener")
    vault_route_parser.add_argument("--secret", type=secret_name, required=True,
                                    help="operator-created versioned Secret containing config.json and referenced files")
    vault_route_parser.set_defaults(service_type="ClusterIP", mount=VAULT_ROUTE_MOUNT, config_file="config.json")
    projection_proof_parser = subparsers.add_parser(
        "vault-projection-proof", help="render the private Vault projection proof Deployment, Service and ingress policy",
    )
    projection_proof_parser.add_argument("--name", type=service_name, default="iori-vault-projection-proof")
    projection_proof_parser.add_argument(
        "--peer", type=network_peer, action="append", default=[], metavar="NAMESPACE:LABEL=VALUE",
        help="allow selected pods to reach the mTLS listener configured on :8443",
    )
    projection_proof_parser.set_defaults(service_type="ClusterIP")
    projection_reconcile_parser = subparsers.add_parser(
        "vault-projection-reconcile", help="render a one-shot Vault projection reconciliation Job and deny ingress policy",
    )
    projection_reconcile_parser.add_argument(
        "--name", type=lambda value: service_name(value, 50), default="iori-vault-projection-reconcile",
        help="Job name prefix up to 50 characters",
    )
    projection_reconcile_parser.add_argument(
        "--attempt", type=attempt_name, required=True, help="unique Job name suffix for this reconciliation attempt",
    )
    for projection_parser, mount, mode in (
        (projection_proof_parser, VAULT_PROJECTION_PROOF_MOUNT, "proof"),
        (projection_reconcile_parser, VAULT_PROJECTION_RECONCILE_MOUNT, "reconcile"),
    ):
        projection_parser.add_argument(
            "--secret", type=secret_name, required=True,
            help=f"dedicated immutable, versioned Secret with {mode} config.json and referenced files",
        )
        projection_parser.set_defaults(mount=mount, config_file="config.json", minimum_release_version=21)
    delivery_parser = subparsers.add_parser(
        "workload-delivery-owner", help="render the historical standalone delivery owner for versions 19 to 77",
    )
    workload_vault_parser = subparsers.add_parser(
        "vault-workload-route", help="render the private scoped workload Vault route",
    )
    for workload, name, mount, config_option in (
        (delivery_parser, WORKLOAD_DELIVERY_OWNER, WORKLOAD_DELIVERY_MOUNT, "--config"),
        (workload_vault_parser, "iori-vault-workload-route", VAULT_WORKLOAD_ROUTE_MOUNT, "--workload-config"),
    ):
        workload.add_argument("--name", type=service_name, default=name)
        workload.add_argument("--peer", type=network_peer, action="append", default=[],
                              metavar="NAMESPACE:LABEL=VALUE", help="allow selected pods to reach the private listener")
        workload.add_argument("--secret", type=secret_name, required=True,
                              help="operator-created versioned Secret containing configuration and credentials")
        workload.add_argument("--audit-claim", type=secret_name,
                              help="read-only metadata audit claim for historical versions 19 to 77 only")
        workload.set_defaults(service_type="ClusterIP", mount=mount, config_file="config.json",
                              config_option=config_option, minimum_release_version=19)
    workload_parser = subparsers.add_parser("workload-readback", help="render the private workload reader and snapshot publisher")
    workload_plans_parser = subparsers.add_parser(
        "workload-plan-owner", help="render the private workload plan reader and publisher",
    )
    for workload, component, mount in (
        (workload_parser, "iori-workload-readback", WORKLOAD_READBACK_MOUNT),
        (workload_plans_parser, WORKLOAD_PLAN_OWNER, WORKLOAD_PLAN_OWNER_MOUNT),
    ):
        workload.add_argument("--name", type=lambda value: service_name(value, 63 - len("-publisher")),
                              default=component, help="reader Service and Deployment name, up to 53 characters")
        workload.set_defaults(service_type="ClusterIP", mount=mount, config_file="config.json")
    workload_profiles_parser = subparsers.add_parser(
        "workload-profile-owner", help="render the private workload identity reader using observations published through Iori API",
    )
    workload_profiles_parser.add_argument("--name", type=service_name, default=WORKLOAD_PROFILE_OWNER)
    workload_profiles_parser.add_argument(
        "--peer", type=network_peer, action="append", required=True, metavar="NAMESPACE:LABEL=VALUE",
        help="allow the enrolled Guard to reach the Profile reader",
    )
    workload_profiles_parser.add_argument(
        "--secret", type=secret_name, required=True, help="dedicated Secret containing Profile configuration and role keys",
    )
    workload_profiles_parser.add_argument(
        "--service-account", type=secret_name, required=True,
        help="dedicated workload Profile ServiceAccount",
    )
    workload_profiles_parser.add_argument(
        "--kubernetes-token-audience", type=token_audience,
        help="audience for the historical Profile reader in versions 22 to 77",
    )
    workload_profiles_parser.set_defaults(
        service_type="ClusterIP", mount=WORKLOAD_PROFILE_OWNER_MOUNT, config_file="config.json", minimum_release_version=22,
    )
    workload_effect_parser = subparsers.add_parser(
        "workload-effect-owner", help="render the private workload fence reader and controller",
    )
    sampler_parser = subparsers.add_parser(
        "routed-workload-sampler", help="render a controller-triggered sampler for one protected Deployment",
    )
    sampler_parser.add_argument("--name", type=service_name, required=True, help="unique name for this physical slot")
    sampler_parser.add_argument("--peer", type=network_peer, action="append", required=True,
                                metavar="NAMESPACE:LABEL=VALUE", help="allow the enrolled controller to reach the sampler")
    sampler_parser.add_argument("--service-account", type=namespace_name, required=True,
                                help="dedicated ServiceAccount with preinstalled read permissions")
    sampler_parser.add_argument("--kubernetes-token-audience",
                                type=lambda value: checked_name(value, r"[\x21-\x7e]+", 1024, "a nonempty token audience without whitespace"),
                                required=True)
    sampler_parser.set_defaults(service_type="ClusterIP", mount=WORKLOAD_READBACK_MOUNT, config_file="sampler.json")
    ordinary_sampler_parser = subparsers.add_parser(
        "ordinary-workload-sampler", help="render the scoped baseline status sampler for a Deployment without a route",
    )
    ordinary_sampler_parser.add_argument("--name", type=service_name, required=True)
    ordinary_sampler_parser.add_argument("--secret", type=secret_name, required=True,
                                         help="operator-created versioned Secret with sampler.json and mTLS material")
    ordinary_sampler_parser.add_argument(
        "--workload-node", type=lambda value: checked_name(value, DNS_SUBDOMAIN, 253, "a fixed Node name"),
        action="append", required=True, help="allow GET of the named Node hosting this Deployment; repeat as needed",
    )
    ordinary_sampler_parser.add_argument("--watch-pods", action="store_true",
                                         help="allow Pod collection continuity reads on monotonic etcd")
    ordinary_sampler_parser.add_argument(
        "--egress-endpoint", type=tcp_egress_endpoint, action="append", required=True,
        metavar="NAMESPACE:LABEL=VALUE:PORT|IP:PORT", help="allow one upstream endpoint or one labeled group at one TCP port",
    )
    ordinary_sampler_parser.add_argument("--dns-peer", type=network_peer, action="append", default=[],
                                         metavar="NAMESPACE:LABEL=VALUE", help="allow DNS only to selected resolver pods")
    ordinary_sampler_parser.set_defaults(
        service_type="ClusterIP", mount=WORKLOAD_READBACK_MOUNT, config_file="sampler.json", minimum_release_version=34,
    )
    job_effect_parser = subparsers.add_parser(
        "job-effect-owner", help="render the private Job effect owner and optional namespace admission Service",
    )
    for effect_parser, component, mount in (
        (workload_effect_parser, WORKLOAD_EFFECT_OWNER, WORKLOAD_EFFECT_OWNER_MOUNT),
        (job_effect_parser, JOB_EFFECT_OWNER, JOB_EFFECT_OWNER_MOUNT),
    ):
        effect_parser.add_argument("--name", type=lambda value: service_name(value, 63 - len("-controller")),
                                   default=component, help="reader Service and Deployment name, up to 52 characters")
        effect_parser.add_argument(
            "--service-account", type=lambda value: checked_name(value, DNS_SUBDOMAIN, 253, "a ServiceAccount DNS name"),
            help="dedicated ServiceAccount with the preinstalled slot permissions",
        )
        effect_parser.add_argument(
            "--kubernetes-token-audience",
            type=lambda value: checked_name(value, r"[\x21-\x7e]+", 1024, "a nonempty token audience without whitespace"),
            help=f"audience for the optional projected token written to {mount}/{EFFECT_OWNER_TOKEN}",
        )
        effect_parser.set_defaults(service_type="ClusterIP", mount=mount, config_file="config.json")
    job_effect_parser.add_argument("--with-webhook", action="store_true",
                                   help="expose the configured shared namespace admission listener as a private Service")
    admission_parser = subparsers.add_parser("launch-admission", help="render the external private launcher admission")
    admission_parser.add_argument("--name", type=service_name, default=LAUNCH_ADMISSION)
    admission_parser.add_argument("--api-server-cidr", type=api_server_cidr, action="append", default=[],
                                  help="API server source /32 or /128 as observed by the CNI (required in v59, repeatable)")
    admission_parser.add_argument("--issuer", type=secret_name,
                                  help="cert-manager issuer that publishes ca.crt (required in v59)")
    admission_parser.add_argument("--issuer-kind", choices=("Issuer", "ClusterIssuer"), default="Issuer")
    admission_parser.add_argument("--admission-config", type=Path, help="source JSON for webhook matching (required in v59)")
    admission_parser.set_defaults(service_type="ClusterIP", mount=LAUNCH_ADMISSION_MOUNT, config_file="launch-admission.json")
    readback_parser = subparsers.add_parser("kubernetes-readback", help="render the slot's read-only Kubernetes adapter and RBAC")
    readback_parser.add_argument("--name", type=service_name, default=KUBERNETES_READBACK)
    for slot_reader in (readback_parser, ordinary_sampler_parser):
        slot_reader.add_argument("--workload-namespace", type=namespace_name, required=True)
        slot_reader.add_argument("--workload-service-account", type=namespace_name, required=True)
        slot_reader.add_argument("--workload-deployment", type=namespace_name, required=True)
        slot_reader.add_argument("--kubernetes-token-audience", type=token_audience, required=True)
        slot_reader.add_argument("--peer", type=network_peer, action="append", required=True)
    readback_parser.set_defaults(service_type="ClusterIP", mount=KUBERNETES_READBACK_MOUNT,
                                 config_file="config.json", minimum_release_version=32)
    for subparser, component, render in (
        (api_parser, API, api_service),
        (placement_parser, PLACEMENT_OWNER, placement_owner),
        (retired_route_parser, RETIRED_ROUTE_OWNER, retired_route_owner),
        (route_effect_parser, ROUTE_EFFECT_OWNER, route_effect_owner),
        (portal_parser, "iori-portal", https_service),
        (registry_parser, "iori-registry-owner", https_service),
        (wal_parser, WAL_OWNER, wal_owner),
        (kaname_history_parser, KANAME_HISTORY_OWNER, kaname_history_owner),
        (controller_parser, CONTROLLER, assignment_controller),
        (vault_parser, "iori-vault-role-owner", https_service),
        (vault_route_parser, VAULT_ROUTE, private_mtls_service),
        (projection_proof_parser, VAULT_PROJECTION_OWNER, vault_projection_proof),
        (projection_reconcile_parser, VAULT_PROJECTION_OWNER, vault_projection_reconcile),
        (delivery_parser, WORKLOAD_DELIVERY_OWNER, protected_workload_service),
        (workload_vault_parser, VAULT_ROUTE, protected_workload_service),
        (workload_parser, "iori-workload-readback", workload_service),
        (workload_plans_parser, WORKLOAD_PLAN_OWNER, workload_service),
        (workload_profiles_parser, WORKLOAD_PROFILE_OWNER, workload_profile_owner),
        (workload_effect_parser, WORKLOAD_EFFECT_OWNER, workload_effect_owner),
        (sampler_parser, "iori-workload-readback", routed_workload_sampler),
        (ordinary_sampler_parser, "iori-workload-readback", ordinary_workload_sampler),
        (job_effect_parser, JOB_EFFECT_OWNER, job_effect_owner),
        (admission_parser, LAUNCH_ADMISSION, launch_admission),
        (readback_parser, KUBERNETES_READBACK, kubernetes_readback),
    ):
        subparser.add_argument("--release", type=Path, required=True)
        subparser.add_argument("--namespace", type=namespace_name, required=True)
        subparser.add_argument("--image-repository", type=image_repository, required=True, metavar="REGISTRY/PATH")
        if subparser not in (api_parser, placement_parser, retired_route_parser, route_effect_parser, vault_route_parser,
                             projection_proof_parser, projection_reconcile_parser, delivery_parser, workload_vault_parser,
                             workload_profiles_parser, kaname_history_parser, controller_parser, ordinary_sampler_parser):
            subparser.add_argument("--secret", type=secret_name, default=f"{component}-material")
        subparser.add_argument("--pull-secret", type=secret_name, help="Secret for private registry image pulls")
        subparser.set_defaults(component=component, render=render)
    args = parser.parse_args()
    slot_readers = {"kubernetes-readback": readback_parser, "ordinary-workload-sampler": ordinary_sampler_parser}
    if args.operation in slot_readers:
        reader_parser = slot_readers[args.operation]
        if args.name == "default":
            reader_parser.error("--name must identify a dedicated ServiceAccount")
        if args.namespace == args.workload_namespace:
            reader_parser.error("--namespace must be an operator namespace distinct from --workload-namespace")
    effect_parsers = {"workload-effect-owner": workload_effect_parser, "job-effect-owner": job_effect_parser}
    if args.operation in effect_parsers and bool(args.service_account) != bool(args.kubernetes_token_audience):
        effect_parsers[args.operation].error("--service-account and --kubernetes-token-audience must be set together")
    if args.operation == "api":
        if args.migration_secret == args.secret:
            api_parser.error("--migration-secret must differ from --secret")
        if args.replicas is None:
            args.replicas = 3 if args.profile == "production-ha" else 2
        if args.profile == "production-ha" and not 3 <= args.replicas <= 9:
            api_parser.error("production-ha requires 3 to 9 API replicas")
        if args.projection_authority_peer:
            if len(args.name) > 63 - len("-projection"):
                api_parser.error("--name must fit the projection authority Service name")
    try:
        revision, digest, args.release_version = release_image(
            args.release, args.component, getattr(args, "minimum_release_version", 1),
        )
        args.image_mode = ADAPTER_MODES.get(args.operation) if args.release_version >= 30 else None
        if args.release_version >= 31:
            args.image_mode = AUTHORITY_MODES.get(args.operation, args.image_mode)
        if args.release_version >= 32 and args.operation in ("launch-admission", "kubernetes-readback"):
            args.image_mode = {"launch-admission": "admission", "kubernetes-readback": "kubernetes"}[args.operation]
        if args.image_mode == "openbao-workload":
            args.config_option = "--config"
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"invalid release metadata: {error}\n")
    if args.release_version >= 78:
        if args.operation in ("vault-projection-proof", "vault-projection-reconcile"):
            parser.error("standalone Vault projection is retired, install the Iori chart with proxy and ACL controller")
        if args.operation == "kubernetes-readback":
            parser.error("standalone Kubernetes readback is retired, use the Iori chart with controller observations")
        if args.operation == "ordinary-workload-sampler":
            parser.error("standalone ordinary sampler is retired, use the Iori chart with controller observations")
        if args.operation == "routed-workload-sampler":
            parser.error("standalone routed sampler is retired, use the RouteEdge observation API and infrastructure controller")
    if args.operation == "workload-profile-owner":
        if args.release_version >= 78 and args.kubernetes_token_audience is not None:
            parser.error("--kubernetes-token-audience is retired for Profile, use the Iori API material authority")
        if args.release_version < 78 and args.kubernetes_token_audience is None:
            parser.error("--kubernetes-token-audience is required for historical Profile readers")
    if args.operation in ("workload-delivery-owner", "vault-workload-route"):
        if args.release_version >= 78:
            if args.operation == "workload-delivery-owner":
                parser.error("standalone delivery is retired, install the Iori chart with native controller observations")
            if args.audit_claim is not None:
                parser.error("--audit-claim is retired, use scoped controller observations")
        elif args.audit_claim is None:
            parser.error("--audit-claim is required for historical workload services")
    if args.operation == "launch-admission" and args.release_version >= 59:
        for option in ("api_server_cidr", "issuer", "admission_config"):
            if not getattr(args, option):
                admission_parser.error(f"--{option.replace('_', '-')} is required for v59")
        args.certificate_name = f"tls-{args.name}-server"
        if len(args.certificate_name) > 63:
            admission_parser.error("--name must be at most 52 characters to fit the TLS Certificate name")
        if args.secret == args.certificate_name:
            admission_parser.error("--secret must be separate from the Certificate Secret")
        try:
            args.admission_config = read_launch_admission_config(args.admission_config, args.namespace, args.release_version)
        except (OSError, ValueError) as error:
            admission_parser.error(f"invalid --admission-config: {error}")
    json.dump(args.render(args, revision, digest), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
