#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Enroll one rendered Iori account gateway in the operator observability profile."""

import argparse
import hashlib
import re
import sys

import yaml


ANNOTATION = "gateway.envoyproxy.io/iori-observability-binding"
XDS_BINDING_KEY = "iori-observability-binding"
APPLICATION = "iori.pro-robotech.io/application-id"
GATEWAY_API = "gateway.networking.k8s.io/v1"
ENVOY_API = "gateway.envoyproxy.io/v1alpha1"
NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
RESOURCE = "xds.route_metadata.filter_metadata['envoy-gateway']['resources']"
METHODS = "['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','CONNECT','TRACE']"


def checked_name(value):
    if not isinstance(value, str) or NAME.fullmatch(value) is None:
        raise ValueError("observability identifiers must be Kubernetes DNS labels")
    return value


def checked_int(value, maximum):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"enrollment number must be between 1 and {maximum}")
    return str(value)


def enrollment_id(cluster, binding):
    fields = ("accountId", "projectId", "applicationId", "environmentId", "gatewayName", "routeName")
    alias = binding["logsTenant"]
    tenant = "_".join(checked_int(alias[key], 4294967295) for key in ("accountId", "projectId"))
    identity = [checked_name(cluster), *(checked_name(binding[key]) for key in fields)]
    identity += [checked_int(binding["routeRevision"], 2147483647), tenant]
    return hashlib.sha256("/".join(identity).encode("ascii")).hexdigest()


def route_field(field):
    return f"%CEL({RESOURCE}[0]['{field}'])%"


def access_log():
    return {
        "settings": [{
            "type": "Route",
            "format": {
                "type": "JSON",
                "json": {
                    "schema": "iori.gateway.access.v1",
                    "route_resource_count": f"%CEL(size({RESOURCE}))%",
                    "route_kind": route_field("kind"),
                    "route_namespace": route_field("namespace"),
                    "route_name": route_field("name"),
                    "route_binding": f"%CEL({RESOURCE}[0]['annotations']['{XDS_BINDING_KEY}'])%",
                    "method": f"%CEL(request.method in {METHODS} ? request.method : 'OTHER')%",
                    "status": "%RESPONSE_CODE%",
                    "duration_ms": "%DURATION%",
                    "bytes_received": "%BYTES_RECEIVED%",
                    "bytes_sent": "%BYTES_SENT%",
                },
            },
            "sinks": [{"type": "File", "file": {"path": "/dev/stdout"}}],
        }],
    }


def annotate(document, value):
    annotations = document["metadata"].setdefault("annotations", {})
    if ANNOTATION in annotations and annotations[ANNOTATION] != value:
        raise ValueError("rendered object already carries a different observability binding")
    annotations[ANNOTATION] = value


def render(documents, values):
    known = {}
    for document in documents:
        key = (document["apiVersion"], document["kind"],
               document.get("metadata", {}).get("namespace"), document["metadata"]["name"])
        if key in known:
            raise ValueError(f"duplicate rendered resource {key}")
        known[key] = document

    gateway_keys = [key for key in known if key[:2] == (GATEWAY_API, "Gateway")]
    if len(gateway_keys) != 1:
        raise ValueError("expected exactly one Iori Gateway")
    gateway_key = gateway_keys[0]
    account, gateway_name = map(checked_name, gateway_key[2:])
    gateway = known[gateway_key]
    ref = gateway["spec"]["infrastructure"]["parametersRef"]
    if ref != {"group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": gateway_name}:
        raise ValueError("Gateway must refer to its own EnvoyProxy")
    if any(listener["allowedRoutes"]["namespaces"]["from"] != "Same" for listener in gateway["spec"]["listeners"]):
        raise ValueError("Gateway must admit HTTPRoutes from its Account namespace only")

    proxy_keys = [key for key in known if key[:2] == (ENVOY_API, "EnvoyProxy")]
    if proxy_keys != [(ENVOY_API, "EnvoyProxy", account, gateway_name)]:
        raise ValueError("expected exactly one matching EnvoyProxy")
    proxy = known[proxy_keys[0]]
    cluster = checked_name(values["clusterId"])
    registered = {}
    for binding in values["routeBindings"]:
        if (binding["accountId"], binding["gatewayName"]) != (account, gateway_name):
            continue
        name = binding["routeName"]
        if name in registered:
            raise ValueError(f"duplicate operator binding for HTTPRoute {name}")
        registered[name] = (binding["applicationId"], enrollment_id(cluster, binding))

    route_keys = [key for key in known if key[:2] == (GATEWAY_API, "HTTPRoute")]
    if not route_keys or {key[3] for key in route_keys} != set(registered):
        raise ValueError("operator bindings must cover exactly the rendered HTTPRoutes")
    for key in route_keys:
        _, _, namespace, name = key
        route = known[key]
        application_id, binding_id = registered[name]
        if namespace != account or route["metadata"]["annotations"].get(APPLICATION) != application_id:
            raise ValueError(f"HTTPRoute {name} is outside its enrolled Account or application")
        if route["spec"].get("parentRefs") != [{"name": gateway_name, "sectionName": name}]:
            raise ValueError(f"HTTPRoute {name} must attach to the enrolled Gateway listener")
        annotate(route, binding_id)

    owner_id = hashlib.sha256(f"{cluster}/{account}/{gateway_name}".encode("ascii")).hexdigest()
    annotate(gateway, owner_id)
    annotate(proxy, owner_id)
    proxy["spec"].setdefault("telemetry", {})["accessLog"] = access_log()
    return documents


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        seen = set()
        for raw_key, _ in node.value:
            key = self.construct_object(raw_key, deep=deep)
            if key in seen:
                raise ValueError(f"duplicate YAML key {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--values", required=True, help="operator observability values used for its Helm release")
    args = parser.parse_args()
    try:
        with open(args.values, encoding="utf-8") as file:
            values = yaml.load(file, Loader=UniqueLoader)
        documents = [entry for entry in yaml.load_all(sys.stdin, Loader=UniqueLoader) if entry is not None]
        yaml.safe_dump_all(render(documents, values), sys.stdout, sort_keys=False, explicit_start=True)
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        parser.exit(1, f"render-envoy: {exc}\n")


if __name__ == "__main__":
    main()
