#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Verify the rendered operator profile and run Vector's native pipeline tests."""

import argparse
import copy
import json
from pathlib import Path
import subprocess
import tempfile

import yaml
from jsonschema import Draft7Validator


CHART = Path(__file__).resolve().parents[1]
VALUES = CHART / "values.example.yaml"
ANNOTATION = "gateway.envoyproxy.io/iori-observability-binding"


def run(*command, stdin=None, succeeds=True, error=None):
    result = subprocess.run(command, input=stdin, text=True, capture_output=True, check=False)
    if succeeds and result.returncode != 0:
        fail(result)
    if not succeeds:
        assert result.returncode != 0 and not result.stdout and error in result.stderr, result
    return result.stdout


def fail(result):
    raise AssertionError(f"{result.args} exited {result.returncode}\n{result.stdout}{result.stderr}")


def documents(text):
    return [entry for entry in yaml.safe_load_all(text) if entry is not None]


def render(*args, **kwargs):
    return run("helm", "template", *args, "--kube-version", "1.35.0", **kwargs)


def load_schemas(paths):
    versions = {}
    for path in paths:
        for crd in documents(path.read_text()):
            if crd.get("kind") != "CustomResourceDefinition":
                continue
            spec = crd["spec"]
            for version in spec["versions"]:
                if version["served"]:
                    api = spec["group"] + "/" + version["name"]
                    versions[(api, spec["names"]["kind"])] = version["schema"]["openAPIV3Schema"]
    return versions


def require_known_fields(data, schema):
    if isinstance(data, dict) and "properties" in schema:
        props = schema["properties"]
        for field, value in data.items():
            if field in props:
                require_known_fields(value, props[field])
            else:
                assert schema.get("x-kubernetes-preserve-unknown-fields") or schema.get("additionalProperties"), field
    if isinstance(data, list) and "items" in schema:
        for value in data:
            require_known_fields(value, schema["items"])


def verify_crds(objects, schemas, required):
    found = set()
    for obj in objects:
        key = (obj["apiVersion"], obj["kind"])
        if key not in schemas:
            continue
        Draft7Validator(schemas[key]).validate(obj)
        require_known_fields(obj.get("spec", {}), schemas[key]["properties"]["spec"])
        found.add(obj["kind"])
    assert required <= found, (required, found)


def verify_backend_network_policies(objects, query_proxy=False):
    peers = ("collector", "query") if query_proxy else ("collector",)
    for kind, component, pod_name, port in (
        ("VLSingle", "logs", "vlsingle", 9428),
        ("VMSingle", "metrics", "vmsingle", 8428),
    ):
        backend = next(obj for obj in objects if obj["kind"] == kind)
        name = backend["metadata"]["name"]
        if kind == "VMSingle":
            # The pinned operator uses spec.port for the listener and the Service target.
            assert backend["spec"].get("port") == str(port), "VMSingle listener must match its ingress policy"
        policy = next(obj for obj in objects
                      if obj["kind"] == "NetworkPolicy" and obj["metadata"]["name"] == f"{name}-{component}")
        assert policy["metadata"]["namespace"] == backend["metadata"]["namespace"], kind

        # The v0.76.0 PodLabels methods merge PodMetadata first and SelectorLabels last.
        selector_labels = {
            "app.kubernetes.io/name": pod_name,
            "app.kubernetes.io/instance": name,
            "app.kubernetes.io/component": "monitoring",
            "managed-by": "vm-operator",
        }
        pod_labels = backend["spec"]["podMetadata"]["labels"] | selector_labels
        policy_spec = policy["spec"]
        selector = policy_spec["podSelector"]["matchLabels"]
        assert selector.items() <= pod_labels.items(), f"{kind} policy does not select operator Pods"
        assert selector == selector_labels | {"app.kubernetes.io/part-of": "iori-observability"}, kind
        assert policy_spec["policyTypes"] == ["Ingress"], kind
        assert policy_spec["ingress"] == [{
            "from": [{"podSelector": {"matchLabels": {
                "app.kubernetes.io/instance": name,
                "app.kubernetes.io/part-of": "iori-observability",
                "app.kubernetes.io/component": peer,
            }}} for peer in peers],
            "ports": [{"protocol": "TCP", "port": port}],
        }], kind


def test_vector(vector, conf, edge, temp, envoy_namespace):
    route = next(obj for obj in edge if obj["kind"] == "HTTPRoute" and obj["metadata"]["name"] == "landing")
    record = {
        "schema": "iori.gateway.access.v1",
        "route_resource_count": "1",
        "route_kind": "HTTPRoute",
        "route_namespace": "acc-example",
        "route_name": "landing",
        "route_binding": route["metadata"]["annotations"][ANNOTATION],
        "method": "GET",
        "status": "503",
        "duration_ms": "32",
        "bytes_received": "3",
        "bytes_sent": 45,
        "account_id": "untrusted-account",
        "headers": {"Authorization": "private-probe"},
        "uri": "/?key=private-probe",
        "request_id": "private-probe",
    }
    metadata = {
        "pod_namespace": envoy_namespace,
        "container_name": "envoy",
        "pod_uid": "0e8c8d3b-5a8f-456b-8844-70c11ee31aac",
        "pod_labels": {
            "app.kubernetes.io/managed-by": "envoy-gateway",
            "gateway.envoyproxy.io/owning-gateway-namespace": "acc-example",
            "gateway.envoyproxy.io/owning-gateway-name": "account-edge",
        },
    }

    def input_event(body, pod=metadata, stream="stdout"):
        return [{
            "insert_at": "edge",
            "type": "log",
            "log_fields": {
                "message": json.dumps(body),
                "kubernetes": pod,
                "stream": stream,
                "timestamp": "2026-12-13T10:00:00Z",
            },
        }]

    def output(component, expression):
        return {"extract_from": component, "conditions": [{"type": "vrl", "source": expression}]}

    expected_scope = """
        .account_id == "acc-example" &&
        .project_id == "ipr-example" &&
        .application_id == "iap-landing" &&
        .environment_id == "ien-landing-staging" &&
        .cluster_id == "iori-local" &&
    """
    wants_log = expected_scope + """
        .message == "envoy gateway request" && .status_class == "5xx" &&
        .status == 503 && .method == "GET" && .duration_ms == 32 && .bytes_sent == 45 && .bytes_received == 3 &&
        !exists(.headers) && !exists(.uri) && !exists(.request_id) &&
        !contains(encode_json(.), "private-probe")
    """
    wants_metrics = """
        .tags.account_id == "acc-example" && .tags.project_id == "ipr-example" &&
        .tags.application_id == "iap-landing" && .tags.environment_id == "ien-landing-staging" &&
        .tags.cluster_id == "iori-local" && .tags.status_class == "5xx" &&
        .tags.instance == "0e8c8d3b-5a8f-456b-8844-70c11ee31aac" &&
        ((.name == "iori_gateway_http_requests_total" && .counter.value == 1.0) ||
         (.name == "iori_gateway_http_request_duration_seconds" && .distribution.samples[0].value == 0.032))
    """
    conf["tests"] = [{
        "name": "the enrolled request reaches only its numeric tenant with canonical labels and no raw data",
        "inputs": input_event(record),
        "outputs": [output("log_tenant.tenant_100_101", wants_log), output("edge_metrics", wants_metrics)],
        "no_outputs_from": ["log_tenant.tenant_100_102", "log_tenant.tenant_100_103"],
    }]

    conf["tests"].append({
        "name": "an unrecognized method becomes a fixed safe value",
        "inputs": input_event(record | {"method": "private-probe"}),
        "outputs": [output("edge", '.method == "OTHER" && !contains(encode_json(.), "private-probe")')],
    })
    for name, fields in (
        ("ambiguous route metadata", {"route_resource_count": 2}),
        ("previous route incarnation", {"route_binding": "0" * 64}),
        ("missing route annotation", {"route_binding": None}),
        ("cross tenant route name", {"route_name": "api"}),
        ("cross tenant route namespace", {"route_namespace": "acc-other"}),
        ("unrecognized route kind", {"route_kind": "GRPCRoute"}),
        ("missing numeric field", {"status": None}),
        ("request data in numeric field", {"duration_ms": "private-probe"}),
    ):
        conf["tests"].append({
            "name": name,
            "inputs": input_event(record | fields),
            "no_outputs_from": ["edge"],
        })
    wrong_gateway = copy.deepcopy(metadata)
    wrong_gateway["pod_labels"]["gateway.envoyproxy.io/owning-gateway-name"] = "other-gateway"
    for name, pod, stream in (
        ("foreign workload namespace", metadata | {"pod_namespace": "acc-example"}, "stdout"),
        ("foreign Envoy Gateway", wrong_gateway, "stdout"),
        ("Envoy worker diagnostics", metadata, "stderr"),
    ):
        conf["tests"].append({
            "name": name,
            "inputs": input_event(record, pod, stream),
            "no_outputs_from": ["edge"],
        })

    config_path = temp / "vector-tests.yaml"
    config_path.write_text(yaml.safe_dump(conf, sort_keys=False))
    print(run(str(vector), "test", str(config_path)), end="")


def verify_query_tenant_uniqueness(profile_args, temp):
    values = yaml.safe_load(VALUES.read_text())
    front, duplicate = values["routeBindings"][:2]
    assert front["accountId"] == duplicate["accountId"]
    duplicate["applicationId"] = front["applicationId"]
    duplicate["projectId"] = "ipr-other-project"
    file = temp / "query-tenant.yaml"
    file.write_text(yaml.safe_dump(values))
    args = (*profile_args, "-f", str(file), "-f", str(CHART / "values.query-proxy.example.yaml"))
    render(*args, succeeds=False, error="acc-example/iap-landing has inconsistent Project ownership")

    duplicate["projectId"] = front["projectId"]
    duplicate["logsTenant"] = front["logsTenant"]
    assert duplicate["environmentId"] != front["environmentId"]
    file.write_text(yaml.safe_dump(values))
    objects = documents(render(*args))
    verify_backend_network_policies(objects, query_proxy=True)
    query = next(obj for obj in objects
                 if obj["kind"] == "ConfigMap" and "envoy.yaml" in obj["data"])
    config = yaml.safe_load(query["data"]["envoy.yaml"])
    metrics = next(cluster for cluster in config["static_resources"]["clusters"] if cluster["name"] == "metrics")
    endpoint = metrics["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
    assert endpoint["address"]["socket_address"] == {
        "address": "vmsingle-iori-observability.iori-observability.svc", "port_value": 8428,
    }
    listener = config["static_resources"]["listeners"][0]["filter_chains"][0]
    routes = listener["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0]["routes"]
    app_match = {"name": "x-iori-application-id", "string_match": {"exact": front["applicationId"]}}
    matches = [route for route in routes if route["match"].get("path") == "/select/logsql/query"
               and app_match in route["match"]["headers"]]
    assert len(matches) == 1
    assert any(header["header"] == {"key": "ProjectID", "value": str(front["logsTenant"]["projectId"])}
               for header in matches[0]["request_headers_to_add"])
    print("Cross-Project Account/Application rejected; two Environments share one query matcher")


def verify_workload_bindings(profile_args, vector, temp):
    values = yaml.safe_load(VALUES.read_text())
    front = values["routeBindings"][0]
    common = {field: front[field] for field in ("accountId", "projectId", "applicationId", "environmentId", "logsTenant")}
    build = common | {
        "podNamespace": "iori-project-build",
        "podName": "build-job-xcvbm", "podUid": "0e8c8d3b-5a8f-456b-8844-70c11ee31aa1",
        "containerName": "build", "source": "iori_build",
    }
    app = common | {
        "podNamespace": common["accountId"],
        "podName": "web-rstuvwxyz-cdefg", "podUid": "0e8c8d3b-5a8f-456b-8844-70c11ee31aa2",
        "containerName": "web", "source": "iori_app",
    }
    db = {
        "accountId": "acc-db", "projectId": "ipr-db", "applicationId": "iap-db", "environmentId": "ien-db",
        "podNamespace": "managed-postgres",
        "podName": "postgres-1.canary", "podUid": "0e8c8d3b-5a8f-456b-8844-70c11ee31aa3",
        "containerName": "postgres", "source": "iori_database", "databaseId": "primary",
        "logsTenant": {"accountId": 200, "projectId": 201},
    }
    path = temp / "workloads.yaml"
    query_profile = CHART / "values.query-proxy.example.yaml"

    def render_bindings(bindings, routes=values["routeBindings"], **kwargs):
        path.write_text(yaml.safe_dump(values | {"routeBindings": routes, "workloadBindings": bindings}))
        return render(*profile_args, "-f", str(path), "-f", str(query_profile), **kwargs)

    def rendered_config(objects, name):
        return yaml.safe_load(next(obj["data"][name] for obj in objects
                                   if obj["kind"] == "ConfigMap" and name in obj["data"]))

    render_bindings([db | {"logsTenant": front["logsTenant"]}], succeeds=False, error="bound to distinct applications")
    render_bindings([app | {"logsTenant": {"accountId": 100, "projectId": 199}}],
                    succeeds=False, error="bound to distinct VictoriaLogs tenants")
    render_bindings([db | {"logsTenant": {"accountId": 100, "projectId": 201}}],
                    succeeds=False, error="inconsistent Account binding")
    render_bindings([app, app | {"source": "iori_build"}], succeeds=False, error="duplicate workload log binding")
    render_bindings([app, app | {"containerName": "other", "environmentId": "ien-other"}],
                    succeeds=False, error="bound to distinct Pods or scopes")
    render_bindings([app | {"podNamespace": build["podNamespace"]}],
                    succeeds=False, error="must match Account")
    for bad in (app | {"databaseId": "idb-extra"}, app | {"source": "envoy_access"},
                app | {"podUid": "*"}, app | {"podNamespace": "*"},
                {k: v for k, v in db.items() if k != "databaseId"}):
        render_bindings([bad], succeeds=False, error="workloadBindings")

    db_only = documents(render_bindings([db], routes=[]))
    verify_backend_network_policies(db_only, query_proxy=True)
    solo_vector = rendered_config(db_only, "vector.yaml")
    assert set(solo_vector["sources"]) == {"workload_logs"}
    assert set(solo_vector["sinks"]) == {"logs_200_201"}
    assert any(obj["kind"] == "DaemonSet" for obj in db_only)
    proxy = rendered_config(db_only, "envoy.yaml")
    listener = proxy["static_resources"]["listeners"][0]["filter_chains"][0]
    tls = listener["transport_socket"]["typed_config"]
    assert tls["require_client_certificate"] is True
    routes = listener["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0]["routes"]
    log_routes = [route for route in routes if route["match"].get("path") == "/select/logsql/query"]
    assert len(log_routes) == 1
    assert {header["name"]: header["string_match"]["exact"] for header in log_routes[0]["match"]["headers"]} == {
        ":method": "POST", "x-iori-account-id": "acc-db", "x-iori-application-id": "iap-db",
    }
    assert {header["header"]["key"]: header["header"]["value"] for header in log_routes[0]["request_headers_to_add"]} == {
        "AccountID": "200", "ProjectID": "201",
    }
    print("Workload-only tenant uses the private mTLS query route and exact numeric headers")

    config = rendered_config(documents(render_bindings([build, app, db])), "vector.yaml")

    def directory(binding):
        return (f"/var/log/pods/{binding['podNamespace']}_{binding['podName']}_{binding['podUid']}"
                f"/{binding['containerName']}/")

    assert config["sources"]["workload_logs"]["include_paths_glob_patterns"] == [
        directory(binding) + "*.log*" for binding in (build, app, db)
    ]
    assert config["transforms"]["log_tenant"]["inputs"] == ["edge", "workload"]
    assert config["transforms"]["edge_metrics"]["inputs"] == ["edge"]
    for name, sink in config["sinks"].items():
        if name.startswith("logs_"):
            assert sink["uri"].endswith(
                "_msg_field=message&_time_field=timestamp"
                "&_stream_fields=cluster_id,account_id,project_id,application_id,environment_id,source,database_id"
            )
            assert sink["encoding"]["except_fields"] == ["logs_tenant", "duration_seconds"]

    message = '{"source":"impersonation","account_id":"foreign","database_id":"foreign"}'

    def inputs(binding, stream="stdout", metadata=None, **overrides):
        facts = {
            "pod_namespace": binding["podNamespace"], "pod_uid": binding["podUid"], "pod_name": binding["podName"],
            "container_name": binding["containerName"], "container_image": "registry.example/regular:v1",
        } | (metadata or {})
        return [{"insert_at": "workload", "type": "log", "log_fields": {
            "message": message, "timestamp": "2026-12-13T10:00:00Z", "stream": stream,
            "file": directory(binding) + "0.log", "kubernetes": facts,
            "account_id": "foreign", "pod_name": "foreign", "database_id": "foreign",
        } | overrides}]

    tests = []
    tenants = [f"log_tenant.{name}" for name in config["transforms"]["log_tenant"]["route"]]
    for binding, stream in ((build, "stderr"), (app, "stdout"), (db, "stderr")):
        account = binding["logsTenant"]["accountId"]
        project = binding["logsTenant"]["projectId"]
        target = f"log_tenant.tenant_{account}_{project}"
        labels = {
            "cluster_id": values["clusterId"], "account_id": binding["accountId"], "project_id": binding["projectId"],
            "application_id": binding["applicationId"], "environment_id": binding["environmentId"],
            "source": binding["source"], "pod_name": binding["podName"], "container": binding["containerName"],
            "stream": stream, "message": message,
        }
        checks = [f".{key} == {json.dumps(value)}" for key, value in labels.items()]
        checks += ["is_timestamp(.timestamp)", "!exists(.kubernetes)", "!exists(.file)"]
        if binding is db:
            checks.append('.database_id == "primary"')
        else:
            checks.append("!exists(.database_id)")
        tests.append({
            "name": f"{binding['source']} keeps opaque message and trusted scope in exactly its tenant",
            "inputs": inputs(binding, stream),
            "outputs": [{"extract_from": target, "conditions": [{"type": "vrl", "source": " && ".join(checks)}]}],
            "no_outputs_from": [tenant for tenant in tenants if tenant != target],
        })

    for name, original, expected in (
        ("4096 byte line is preserved", "x" * 4096, "x" * 4096),
        ("4097 byte line ends with a truncation marker", "x" * 4097, "x" * 4093 + "…"),
        ("long Cyrillic line ends on a UTF-8 boundary", "ж" * 2050, "ж" * 2046 + "…"),
    ):
        tests.append({
            "name": name,
            "inputs": inputs(app, message=original),
            "outputs": [{"extract_from": "log_tenant.tenant_100_101", "conditions": [{
                "type": "vrl", "source": f".message == {json.dumps(expected, ensure_ascii=False)} && length(string!(.message)) <= 4096",
            }]}],
        })

    for name, events in (
        ("foreign namespace", inputs(app, metadata={"pod_namespace": db["podNamespace"]})),
        ("build Account cannot replace its enrolled build namespace", inputs(build, metadata={"pod_namespace": build["accountId"]})),
        ("DB Account cannot replace its enrolled DB namespace", inputs(db, metadata={"pod_namespace": db["accountId"]})),
        ("replacement Pod with same name", inputs(app, metadata={"pod_uid": db["podUid"]})),
        ("metadata from a different file incarnation", inputs(app, file=directory(db) + "0.log")),
        ("filename fallback without API UID", inputs(app, metadata={"pod_uid": None, "pod_log_directory_id": app["podUid"]})),
        ("same Pod but unbound container", inputs(db, metadata={"container_name": "controller"})),
        ("init container has no regular-container metadata", inputs(db, metadata={"container_image": None})),
        ("unrecognized runtime stream", inputs(build, stream="system")),
    ):
        tests.append({"name": name, "inputs": events, "no_outputs_from": ["workload", *tenants]})

    config_path = temp / "workload-vector.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=False))
    print(run(str(vector), "validate", "--no-environment", "--deny-warnings", str(config_path)), end="")
    config["tests"] = tests
    config_path.write_text(yaml.safe_dump(config, sort_keys=False))
    print(run(str(vector), "test", str(config_path)), end="")


def verify_image_sources(profile_args):
    # The Kind release and the standalone chart use different registries and trust roots.
    sources = {
        "VLSingle": (
            "docker.io/victoriametrics/victoria-logs",
            "sha256:66f069eca6c23ac2480e4344df62e70875834d90659d54897ab8ab46380ab673",
            "sha256:7d586655fd870c28e8b7625227fd3f95b60b49fe51a57e8ac9c07a7f2b718c0a",
        ),
        "VMSingle": (
            "docker.io/victoriametrics/victoria-metrics",
            "sha256:ba4d76cc1259e3cd11333778b303a9ba3e0929c7d6331888596abb056b31e4af",
            "sha256:91d2db57e6bdb694e3131ab906c183d9c9e9ae48a4653331268e32f3d7eecd14",
        ),
        "envoy": (
            "docker.io/envoyproxy/envoy:distroless-v1.40.2",
            "sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded",
            "sha256:16e0d4dac937ffa34103aa6ba1013dc2030b9de2a249273c8d23c7c5c2989664",
        ),
    }
    for kind in (False, True):
        flags = ["-f", str(CHART / "values.query-proxy.example.yaml")]
        if kind:
            flags.extend(["-f", str(CHART.parent / "kind-mvp/prerequisites/observability.yaml")])
        resources = documents(render(*profile_args, "--set-string", "clusterId=iori-kind", *flags))
        images = {}
        for obj in resources:
            if obj["kind"] in ("VLSingle", "VMSingle"):
                image = obj["spec"]["image"]
                images[obj["kind"]] = image["repository"] + "@" + image["tag"]
            if obj["kind"] == "Deployment":
                for container in obj["spec"]["template"]["spec"]["containers"]:
                    if container["name"] == "envoy":
                        images["envoy"] = container["image"]
        prefix = "172.18.0.1:30555/iori/upstream/" if kind else ""
        expected = {role: prefix + repo + "@" + (child if kind else index)
                    for role, (repo, index, child) in sources.items()}
        assert images == expected, images


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vector", type=Path, required=True)
    parser.add_argument("--envoy-chart", type=Path, required=True)
    parser.add_argument("--crds", type=Path, nargs="+", required=True)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        profile_args = ("iori-observability", str(CHART), "-n", "iori-observability")
        verify_image_sources(profile_args)
        objects = documents(render(*profile_args, "-f", str(VALUES)))
        clusters = [obj for obj in objects if obj["kind"] in {"VLSingle", "VMSingle"}]
        assert len(clusters) == 2
        for db in clusters:
            assert db["spec"]["replicaCount"] == 1
            assert db["spec"]["serviceSpec"]["spec"]["type"] == "ClusterIP"
        verify_backend_network_policies(objects)
        admit = next(obj for obj in objects if obj["kind"] == "ValidatingAdmissionPolicy")
        assert admit["spec"]["failurePolicy"] == "Fail"
        assert ANNOTATION in admit["spec"]["matchConditions"][0]["expression"]

        gateway = args.envoy_chart
        stock = render("account-edge", str(gateway), "-n", "acc-example", "-f", str(gateway / "values.example.yaml"))
        post = (str(CHART / "render-envoy.py"), "--values", str(VALUES))
        edge = documents(run(*post, stdin=stock))
        proxy = next(obj for obj in edge if obj["kind"] == "EnvoyProxy")
        settings = proxy["spec"]["telemetry"]["accessLog"]["settings"]
        fields = settings[0]["format"]["json"]
        assert len(settings) == 1 and settings[0]["type"] == "Route"
        assert set(fields) == {"schema", "route_resource_count", "route_kind", "route_namespace",
                               "route_name", "route_binding", "method", "status", "duration_ms", "bytes_received", "bytes_sent"}
        assert "['annotations']['iori-observability-binding']" in fields["route_binding"]
        assert settings[0]["sinks"] == [{"type": "File", "file": {"path": "/dev/stdout"}}]
        verify_crds(objects + edge, load_schemas(args.crds), {"VLSingle", "VMSingle", "EnvoyProxy", "Gateway", "HTTPRoute", "Backend"})
        print("Kubernetes render and official CRD schemas passed")

        stock_wrong = documents(stock)
        next(obj for obj in stock_wrong if obj["kind"] == "HTTPRoute")["metadata"]["annotations"][
            "iori.pro-robotech.io/application-id"
        ] = "iap-other"
        run(*post, stdin=yaml.safe_dump_all(stock_wrong), succeeds=False, error="outside its enrolled Account or application")
        invalid = yaml.safe_load(VALUES.read_text())
        invalid["routeBindings"][1]["logsTenant"] = invalid["routeBindings"][0]["logsTenant"]
        invalid_file = temp / "duplicate.yaml"
        invalid_file.write_text(yaml.safe_dump(invalid))
        render(*profile_args, "-f", str(invalid_file), succeeds=False, error="bound to distinct applications")

        verify_query_tenant_uniqueness(profile_args, temp)
        print("Backend NetworkPolicies select v0.76.0 operator Pods with the exact ingress peers and ports")

        vector_text = next(obj["data"]["vector.yaml"] for obj in objects if obj["kind"] == "ConfigMap")
        vector_config = yaml.safe_load(vector_text)
        assert vector_config["sinks"]["metrics"]["endpoint"] == (
            "http://vmsingle-iori-observability.iori-observability.svc:8428/api/v1/write"
        )
        config_path = temp / "vector.yaml"
        config_path.write_text(vector_text)
        print(run(str(args.vector), "validate", "--no-environment", "--deny-warnings", str(config_path)), end="")
        test_vector(args.vector, vector_config, edge, temp, "envoy-gateway-system")
        kind_objects = documents(render(*profile_args, "-f", str(VALUES), "--set", "envoyNamespace=prt-envoy"))
        kind_config = yaml.safe_load(next(obj["data"]["vector.yaml"] for obj in kind_objects if obj["kind"] == "ConfigMap"))
        kind_source = kind_config["sources"]["envoy_stdout"]
        assert kind_source["extra_field_selector"] == "metadata.namespace=prt-envoy"
        assert kind_source["include_paths_glob_patterns"] == ["/var/log/pods/prt-envoy_*/envoy/*.log*"]
        test_vector(args.vector, kind_config, edge, temp, "prt-envoy")
        verify_workload_bindings(profile_args, args.vector, temp)


if __name__ == "__main__":
    main()
