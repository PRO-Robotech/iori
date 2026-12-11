#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Render and verify the Iori CNPG qualification-only Kubernetes boundary."""

import argparse
import base64
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


GROUP = "postgresql.cnpg.io"
ADMISSION = "admissionregistration.k8s.io/v1"
RBAC = "rbac.authorization.k8s.io/v1"
KINDS = {"clusters": "Cluster", "databases": "Database", "databaseroles": "DatabaseRole"}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
ORDER_BASE = r"iori-[0-9a-f]{24}-pg"
AUDIT_KEY = "dry-run-qualified-v1"
PROBE_CLUSTER = "iori-000000000000000000000000-pg"
PROBE_NAME = PROBE_CLUSTER + "-application"
PROBE_MANAGER = "iori-db-guard-probe-v1-"
DENIAL_AUDIT = "validation.policy.admission.k8s.io/validation_failure"
REQUEST_DENIAL = "CNPG qualification requires the enrolled actor and exact dry-run CREATE"
MANAGER_DENIAL = "CNPG qualification requires an exact qualification field manager"
FILE_LIMIT = 1 << 20


class Invalid(ValueError):
    """An incomplete or unsafe installation fixture."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def dns_label(value):
    return isinstance(value, str) and LABEL.fullmatch(value) is not None


def dns_name(value):
    return isinstance(value, str) and len(value) <= 253 and all(dns_label(label) for label in value.split("."))


def uuid4(value):
    return isinstance(value, str) and re.fullmatch(UUID, value) is not None


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def read_object(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(FILE_LIMIT + 1)
    require(len(raw) <= FILE_LIMIT, "readback exceeds the size limit")
    try:
        obj = json.loads(raw, object_pairs_hook=unique_fields)
    except (UnicodeError, json.JSONDecodeError) as err:
        raise Invalid("invalid JSON readback") from err
    require(isinstance(obj, dict), "readback must be a single API object")
    return obj


@dataclass(frozen=True)
class Enrollment:
    namespace: str
    namespace_uid: str
    service_account: str
    service_account_uid: str
    webhook_configuration: str
    webhook_name: str

    def __post_init__(self):
        require(dns_label(self.namespace) and dns_name(self.service_account), "invalid qualification namespace or service account")
        require(self.service_account != "default", "qualification requires a dedicated service account")
        require(uuid4(self.namespace_uid) and uuid4(self.service_account_uid) and self.namespace_uid != self.service_account_uid,
                "qualification requires distinct native namespace and service account UIDs")
        require(dns_name(self.webhook_configuration) and dns_name(self.webhook_name) and "." in self.webhook_name,
                "invalid live webhook configuration or webhook name")
        require(len(self.actor) <= 253, "qualification writer identity exceeds the owner bound")

    @classmethod
    def read(cls, path):
        data = read_object(path)
        require(set(data) == set(cls.__dataclass_fields__), "incorrect qualification enrollment fields")
        return cls(**data)

    @property
    def actor(self):
        return f"system:serviceaccount:{self.namespace}:{self.service_account}"

    @property
    def name(self):
        stamp = hashlib.sha256(f"{self.namespace_uid}/{self.service_account_uid}".encode()).hexdigest()[:24]
        return "iori-cnpg-qualify-" + stamp


def resource(api, kind, name, namespace=None, **fields):
    metadata = {"name": name}
    if namespace is not None:
        metadata["namespace"] = namespace
    return {"apiVersion": api, "kind": kind, "metadata": metadata, **fields}


def account(namespace, name):
    require(dns_label(namespace) and dns_name(name) and name != "default", "invalid dedicated service account")
    return resource("v1", "ServiceAccount", name, namespace, automountServiceAccountToken=False)


def actor_check(enrollment):
    return (
        f"request.userInfo.username == '{enrollment.actor}' && "
        f"has(request.userInfo.uid) && request.userInfo.uid == '{enrollment.service_account_uid}'"
    )


def dry_run_request(enrollment):
    names = {"clusters": ORDER_BASE, "databases": ORDER_BASE + "-application", "databaseroles": ORDER_BASE + "-(migration|runtime)"}
    kinds = " || ".join(
        "(" + f"request.resource.resource == '{plural}' && request.kind.kind == '{kind}' && "
        f"request.name.matches('^{names[plural]}$')" + ")"
        for plural, kind in KINDS.items()
    )
    return " && ".join((
        "request.operation == 'CREATE'", "has(request.dryRun)", "request.dryRun == true",
        actor_check(enrollment), f"request.namespace == '{enrollment.namespace}'",
        f"request.resource.group == '{GROUP}'", "request.resource.version == 'v1'",
        f"request.kind.group == '{GROUP}'", "request.kind.version == 'v1'",
        "(!has(request.subResource) || request.subResource == '')",
        "(!has(request.requestSubResource) || request.requestSubResource == '')",
        "request.requestResource == request.resource", "request.requestKind == request.kind", "(" + kinds + ")",
        "object != null", "object.metadata.name == request.name", "object.metadata.namespace == request.namespace",
        "has(request.options)", "has(request.options.dryRun)", "request.options.dryRun == ['All']",
        "has(request.options.fieldValidation)", "request.options.fieldValidation == 'Strict'",
    ))


def qualification_manager():
    return f"has(request.options.fieldManager) && request.options.fieldManager.matches('^iori-db-qualify-v1-{UUID}$')"


def exact_dry_run(enrollment):
    return dry_run_request(enrollment) + " && " + qualification_manager()


def policy(enrollment):
    # Namespace metadata is serialized as JSON with lowercase uid, even where
    # Kubernetes CEL's static declaration exposes the uppercase spelling UID.
    namespace = " && ".join((
        "namespaceObject != null", "namespaceObject.metadata.name == request.namespace",
        f"dyn(namespaceObject.metadata).uid == '{enrollment.namespace_uid}'",
        "!has(namespaceObject.metadata.deletionTimestamp)", "namespaceObject.status.phase == 'Active'",
    ))
    match_actor = (f"request.userInfo.username == '{enrollment.actor}' || "
                   f"(has(request.userInfo.uid) && request.userInfo.uid == '{enrollment.service_account_uid}')")
    return resource(ADMISSION, "ValidatingAdmissionPolicy", enrollment.name, spec={
        "failurePolicy": "Fail",
        "matchConstraints": {"matchPolicy": "Exact", "resourceRules": [{
            "apiGroups": [GROUP], "apiVersions": ["*"], "operations": ["*"], "resources": ["*/*"], "scope": "*",
        }]},
        "matchConditions": [{"name": "qualification-identity", "expression": match_actor}],
        "validations": [
            {"expression": dry_run_request(enrollment), "message": REQUEST_DENIAL, "reason": "Forbidden"},
            {"expression": qualification_manager(), "message": MANAGER_DENIAL, "reason": "Forbidden"},
            {"expression": namespace, "message": "CNPG qualification requires the active enrolled namespace lifetime", "reason": "Forbidden"},
        ],
        "auditAnnotations": [{"key": AUDIT_KEY, "valueExpression": "request.userInfo.uid"}],
    })


def binding(enrollment):
    return resource(ADMISSION, "ValidatingAdmissionPolicyBinding", enrollment.name,
                    spec={"policyName": enrollment.name, "validationActions": ["Deny", "Audit"]})


def probe_object(enrollment):
    return resource(GROUP + "/v1", "Database", PROBE_NAME, enrollment.namespace,
                    spec={"cluster": {"name": PROBE_CLUSTER}, "name": "qualification_guard_probe",
                          "owner": "app_migration", "databaseReclaimPolicy": "retain"})


def role(enrollment):
    return resource(RBAC, "Role", enrollment.name, enrollment.namespace,
                    rules=[{"apiGroups": [GROUP], "resources": list(KINDS), "verbs": ["create"]}])


def role_binding(enrollment):
    return resource(RBAC, "RoleBinding", enrollment.name, enrollment.namespace,
                    roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": enrollment.name},
                    subjects=[{"kind": "ServiceAccount", "name": enrollment.service_account, "namespace": enrollment.namespace}])


def verify_resource(obj, api, kind, name, namespace="", uid=None):
    metadata = obj.get("metadata", {})
    require(obj.get("apiVersion") == api and obj.get("kind") == kind and isinstance(metadata, dict)
            and metadata.get("name") == name and metadata.get("namespace", "") == namespace
            and uuid4(metadata.get("uid")) and (uid is None or metadata["uid"] == uid)
            and metadata.get("deletionTimestamp") is None and metadata.get("deletionGracePeriodSeconds") is None,
            f"missing, inactive, or mismatched {kind} readback")
    return metadata


def verify_guard(enrollment, namespace, sa, installed_policy, installed_binding):
    verify_resource(namespace, "v1", "Namespace", enrollment.namespace, uid=enrollment.namespace_uid)
    require(namespace.get("status", {}).get("phase") == "Active", "qualification namespace is not Active")
    verify_resource(sa, "v1", "ServiceAccount", enrollment.service_account, enrollment.namespace, enrollment.service_account_uid)
    require(sa.get("automountServiceAccountToken") is False and not sa.get("secrets"),
            "qualification service account must use short-lived explicit credentials")
    metadata = verify_resource(installed_policy, ADMISSION, "ValidatingAdmissionPolicy", enrollment.name)
    status = installed_policy.get("status", {})
    generation = metadata.get("generation")
    require(type(generation) is int and generation > 0 and status.get("observedGeneration") == generation
            and isinstance(status.get("typeChecking"), dict) and not status["typeChecking"].get("expressionWarnings"),
            "guard generation has not passed Kubernetes CEL type checking")
    spec = dict(installed_policy.get("spec", {}))
    match = dict(spec.get("matchConstraints", {}))
    for default in ("namespaceSelector", "objectSelector"):
        if match.get(default) == {}:
            del match[default]
    spec["matchConstraints"] = match
    require(spec == policy(enrollment)["spec"], "installed qualification policy differs from the exact guard")
    verify_resource(installed_binding, ADMISSION, "ValidatingAdmissionPolicyBinding", enrollment.name)
    binding_spec = dict(installed_binding.get("spec", {}))
    actions = binding_spec.get("validationActions", [])
    binding_spec["validationActions"] = sorted(actions)
    expected = binding(enrollment)["spec"]
    expected["validationActions"] = sorted(expected["validationActions"])
    require(binding_spec == expected, "installed binding must enforce this policy with Deny and Audit")


def verify_access(enrollment, installed_role, installed_binding):
    verify_resource(installed_role, RBAC, "Role", enrollment.name, enrollment.namespace)
    verify_resource(installed_binding, RBAC, "RoleBinding", enrollment.name, enrollment.namespace)
    require(installed_role.get("rules") == role(enrollment)["rules"], "qualification Role is not exact create-only access")
    expected = role_binding(enrollment)
    require(installed_binding.get("roleRef") == expected["roleRef"] and installed_binding.get("subjects") == expected["subjects"],
            "qualification RoleBinding contains another principal or role")


def audit_timestamp(value):
    require(isinstance(value, str) and value.endswith("Z"), "missing native UTC audit timestamp")
    timestamp = re.sub(r"(\.\d{6})\d+Z$", r"\1Z", value)
    return datetime.fromisoformat(timestamp[:-1] + "+00:00")


def verify_guard_probe(enrollment, installed_policy, installed_binding, event):
    require(event.get("apiVersion") == "audit.k8s.io/v1" and event.get("kind") == "Event"
            and event.get("level") == "RequestResponse" and event.get("stage") == "ResponseComplete"
            and event.get("verb") == "create" and uuid4(event.get("auditID")) and event.get("impersonatedUser") is None,
            "missing exact Kubernetes guard probe audit event")
    actor = event.get("user", {})
    ref = event.get("objectRef", {})
    require(actor.get("username") == enrollment.actor and actor.get("uid") == enrollment.service_account_uid
            and ref.get("namespace") == enrollment.namespace and ref.get("name") == PROBE_NAME
            and ref.get("apiGroup") == GROUP and ref.get("apiVersion") == "v1" and ref.get("resource") == "databases"
            and not ref.get("subresource"), "guard probe came from another actor or target")
    request = urlsplit(event.get("requestURI", ""))
    params = parse_qs(request.query, strict_parsing=True, keep_blank_values=True, max_num_fields=3)
    manager = params.get("fieldManager", [])
    require(not request.scheme and not request.netloc and not request.fragment
            and request.path == f"/apis/{GROUP}/v1/namespaces/{enrollment.namespace}/databases"
            and set(params) == {"dryRun", "fieldManager", "fieldValidation"} and params["dryRun"] == ["All"]
            and params["fieldValidation"] == ["Strict"] and len(manager) == 1 and manager[0].startswith(PROBE_MANAGER)
            and uuid4(manager[0][len(PROBE_MANAGER):]), "guard probe did not use the qualification-only dry-run route")
    start = audit_timestamp(event.get("requestReceivedTimestamp"))
    finished = audit_timestamp(event.get("stageTimestamp"))
    now = datetime.now(timezone.utc)
    created = max(audit_timestamp(obj["metadata"].get("creationTimestamp")) for obj in (installed_policy, installed_binding))
    require(created <= start <= finished and now - timedelta(minutes=5) <= finished <= now + timedelta(seconds=3),
            "guard probe is stale or predates the installed guard")
    response = event.get("responseStatus", {})
    expected_message = f"ValidatingAdmissionPolicy '{enrollment.name}' with binding '{enrollment.name}' denied request: {MANAGER_DENIAL}"
    require(response.get("code") == 403 and response.get("reason") == "Forbidden" and expected_message in response.get("message", ""),
            "guard probe did not receive a denial from the exact policy and binding")
    failures = json.loads(event.get("annotations", {}).get(DENIAL_AUDIT, "[]"), object_pairs_hook=unique_fields)
    require(isinstance(failures, list), "guard probe lack a native policy failure list")
    selected = [item for item in failures if item.get("policy") == enrollment.name and item.get("binding") == enrollment.name]
    require(len(selected) == 1 and selected[0].get("expressionIndex") == 1
            and sorted(selected[0].get("validationActions", [])) == ["Audit", "Deny"]
            and selected[0].get("message") == MANAGER_DENIAL, "guard probe lacks the exact Deny/Audit policy witness")


def namespace_selected(selector, namespace):
    labels = namespace["metadata"].get("labels", {})
    require(isinstance(selector, dict) and set(selector) <= {"matchLabels", "matchExpressions"}, "invalid live webhook namespace selector")
    if any(labels.get(key) != value for key, value in selector.get("matchLabels", {}).items()):
        return False
    for expression in selector.get("matchExpressions", []):
        key, op = expression["key"], expression["operator"]
        values = expression.get("values", [])
        valid = {"In": lambda: key in labels and labels[key] in values,
                 "NotIn": lambda: key not in labels or labels[key] not in values,
                 "Exists": lambda: key in labels, "DoesNotExist": lambda: key not in labels}
        require(op in valid, "unknown live webhook namespace selection operator")
        if not valid[op]():
            return False
    return True


def verify_live_hook(hook, namespace):
    require(hook.get("failurePolicy") == "Fail" and hook.get("matchPolicy") == "Exact"
            and hook.get("sideEffects") == "NoneOnDryRun" and "v1" in hook.get("admissionReviewVersions", []),
            "live webhook must explicitly use Fail, Exact and NoneOnDryRun with AdmissionReview v1")
    require(not hook.get("objectSelector") and namespace_selected(hook.get("namespaceSelector", {}), namespace),
            "live webhook does not protect every object in the qualification namespace")
    client = hook.get("clientConfig", {})
    service = client.get("service")
    endpoint = urlsplit(client.get("url", ""))
    path = "/validate-cnpg-create"
    if service is not None:
        require(not client.get("url") and dns_label(service.get("namespace")) and dns_label(service.get("name"))
                and service.get("path") == path, "live webhook service does not point at the CNPG admission path")
    else:
        require(endpoint.scheme == "https" and bool(endpoint.hostname) and endpoint.username is None and endpoint.password is None
                and endpoint.path == path and not endpoint.query and not endpoint.fragment,
                "live webhook URL does not point at the CNPG admission path")
    try:
        ca = base64.b64decode(client.get("caBundle", ""), validate=True)
    except (ValueError, TypeError) as err:
        raise Invalid("invalid live webhook CA bundle") from err
    require(b"-----BEGIN CERTIFICATE-----" in ca and b"-----END CERTIFICATE-----" in ca, "missing live webhook trust pin")
    covered = set()
    for rule in hook.get("rules", []):
        if rule.get("apiGroups") == [GROUP] and rule.get("apiVersions") == ["v1"] and "CREATE" in rule.get("operations", []) \
                and rule.get("scope", "*") in {"Namespaced", "*"}:
            covered.update(rule.get("resources", []))
    require(set(KINDS) <= covered, "live webhook does not cover all three literal CNPG CREATE resources")


def webhook_patch(enrollment, namespace, document):
    metadata = verify_resource(document, ADMISSION, "ValidatingWebhookConfiguration", enrollment.webhook_configuration)
    rv = metadata.get("resourceVersion")
    require(isinstance(rv, str) and bool(rv), "live webhook readback lacks a resourceVersion")
    hooks = document.get("webhooks", [])
    matches = [(index, hook) for index, hook in enumerate(hooks) if hook.get("name") == enrollment.webhook_name]
    require(len(matches) == 1, "exact live webhook name did not identify one item")
    index, hook = matches[0]
    verify_live_hook(hook, namespace)
    name = enrollment.name.removeprefix("iori-cnpg-")
    condition = {"name": name, "expression": "!(" + exact_dry_run(enrollment) + ")"}
    prior = hook.get("matchConditions", [])
    require(isinstance(prior, list), "live webhook has malformed match conditions")
    matching = [item for item in prior if item.get("name") == name]
    if matching:
        require(matching == [condition], "live webhook has a conflicting qualification condition")
        return []
    require(len(prior) < 64, "live webhook has no free match-condition slot")
    current = f"/webhooks/{index}"
    return [
        {"op": "test", "path": "/metadata/uid", "value": metadata["uid"]},
        {"op": "test", "path": "/metadata/resourceVersion", "value": rv},
        {"op": "test", "path": current + "/name", "value": enrollment.webhook_name},
        {"op": "add", "path": current + "/matchConditions" + ("/-" if "matchConditions" in hook else ""),
         "value": condition if "matchConditions" in hook else [condition]},
    ]


def list_resources(*items):
    return {"apiVersion": "v1", "kind": "List", "items": list(items)}


def read_guard_arguments(enrollment, args):
    namespace = read_object(args.namespace_readback)
    installed_policy = read_object(args.policy_readback)
    installed_binding = read_object(args.policy_binding_readback)
    verify_guard(enrollment, namespace, read_object(args.service_account_readback), installed_policy, installed_binding)
    return namespace, installed_policy, installed_binding


def add_guard_arguments(command):
    for field in ("namespace", "service-account", "policy", "policy-binding"):
        command.add_argument(f"--{field}-readback", required=True, type=Path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    bootstrap = commands.add_parser("account", help="render the unprivileged qualification service account")
    bootstrap.add_argument("namespace")
    bootstrap.add_argument("service_account")
    for name in ("names", "guard", "access", "probe", "webhook-patch"):
        command = commands.add_parser(name)
        command.add_argument("enrollment", type=Path)
        if name in ("access", "webhook-patch"):
            add_guard_arguments(command)
        if name == "webhook-patch":
            for field in ("role", "role-binding", "webhook"):
                command.add_argument(f"--{field}-readback", required=True, type=Path)
            command.add_argument("--guard-probe-audit", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "account":
        result = account(args.namespace, args.service_account)
    else:
        enrollment = Enrollment.read(args.enrollment)
        if args.command == "names":
            result = {"guard": enrollment.name, "auditAnnotation": enrollment.name + "/" + AUDIT_KEY}
        elif args.command == "guard":
            result = list_resources(policy(enrollment), binding(enrollment))
        elif args.command == "probe":
            result = probe_object(enrollment)
        else:
            namespace, installed_policy, installed_binding = read_guard_arguments(enrollment, args)
            if args.command == "access":
                result = list_resources(role(enrollment), role_binding(enrollment))
            else:
                verify_access(enrollment, read_object(args.role_readback), read_object(args.role_binding_readback))
                verify_guard_probe(enrollment, installed_policy, installed_binding, read_object(args.guard_probe_audit))
                result = webhook_patch(enrollment, namespace, read_object(args.webhook_readback))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Invalid as err:
        sys.exit(str(err))
    except (OSError, AttributeError, KeyError, TypeError, ValueError):
        sys.exit("unable to verify exact Kubernetes readback")
