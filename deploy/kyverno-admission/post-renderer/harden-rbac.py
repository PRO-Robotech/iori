#!/usr/bin/python3
"""Narrow one permission in a rendered Kyverno 3.10.0 release."""

import argparse
from copy import deepcopy
import json
import re
import sys

import yaml


SERVICE_ACCOUNT = "kyverno-admission-controller"
GROUP = "admissionregistration.k8s.io"
RESOURCE = "validatingwebhookconfigurations"
BULK = "deletecollection"
VERBS = ["create", "delete", "get", "list", "patch", "update", "watch", BULK]
RULE = {
    "apiGroups": [GROUP],
    "resources": [
        "mutatingwebhookconfigurations", RESOURCE,
        "validatingadmissionpolicies", "validatingadmissionpolicybindings",
        "mutatingadmissionpolicies", "mutatingadmissionpolicybindings",
    ],
    "verbs": VERBS,
}
VIEW_SELECTOR = {"matchLabels": {"rbac.authorization.k8s.io/aggregate-to-view": "true"}}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def objects(stream):
    return [(fragment, yaml.load(fragment, Loader=yaml.CSafeLoader))
            for fragment in re.split(r"(?m)(?=^---[ \t]*$)", stream)]


def matches(selector, labels):
    if any(labels.get(key) != value for key, value in selector.get("matchLabels", {}).items()):
        return False
    for match in selector.get("matchExpressions", []):
        key, operator = match["key"], match["operator"]
        values = match.get("values", [])
        if operator == "In":
            if labels.get(key) not in values:
                return False
        elif operator == "NotIn":
            if labels.get(key) in values:
                return False
        elif operator == "Exists":
            if key not in labels:
                return False
        elif operator == "DoesNotExist":
            if key in labels:
                return False
        else:
            raise ValueError(f"Unsupported ClusterRole selection operator {operator}")
    return True


def matches_subject(binding, subject, namespace, identity, groups):
    kind, name = subject["kind"], subject["name"]
    return (
        kind == "ServiceAccount" and name == SERVICE_ACCOUNT
        and subject.get("namespace", binding["metadata"].get("namespace")) == namespace
        or kind == "User" and name == identity
        or kind == "Group" and name in groups
    )


def permits(rule, resource, verb, name=""):
    return (
        (GROUP in rule.get("apiGroups", []) or "*" in rule.get("apiGroups", []))
        and (resource in rule.get("resources", []) or "*" in rule.get("resources", []))
        and (verb in rule.get("verbs", []) or "*" in rule.get("verbs", []))
        and (not rule.get("resourceNames") or name in rule["resourceNames"])
    )


def census(documents, namespace):
    identity = f"system:serviceaccount:{namespace}:{SERVICE_ACCOUNT}"
    groups = {"system:authenticated", "system:serviceaccounts", f"system:serviceaccounts:{namespace}"}
    docs = [doc for _, doc in documents if isinstance(doc, dict)]
    cluster_roles = {}
    for doc in docs:
        if doc.get("kind") == "ClusterRole":
            name = doc["metadata"]["name"]
            require(name not in cluster_roles, f"Duplicate ClusterRole {name}")
            cluster_roles[name] = doc
    # The pinned Kubernetes bootstrap view role aggregates read-only built-in rules
    # and matching rendered roles. External and wildcard sources are never inferred.
    cluster_roles.setdefault("view", {
        "metadata": {"name": "view"},
        "aggregationRule": {"clusterRoleSelectors": [VIEW_SELECTOR]},
    })
    targets = []
    scoped_bindings = []
    for doc in docs:
        if doc.get("kind") not in ("ClusterRoleBinding", "RoleBinding"):
            continue
        if not any(matches_subject(doc, subject, namespace, identity, groups) for subject in doc.get("subjects", [])):
            continue
        if doc["kind"] == "ClusterRoleBinding":
            require(doc["roleRef"]["kind"] == "ClusterRole", "Unexpected cluster role binding kind")
            targets.append((doc["metadata"]["name"], doc["roleRef"]["name"]))
        else:
            scoped_bindings.append(f"{doc['metadata']['namespace']}/{doc['metadata']['name']}")
    require(bool(targets), f"No ClusterRoleBindings for {identity}")

    effective = {}
    visited = set()

    def visit(name):
        if name in visited:
            return
        visited.add(name)
        require(name in cluster_roles, f"Unresolved ClusterRole {name} for {identity}")
        role = cluster_roles[name]
        for index, rule in enumerate(role.get("rules") or []):
            effective[(name, index)] = rule
        for selector in (role.get("aggregationRule") or {}).get("clusterRoleSelectors", []):
            for child, child_role in cluster_roles.items():
                if matches(selector, child_role["metadata"].get("labels", {})):
                    visit(child)

    for _, target in targets:
        visit(target)

    def holding(verb, resource=RESOURCE, name=""):
        return [
            {"role": role, "ruleIndex": index, "rule": rule}
            for (role, index), rule in effective.items() if permits(rule, resource, verb, name)
        ]

    stock_resources = {resource: [
        verb for verb in VERBS if holding(verb, resource, "sample-resource" if verb == "delete" else "")
    ] for resource in RULE["resources"]}
    display_groups = sorted(groups)
    return {
        "identity": identity, "groups": display_groups, "clusterRoleBindings": targets,
        "namespaceRoleBindings": scoped_bindings, "reachableClusterRoles": sorted(visited),
        "collectionDeleteGrants": holding(BULK),
        "wildcardCollectionDeleteGrants": [
            grant for grant in holding(BULK)
            if any("*" in grant["rule"].get(field, []) for field in ("apiGroups", "resources", "verbs"))
        ],
        "verbsByAdmissionRegistrationResource": stock_resources,
    }


def overlay(stream, release, namespace):
    role_name = f"{release}:admission-controller:core"
    before_docs = objects(stream)
    indexes = [index for index, (_, doc) in enumerate(before_docs)
               if isinstance(doc, dict) and doc.get("kind") == "ClusterRole"
               and doc.get("metadata", {}).get("name") == role_name]
    require(len(indexes) == 1, f"Expected one core ClusterRole {role_name}, found {len(indexes)}")
    [index] = indexes
    fragment, role = before_docs[index]
    require(role["apiVersion"] == "rbac.authorization.k8s.io/v1"
            and role["metadata"]["labels"]["helm.sh/chart"] == "kyverno-3.10.0"
            and role["metadata"]["labels"]["app.kubernetes.io/instance"] == release,
            "Wrong chart or core ClusterRole API")
    before = census(before_docs, namespace)
    require(len(before["collectionDeleteGrants"]) == 1
            and before["collectionDeleteGrants"][0]["role"] == role_name
            and before["collectionDeleteGrants"][0]["rule"] == RULE,
            "Expected one exact collection-delete grant and no alternate path")

    expected = deepcopy(role)
    grant_index = before["collectionDeleteGrants"][0]["ruleIndex"]
    target = expected["rules"][grant_index]
    target["resources"].remove(RESOURCE)
    expected["rules"].insert(grant_index + 1, {
        "apiGroups": [GROUP], "resources": [RESOURCE], "verbs": VERBS[:-1],
    })
    source_header = "".join(line for line in fragment.splitlines(keepends=True)
                            if line.startswith(("# Source: ", "---")))
    fragment = source_header + yaml.safe_dump(expected, sort_keys=False)
    after_docs = before_docs[:index] + [(fragment, expected)] + before_docs[index + 1:]
    after = census(after_docs, namespace)
    before_verbs = deepcopy(before["verbsByAdmissionRegistrationResource"])
    before_verbs[RESOURCE].remove(BULK)
    require(not after["collectionDeleteGrants"] and not after["wildcardCollectionDeleteGrants"]
            and after["verbsByAdmissionRegistrationResource"] == before_verbs,
            "Effective permissions changed outside the intended single grant")
    return "".join(text for text, _ in after_docs), before, after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", default="iori-kyverno")
    parser.add_argument("--namespace", default="kyverno")
    parser.add_argument("--receipt", help="Optional file for the before/after effective grant census")
    args = parser.parse_args()
    try:
        transformed, before, after = overlay(sys.stdin.read(), args.release, args.namespace)
        if args.receipt:
            with open(args.receipt, "w", encoding="utf-8") as output:
                json.dump({"removedGrantCount": 1, "before": before, "after": after},
                          output, indent=2, sort_keys=True)
                output.write("\n")
        sys.stdout.write(transformed)
    except (KeyError, ValueError, yaml.YAMLError) as failure:
        parser.exit(1, f"Kyverno RBAC overlay rejected the render: {failure}\n")


if __name__ == "__main__":
    main()
