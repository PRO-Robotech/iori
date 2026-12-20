# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Admission scenarios for the managed HTTPS owner installed by OpenBao."""

from copy import deepcopy


OWNER = "system:serviceaccount:prt-openbao:iori-managed-https-issuer-owner"
CM = "system:serviceaccount:prt-cert-manager:cert-manager"
IORI = "system:serviceaccount:prt-iori:iori-controller"
GC = "system:serviceaccount:kube-system:generic-garbage-collector"
NS_CONTROLLER = "system:serviceaccount:kube-system:namespace-controller"
TENANT = "system:serviceaccount:acc0123456789abcdefg:iap-0123456789abcdefg"
ACCOUNT = "acc0123456789abcdefg"
ROUTE = "iori-web-" + "a" * 32
ISSUER = "bao-" + ROUTE
ORIGIN = "https://openbao.prt-openbao.svc.cluster.local:8200"
NS_UID = "00000000-0000-4000-8000-000000000001"
UID = "00000000-0000-4000-8000-000000000002"
OTHER_UID = "00000000-0000-4000-8000-000000000003"
G_RBAC = "rbac.authorization.k8s.io"
G_CERT = "cert-manager.io"


def metadata(name, owner_kind="Deployment"):
    return {
        "name": name, "namespace": ACCOUNT, "uid": UID, "resourceVersion": "187",
        "annotations": {
            "iori.pro-robotech.io/route-namespace-uid": NS_UID,
            "iori.pro-robotech.io/route-issuer-attempt": OTHER_UID,
        },
        "ownerReferences": [{"apiVersion": "apps/v1", "kind": owner_kind,
                             "name": "ien-0123456789abcdefg", "uid": OTHER_UID}],
    }


def change(record, *path, value):
    result = deepcopy(record)
    field = result
    for key in path[:-1]:
        field = field[key]
    field[path[-1]] = value
    return result


def fixtures():
    role = {"metadata": metadata(ROUTE), "rules": [{
        "apiGroups": [""], "resources": ["serviceaccounts/token"],
        "resourceNames": [ROUTE], "verbs": ["create"],
    }]}
    binding = {"metadata": metadata(ROUTE),
               "roleRef": {"apiGroup": G_RBAC, "kind": "Role", "name": ROUTE},
               "subjects": [{"kind": "ServiceAccount", "namespace": "prt-cert-manager", "name": "cert-manager"}]}
    account = {"metadata": metadata(ROUTE), "automountServiceAccountToken": False}
    issuer = {"metadata": metadata(ISSUER), "spec": {"vault": {
        "server": ORIGIN, "namespace": "iori-managed-https", "caBundle": "cHVibGljLWNh",
        "path": "pki-managed-https/sign/" + ACCOUNT + "-" + ROUTE,
        "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-managed-https", "role": ISSUER,
                                "serviceAccountRef": {"name": ROUTE}}},
    }}}
    token = {"spec": {"audiences": ["vault://" + ACCOUNT + "/" + ISSUER, ORIGIN], "expirationSeconds": 600}}
    owner_token = {"spec": {"audiences": ["iori://kind/iori-managed-https-issuer-owner"],
                            "expirationSeconds": 600, "boundObjectRef": {
                                "apiVersion": "v1", "kind": "Pod",
                                "name": "iori-managed-https-issuer-owner-pod", "uid": UID,
                            }}}
    issuer_ref = {"kind": "Issuer", "group": G_CERT, "name": ISSUER}
    certificate = {"metadata": {"name": ROUTE + "-tls"}, "spec": {
        "issuerRef": issuer_ref, "secretName": ROUTE + "-tls", "dnsNames": [ROUTE + ".prt-envoy.svc.cluster.local"],
    }}
    cert_request = {"metadata": {"name": "signed-request", "ownerReferences": [
        {"apiVersion": G_CERT + "/v1", "kind": "Certificate", "name": ROUTE + "-tls", "uid": UID}]},
        "spec": {"issuerRef": issuer_ref}}
    legacy_secret = {"metadata": {"name": "legacy", "annotations": {"kubernetes.io/service-account.name": ROUTE}},
                     "type": "kubernetes.io/service-account-token"}
    pod = {"metadata": {"name": "ordinary"}, "spec": {"serviceAccountName": "iap-0123456789abcdefg"}}
    opts = {"preconditions": {"uid": UID, "resourceVersion": "187"}}

    def case(description, resource, actor, obj, allow, *, group="", namespace=ACCOUNT,
             operation="CREATE", old=None, options=None, subresource="", name=None, groups=None, ns_uid=NS_UID):
        return {
            "description": description, "want": allow,
            "request": {"resource": {"group": group, "version": "v1", "resource": resource},
                        "operation": operation, "namespace": namespace, "subResource": subresource,
                        "name": name if name is not None else (obj or old or {}).get("metadata", {}).get("name", ""),
                        "userInfo": {"username": actor, "groups": groups or []}, "options": options},
            "object": obj, "old": old, "namespaceUid": ns_uid,
        }

    for resource, group, obj in (("serviceaccounts", "", account), ("roles", G_RBAC, role),
                                 ("rolebindings", G_RBAC, binding), ("issuers", G_CERT, issuer)):
        yield case(f"owner creates exact {resource}", resource, OWNER, obj, True, group=group)
        yield case(f"tenant cannot precreate {resource}", resource, TENANT, obj, False, group=group)
        yield case(f"owner has no arbitrary {resource} CREATE", resource, OWNER,
                   change(obj, "metadata", "name", value="other"), False, group=group)
        yield case(f"owner cannot update {resource}", resource, OWNER, obj, False,
                   group=group, old=obj, operation="UPDATE")
        yield case(f"tenant cannot update {resource}", resource, TENANT, obj, False,
                   group=group, old=obj, operation="UPDATE")
        yield case(f"owner deletes pinned {resource}", resource, OWNER, None, True,
                   group=group, old=obj, operation="DELETE", options=opts)
        yield case(f"owner cannot delete new lifetime of {resource}", resource, OWNER, None, False,
                   group=group, old=obj, operation="DELETE",
                   options=change(opts, "preconditions", "uid", value=OTHER_UID))
        yield case(f"owner DELETE needs resourceVersion for {resource}", resource, OWNER, None, False,
                   group=group, old=obj, operation="DELETE", options={"preconditions": {"uid": UID}})
        yield case(f"garbage collector deletes {resource}", resource, GC, None, True,
                   group=group, old=obj, operation="DELETE")
        yield case(f"namespace controller removes {resource}", resource, NS_CONTROLLER, None, True,
                   group=group, old=obj, operation="DELETE")
        yield case(f"tenant cannot delete {resource}", resource, TENANT, None, False,
                   group=group, old=obj, operation="DELETE", options=opts)

    yield case("account cannot outlive its namespace", "serviceaccounts", OWNER, account, False, ns_uid=OTHER_UID)
    yield case("account requires Pod token automount=false", "serviceaccounts", OWNER,
               change(account, "automountServiceAccountToken", value=True), False)
    yield case("system ServiceAccount stays independent", "serviceaccounts", "platform-admin",
               {"metadata": {"name": "openbao"}}, True, namespace="prt-openbao")
    yield case("administrator role cannot be escalated", "roles", OWNER,
               change(role, "rules", 0, "resources", value=["*"]), False, group=G_RBAC)
    yield case("token permission cannot use a different identity", "roles", OWNER,
               change(role, "rules", 0, "resourceNames", value=["other"]), False, group=G_RBAC)
    yield case("owner cannot bind the route Role to a tenant", "rolebindings", OWNER,
               change(binding, "subjects", 0, "name", value="tenant"), False, group=G_RBAC)
    yield case("tenant cannot alias the managed Role in a RoleBinding", "rolebindings", TENANT,
               change(binding, "metadata", "name", value="alias"), False, group=G_RBAC)
    yield case("tenant cannot attach a route ServiceAccount to another Role", "rolebindings", TENANT,
               {"metadata": {"name": "other"}, "roleRef": {"kind": "ClusterRole", "name": "view"},
                "subjects": [{"kind": "ServiceAccount", "name": ROUTE, "namespace": ACCOUNT}]}, False, group=G_RBAC)
    yield case("ordinary RoleBinding is unchanged", "rolebindings", TENANT,
               {"metadata": {"name": "other"}, "roleRef": {"kind": "ClusterRole", "name": "view"},
                "subjects": [{"kind": "ServiceAccount", "name": "application", "namespace": ACCOUNT}]}, True, group=G_RBAC)
    for field, value in (("namespace", "other"), ("path", "pki-root/sign/other"), ("server", "https://other.example"),
                         ("serverName", "other.example"), ("caBundle", ""), ("caBundleSecretRef", {"name": "other"})):
        yield case(f"vault denies alternative {field}", "issuers", OWNER,
                   change(issuer, "spec", "vault", field, value=value), False, group=G_CERT)
    yield case("issuer denies token Secret authentication", "issuers", OWNER,
               change(issuer, "spec", "vault", "auth", "tokenSecretRef", value={"name": "other"}), False, group=G_CERT)
    yield case("issuer denies additional token audience", "issuers", OWNER,
               change(issuer, "spec", "vault", "auth", "kubernetes", "serviceAccountRef", "audiences", value=["extra"]),
               False, group=G_CERT)
    yield case("tenant issuer cannot use managed identity under another name", "issuers", TENANT,
               change(issuer, "metadata", "name", value="other"), False, group=G_CERT)
    yield case("ClusterIssuer cannot use a route signing identity", "clusterissuers", OWNER,
               issuer, False, group=G_CERT, namespace="")
    yield case("ClusterIssuer cannot reuse a reserved name", "clusterissuers", "platform-admin",
               {"metadata": {"name": ISSUER}, "spec": {"selfSigned": {}}}, False, group=G_CERT, namespace="")
    yield case("cert-manager reports issuer status", "issuers", CM, issuer, True,
               group=G_CERT, old=issuer, operation="UPDATE", subresource="status")
    yield case("tenant cannot forge issuer status", "issuers", TENANT, issuer, False,
               group=G_CERT, old=issuer, operation="UPDATE", subresource="status")
    yield case("cert-manager requests its exact token", "serviceaccounts", CM, token, True, subresource="token", name=ROUTE)
    yield case("tenant cannot request the token even with matching audiences", "serviceaccounts", TENANT, token, False,
               subresource="token", name=ROUTE)
    yield case("token cannot use another route audience", "serviceaccounts", CM,
               change(token, "spec", "audiences", value=[ORIGIN, "vault://" + ACCOUNT + "/other"]), False,
               subresource="token", name=ROUTE)
    yield case("token cannot carry additional authorities", "serviceaccounts", CM,
               change(token, "spec", "audiences", value=[*token["spec"]["audiences"], "kubernetes"]), False,
               subresource="token", name=ROUTE)
    yield case("token cannot omit the Vault server", "serviceaccounts", CM,
               change(token, "spec", "audiences", value=token["spec"]["audiences"][:1]), False,
               subresource="token", name=ROUTE)
    yield case("route cannot use the owner token window", "serviceaccounts", "system:node:iori-worker",
               owner_token, False, subresource="token", name=ROUTE, groups=["system:nodes"])
    yield case("cert-manager cannot bind the route token to an object", "serviceaccounts", CM,
               change(token, "spec", "boundObjectRef", value=owner_token["spec"]["boundObjectRef"]), False,
               subresource="token", name=ROUTE)
    yield case("cert-manager cannot request an empty object binding", "serviceaccounts", CM,
               change(token, "spec", "boundObjectRef", value={}), False, subresource="token", name=ROUTE)
    yield case("token cannot request extra attestations", "serviceaccounts", CM,
               change(token, "spec", "attestations", value={"example.test/extra": ["value"]}), False,
               subresource="token", name=ROUTE)
    yield case("token cannot extend its lifetime", "serviceaccounts", CM,
               change(token, "spec", "expirationSeconds", value=3600), False, subresource="token", name=ROUTE)
    yield case("unrelated token requests remain in their existing lane", "serviceaccounts", IORI,
               token, True, subresource="token", name="iori-controller", namespace="prt-iori")
    yield case("kubelet projects the Pod-bound owner token", "serviceaccounts", "system:node:iori-worker", owner_token, True,
               namespace="prt-openbao", subresource="token", name="iori-managed-https-issuer-owner", groups=["system:nodes"])
    yield case("ordinary caller cannot mint owner's token", "serviceaccounts", TENANT, owner_token, False,
               namespace="prt-openbao", subresource="token", name="iori-managed-https-issuer-owner")
    yield case("tenant Pod cannot use the route ServiceAccount", "pods", TENANT,
               change(pod, "spec", "serviceAccountName", value=ROUTE), False)
    yield case("deprecated Pod ServiceAccount alias is guarded", "pods", TENANT,
               change(pod, "spec", "serviceAccount", value=ROUTE), False)
    yield case("ephemeral container update cannot use a route ServiceAccount", "pods", IORI,
               change(pod, "spec", "serviceAccountName", value=ROUTE), False,
               old=pod, operation="UPDATE", subresource="ephemeralcontainers")
    yield case("ordinary workload Pod remains authorized by its normal policy", "pods", IORI, pod, True)
    yield case("legacy token cannot reference route ServiceAccount", "secrets", TENANT, legacy_secret, False)
    yield case("legacy token cannot reference owner ServiceAccount", "secrets", TENANT,
               change(legacy_secret, "metadata", "annotations", "kubernetes.io/service-account.name",
                      value="iori-managed-https-issuer-owner"), False, namespace="prt-openbao")
    yield case("namespace controller may remove a preexisting legacy token", "secrets", NS_CONTROLLER, None, True,
               old=legacy_secret, operation="DELETE")
    yield case("cert-manager TLS Secret remains valid", "secrets", CM,
               {"metadata": {"name": ROUTE + "-tls"}, "type": "kubernetes.io/tls"}, True)
    yield case("assignment controller creates managed Certificate", "certificates", IORI, certificate, True, group=G_CERT)
    yield case("tenant cannot ask cert-manager to sign the route", "certificates", TENANT, certificate, False, group=G_CERT)
    yield case("manual CertificateRequest cannot call managed issuer", "certificaterequests", TENANT,
               cert_request, False, group=G_CERT)
    yield case("cert-manager creates the corresponding CertificateRequest", "certificaterequests", CM,
               cert_request, True, group=G_CERT)
