"""Synthetic public discovery records for controller Issuer and federation tests."""

from base64 import urlsafe_b64encode
from hashlib import sha256
from shutil import copyfile

NAMESPACE = "prt-iori"
MATERIAL = "/var/run/iori/controller"
KUBERNETES = "/var/run/iori/kubernetes"
KANAME_ISSUER = "https://kaname.prt-kaname.svc.cluster.local:9096"
KANAME_JWKS = "https://kaname-internal.prt-kaname.svc.cluster.local:9097"
IORI_ORIGIN = "https://iori-api-private.prt-iori.svc.cluster.local:9443"
SERVER_SPKI = sha256(b"Kaname server").hexdigest()
APISERVER_CALLER = "spiffe://iori-kind.local/kubernetes/kube-apiserver"
SERVER_CA = "-----BEGIN CERTIFICATE-----\nU2VydmVyIENB\n-----END CERTIFICATE-----\n"
CLIENT_CA = "-----BEGIN CERTIFICATE-----\nQ2xpZW50IENB\n-----END CERTIFICATE-----\n"
EXTERNAL_CA = "-----BEGIN CERTIFICATE-----\nRXh0ZXJuYWwgQ0E=\n-----END CERTIFICATE-----\n"
ISSUED_EGRESS = [
    {"namespace": "prt-kaname", "podLabels": {"app": "kaname"}, "port": port} for port in (9096, 9097)
]
WORKLOAD_EGRESS = [
    {"namespace": "prt-iori", "port": 9443,
     "podLabels": {"app.kubernetes.io/name": "iori-api", "app.kubernetes.io/instance": "iori-api"}},
    {"namespace": "prt-zot", "port": 5000,
     "podLabels": {"app.kubernetes.io/name": "zot", "app.kubernetes.io/instance": "zot"}},
]
WAL_CALLER = {"uri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy",
              "spkiSha256": sha256(b"iori-controller-to-proxy-client").hexdigest()}


def controller_only_chart(chart, destination):
    templates = destination / "templates"
    (templates / "wal").mkdir(parents=True)
    for name in ("Chart.yaml", "values.yaml"):
        copyfile(chart / name, destination / name)
    for template in (chart / "templates").glob("*.tpl"):
        copyfile(template, templates / template.name)
    for name in ("assignment-controller.yaml", "native-workload-runtime-class.yaml", "postgresql.yaml"):
        copyfile(chart / "templates" / name, templates / name)
    for template in (chart / "templates" / "wal").glob("*.tpl"):
        copyfile(template, templates / "wal" / template.name)


def peer(origin, uri, leaf, ca="backend-servers-ca.crt"):
    return {"origin": origin, "peerUri": uri, "tls": {
        "caFile": f"{MATERIAL}/{ca}", "certificateFile": f"{MATERIAL}/{leaf}.crt", "keyFile": f"{MATERIAL}/{leaf}.key",
    }}


def federation(kube_origin="https://kubernetes.default.svc", kube_issuer="https://kubernetes.default.svc.cluster.local"):
    return {
        "issuance": {"origin": KANAME_ISSUER, "caFile": f"{MATERIAL}/kaname-ca.crt", "spkiSha256": SERVER_SPKI},
        "jwks": {"origin": KANAME_JWKS, "caFile": f"{MATERIAL}/kaname-ca.crt", "spkiSha256": SERVER_SPKI},
        "clientId": "soc0123456789abcdefg", "trustExpiresAt": "2035-01-01T00:00:00Z", "maxTokenTtl": "5m",
        "kubernetes": {"origin": kube_origin, "issuer": kube_issuer, "serviceAccount": "iori-controller",
                       "caFile": f"{KUBERNETES}/ca.crt", "tokenFile": f"{KUBERNETES}/token", "timeout": "3s"},
    }


def public_map(documents, namespace, name, data):
    document = {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
        "metadata": {"name": name, "namespace": namespace, "uid": "10000000-1234-4234-8234-000000000000",
                     "labels": {"app.kubernetes.io/managed-by": "Helm"},
                     "annotations": {"meta.helm.sh/release-name": "bao-certificates",
                                     "meta.helm.sh/release-namespace": namespace}},
    }
    documents[f"/api/v1/namespaces/{namespace}/configmaps/{name}"] = document
    return document


def install_public_inputs(documents):
    public_map(documents, "prt-kaname", "kaname-server-public", {"kaname-server.spki.sha256": SERVER_SPKI})
    public_map(documents, NAMESPACE, "bao-certificates-trust", {
        authority + ".ca.crt": SERVER_CA for authority in (
            "backend-servers", "kaname-server", "native-admission-server", "proxy-client")
    })
    public_map(documents, NAMESPACE, "iori-controller-apiserver-trust", {"ca.crt": CLIENT_CA, "callerUri": APISERVER_CALLER})
    signers = public_map(documents, NAMESPACE, "iori-certificates-public", {
        **{role + ".ed25519": urlsafe_b64encode(sha256(role.encode()).digest()).decode().rstrip("=")
           for role in ("api-route-proof", "vault-projection-proof-signing", "delivery-proof", "workload-owner")},
        **{role + ".spki.sha256": sha256(role.encode()).hexdigest()
           for role in ("iori-api-to-proxy-client", "iori-controller-to-proxy-client",
                        "iori-acl-controller-to-proxy-client", "iori-proxy-internal-client")},
    })
    cluster = {"apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster",
               "metadata": {"name": "iori-postgres", "namespace": NAMESPACE}, "spec": {
                   "bootstrap": {"initdb": {"database": "iori", "owner": "iori_migrate", "secret": {"name": "iori-cnpg-owner"}}},
                   "certificates": {"clientCASecret": "iori-postgres-ca", "serverCASecret": "iori-postgres-ca",
                                    "serverTLSSecret": "tls-iori-postgres-server", "replicationTLSSecret": "tls-iori-postgres-replication-client"},
                   "managed": {"roles": [
                       {"name": role, "login": True, "disablePassword": True, "inRoles": [group]}
                       for role, group in (("iori_api", "iori_runtime"), ("iori_workload_fence", "iori_workload_fence_runtime"),
                                           ("iori_workload_plan", "iori_workload_plan_runtime"))
                   ]},
               }}
    documents["/apis/postgresql.cnpg.io/v1/namespaces/prt-iori/clusters/iori-postgres"] = cluster
    zot = documents["/api/v1/namespaces/prt-zot/configmaps/zot-ca"]
    zot["data"]["ca.crt"] = SERVER_CA
    return signers, cluster


def external_trust(documents, purpose):
    name = {"planOwner": "fixture-plan-owner-trust", "ownerControl": "fixture-owner-control-trust"}[purpose]
    public_map(documents, NAMESPACE, name, {"ca.crt": EXTERNAL_CA})
    return {"configMap": name, "caSha256": sha256(EXTERNAL_CA.encode()).hexdigest()}
