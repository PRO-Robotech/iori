# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit

import yaml

from test_postgresql_tls import helm, resources, SOURCE


DIGEST = "a" * 64
ADAPTER_IMAGE = f"fixture.test/iori-adapter@sha256:{DIGEST}"
AGENT_IMAGE = (
    "172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:"
    "b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
)
NAMESPACE = "/api/v1/namespaces/prt-kaname"
OPENBAO_CA = "/api/v1/namespaces/prt-openbao/configmaps/openbao-ca"
BOOTSTRAP_PUBLIC = f"{NAMESPACE}/configmaps/bao-certificates-public"
TLS_TRUST = f"{NAMESPACE}/configmaps/bao-certificates-trust"
CERTIFICATE = "/apis/cert-manager.io/v1/namespaces/prt-kaname/certificates"
POSTGRES_CA = {"name": "bao-certificates-trust", "items": [{"key": "kaname-postgres.ca.crt", "path": "ca.crt"}]}
POSTGRES_CERTS = {
    "replication": "streaming_replica",
    "migrator": "kaname_migrator",
    "runtime": "kaname_runtime",
    "role-writer": "kaname_role_writer",
}


def configmap(namespace, name, release, data):
    return {
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
        "metadata": {
            "name": name, "namespace": namespace, "uid": "fixture-public-configmap",
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": namespace},
        },
    }


def pem(label):
    return f"-----BEGIN CERTIFICATE-----\n{label}\n-----END CERTIFICATE-----\n"


def certificate(role, usages, *, certificate_name=None, **fields):
    secret_name = f"tls-{role}"
    name = certificate_name or secret_name
    return {
        "apiVersion": "cert-manager.io/v1", "kind": "Certificate",
        "metadata": {"name": name, "namespace": "prt-kaname", "uid": "fixture-certificate", "generation": 1},
        "spec": {"secretName": secret_name, "usages": usages,
                 "issuerRef": {"group": "cert-manager.io", "kind": "Issuer", "name": f"bao-{role}"}, **fields},
        "status": {"notBefore": "2000-01-01T00:00:00Z", "notAfter": "2099-01-01T00:00:00Z",
                   "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}]},
    }


def fixture_documents():
    groups = []
    for group in ("apps", "cert-manager.io", "postgresql.cnpg.io", "rbac.authorization.k8s.io"):
        version = {"groupVersion": f"{group}/v1", "version": "v1"}
        groups.append({"name": group, "versions": [version], "preferredVersion": version})
    documents = {
        "/api": {"kind": "APIVersions", "versions": ["v1"]},
        "/apis": {"kind": "APIGroupList", "groups": groups},
        "/version": {"major": "1", "minor": "36", "gitVersion": "v1.36.1"},
    }
    for paths, resources_ in {
        "/api/v1": [("configmaps", "ConfigMap", True), ("secrets", "Secret", True),
                    ("persistentvolumes", "PersistentVolume", False), ("persistentvolumeclaims", "PersistentVolumeClaim", True),
                    ("serviceaccounts", "ServiceAccount", True), ("services", "Service", True)],
        "/apis/apps/v1": [("deployments", "Deployment", True)],
        "/apis/cert-manager.io/v1": [("certificates", "Certificate", True)],
        "/apis/postgresql.cnpg.io/v1": [("clusters", "Cluster", True), ("databases", "Database", True),
                                        ("databaseroles", "DatabaseRole", True)],
        "/apis/rbac.authorization.k8s.io/v1": [("roles", "Role", True), ("rolebindings", "RoleBinding", True)],
    }.items():
        documents[paths] = {"kind": "APIResourceList", "groupVersion": paths.split("/", 2)[2], "resources": [
            {"name": name, "kind": kind, "namespaced": namespaced, "verbs": ["get", "list"]}
            for name, kind, namespaced in resources_
        ]}
    federation = json.dumps({
        "issuer": "https://kubernetes.default.svc.cluster.local", "keyAlgorithm": "RS256",
        "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        "module": "iori-controller-installation", "accountId": "acc1a18042d81fb438d6",
        "serviceAccountName": "kacho-iori-controller", "subject": "system:serviceaccount:prt-iori:iori-controller",
        "audience": "https://iori-api-private.prt-iori.svc.cluster.local:9443", "clientId": "soc" + "a" * 17,
        "expiresAt": int(datetime.now(timezone.utc).timestamp()) + 3600,
    }, separators=(",", ":"))
    documents.update({
        f"{NAMESPACE}/configmaps/iori-kind-identity": configmap("prt-kaname", "iori-kind-identity", "iori-kind-identity", {
            "initial-federation.json": federation, "initial-federation.sha256": sha256(federation.encode()).hexdigest(),
            "signer.kid": "A" * 43,
        }),
        BOOTSTRAP_PUBLIC: configmap("prt-kaname", "bao-certificates-public", "bao-certificates", {"bootstrap-public.sha256": DIGEST}),
        OPENBAO_CA: configmap("prt-openbao", "openbao-ca", "openbao-materials", {"ca.crt": pem("QkFP")}),
        TLS_TRUST: configmap("prt-kaname", "bao-certificates-trust", "bao-certificates", {
            "root.crt": pem("Uk9PVA=="), "kaname-internal.ca.crt": pem("SU5URVJOQUw="),
            "kaname-server.ca.crt": pem("U0VSVkVS"), "kaname-login-edge.ca.crt": pem("TE9HSU4="),
            "kaname-postgres.ca.crt": pem("UE9TVEdSRVM="),
        }),
        f"{NAMESPACE}/persistentvolumeclaims": {"apiVersion": "v1", "kind": "PersistentVolumeClaimList", "items": []},
        "/api/v1/persistentvolumes": {"apiVersion": "v1", "kind": "PersistentVolumeList", "items": []},
        f"{CERTIFICATE}/tls-kaname-server": certificate("kaname-server", ["digital signature", "server auth"],
            dnsNames=["kaname.prt-kaname.svc.cluster.local", "kaname-internal.prt-kaname.svc.cluster.local"],
            uris=["spiffe://kaname.local/ns/prt-kaname/sa/kaname"]),
        f"{CERTIFICATE}/tls-kaname-client": certificate("kaname-client", ["digital signature", "client auth"],
            uris=["spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname"]),
        f"{CERTIFICATE}/tls-envoy-to-kaname-client": certificate("kaname-login-edge", ["digital signature", "client auth"],
            certificate_name="tls-envoy-to-kaname-client",
            uris=["spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"]),
        f"{CERTIFICATE}/tls-kaname-bootstrap-signer": certificate("kaname-bootstrap-signer", ["digital signature"],
            privateKey={"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Never"}),
    })
    postgres_dns = [f"kaname-postgres-{service}{suffix}" for service in ("rw", "ro", "r")
                    for suffix in ("", ".prt-kaname", ".prt-kaname.svc", ".prt-kaname.svc.cluster.local")]
    documents[f"{CERTIFICATE}/tls-kaname-postgres-server"] = certificate(
        "kaname-postgres-server", ["digital signature", "server auth"], dnsNames=postgres_dns)
    for role, name in POSTGRES_CERTS.items():
        certificate_name = f"tls-kaname-to-postgres-{role}-client"
        documents[f"{CERTIFICATE}/{certificate_name}"] = certificate(
            f"kaname-postgres-{role}", ["digital signature", "client auth"], certificate_name=certificate_name, commonName=name)
    return documents


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        self.server.requests.append(path)
        doc = self.server.docs.get(path)
        self.send_response(200 if doc is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(doc if doc is not None else {
            "apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404,
        }).encode())

    def log_message(self, *_):
        pass


class KindBaoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory(prefix="kaname-bao-test.")
        cls.addClassCleanup(scratch.cleanup)
        work = Path(scratch.name)
        metadata = yaml.safe_load((SOURCE / "Chart.yaml").read_text())
        cls.chart = Path(os.environ.get("KANAME_INSTALLATION_CHART")
                         or SOURCE.parent / "helm" / f'{metadata["name"]}-{metadata["version"]}.tgz')
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        worker = Thread(target=cls.server.serve_forever, daemon=True)
        worker.start()
        cls.addClassCleanup(worker.join)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        cls.kubeconfig = work / "kubeconfig"
        cls.kubeconfig.write_text(yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
            "clusters": [{"name": "fixture", "cluster": {"server": f"http://127.0.0.1:{cls.server.server_port}"}}],
            "contexts": [{"name": "fixture", "context": {"cluster": "fixture", "user": "fixture"}}],
            "users": [{"name": "fixture", "user": {}}],
        }))
        cls.kubeconfig.chmod(0o600)
        cls.values = work / "values.yaml"
        cls.values.write_text(yaml.safe_dump({
            "publication": {"adapterImage": ADAPTER_IMAGE, "manifests": {"test.iam.yaml": "fixture authority delivery"}},
            "kaname": {"image": f"fixture.test/kaname@sha256:{DIGEST}",
                       "moduleManifests": {"configMaps": [{"name": "kaname-authority-delivery", "keys": ["test.iam.yaml"]}]}},
        }))

    def setUp(self):
        self.server.docs = fixture_documents()
        self.server.requests = []

    def render(self, *args):
        return helm("kaname", self.chart, "prt-kaname", "--dry-run=server", "--disable-openapi-validation",
                    "--kubeconfig", str(self.kubeconfig), "-f", str(SOURCE.parent / "kind-kaname.yaml"),
                    "-f", str(self.values), *args)

    def test_workload_audience_is_scoped_to_machine_credentials(self):
        profile = yaml.safe_load((SOURCE.parent / "kind-kaname.yaml").read_text())["kaname"]["authn"]
        workload = "https://openbao.prt-openbao.svc.cluster.local:8200/workload"
        self.assertEqual(profile["clientToken"]["allowedAudiences"].split(",").count(workload), 1)
        self.assertNotIn(workload, profile["interactiveClient"]["allowedAudiences"])

    def test_separates_secrets_tokens_and_tls_trust(self):
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        docs = {(doc["kind"], doc["metadata"]["name"]): doc for doc in resources(rendered)}
        self.assertNotIn("Secret", {doc["kind"] for doc in docs.values()})
        self.assertFalse(any("/secrets/" in path for path in self.server.requests))
        spec = docs["Deployment", "kaname"]["spec"]["template"]["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["serviceAccountName"], "kaname")
        self.assertFalse(docs["ServiceAccount", "kaname"]["automountServiceAccountToken"])
        self.assertEqual(docs["RoleBinding", "kaname-publication-receipt"]["subjects"], [
            {"kind": "ServiceAccount", "name": "kaname", "namespace": "prt-kaname"},
        ])
        for name in ("runAsUser", "runAsGroup", "fsGroup"):
            self.assertEqual(spec["securityContext"][name], 65532)
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        containers = {container["name"]: container for container in spec["initContainers"] + spec["containers"]}
        mounts = {container["name"]: {mount["name"]: mount for mount in container.get("volumeMounts", [])}
                  for container in containers.values()}
        self.assertEqual(volumes["bao-agent-auth"]["projected"]["sources"], [{"serviceAccountToken": {
            "audience": "iori://kind/kaname-reader", "path": "token", "expirationSeconds": 600,
        }}, {"configMap": {"name": "bao-agent-keys-state", "items": [{"key": "phase", "path": "phase"}]}}])
        self.assertEqual(volumes["bao-keys"]["emptyDir"]["medium"], "Memory")
        for mount, consumers in {
            "bao-agent-auth": ["openbao-agent"], "bao-agent-config": ["openbao-agent"],
            "bao-private-agent-auth": ["openbao-private-agent"],
            "bao-private-agent-config": ["openbao-private-agent"],
            "bao-private": ["openbao-private-agent", "kaname"],
            "receipt-kube": ["claim-receipt", "publish-receipt"], "bao-keys": ["openbao-agent", "kaname"],
            "iori-hook": ["install-kaname-hook", "migrate", "publish-catalog", "complete-publication", "kaname"],
        }.items():
            self.assertCountEqual([name for name, container in mounts.items() if mount in container], consumers)
        for mount, path in (("bao-keys", "/var/run/kaname/bao-keys"), ("iori-hook", "/var/run/iori/hook")):
            self.assertEqual(mounts["kaname"][mount]["mountPath"], path)
            self.assertTrue(mounts["kaname"][mount]["readOnly"])
        for name in ("migrate", "publish-catalog", "complete-publication", "kaname"):
            self.assertTrue(mounts[name]["iori-hook"]["readOnly"])
        self.assertEqual(containers["install-kaname-hook"]["image"], ADAPTER_IMAGE)
        self.assertEqual(containers["install-kaname-hook"]["args"], ["install-kaname-hook"])
        self.assertEqual(containers["kaname"]["command"], ["/var/run/iori/hook/iori-adapter"])
        self.assertEqual(containers["kaname"]["args"], ["kaname-serve", "serve"])
        variables = {variable["name"]: variable for variable in containers["kaname"]["env"]}
        self.assertNotIn("KANAME_JWKS_ENC_KEY", variables)
        self.assertNotIn("KANAME_SECOND_FACTOR_ENC_KEY", variables)
        self.assertEqual(variables["KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM"]["valueFrom"]["secretKeyRef"], {
            "name": "tls-kaname-bootstrap-signer", "key": "tls.key",
        })
        self.assertIn({"name": "BOOTSTRAP_PUBLIC_KEY_SHA256", "value": DIGEST}, containers["complete-publication"]["env"])
        for volume, secret, key in (("tls-server", "tls-kaname-server", "kaname-server.ca.crt"),
                                    ("tls-client", "tls-kaname-client", "kaname-internal.ca.crt")):
            leaf, trust = volumes[volume]["projected"]["sources"]
            self.assertEqual(leaf["secret"], {"name": secret, "items": [{"key": k, "path": k} for k in ("tls.crt", "tls.key")]})
            self.assertEqual(trust["configMap"], {"name": "bao-certificates-trust", "items": [{"key": key, "path": "ca.crt"}]})
        self.assertEqual(volumes["tls-login-edge-ca"]["configMap"], {
            "name": "bao-certificates-trust", "items": [{"key": "kaname-login-edge.ca.crt", "path": "ca.crt"}],
        })
        agent_config = docs["ConfigMap", "kaname-bao-agent-config"]
        self.assertTrue(agent_config["immutable"])
        self.assertEqual(agent_config["data"]["ca.crt"], self.server.docs[OPENBAO_CA]["data"]["ca.crt"])
        hcl = agent_config["data"]["agent.hcl"]
        self.assertIn("exit_after_auth = true", hcl)
        self.assertNotIn("sink", hcl)
        self.assertEqual(hcl.count('error_on_missing_key = true'), 2)
        self.assertEqual(hcl.count('backup = false'), 2)
        for name in ("jwks-encryption", "second-factor-encryption"):
            self.assertIn(f'contents = "{{{{ with secret \\"platform-secrets/data/prt-kaname/{name}/v1\\" }}}}{{{{ .Data.data.value }}}}{{{{ end }}}}"', hcl)
            self.assertIn(f'destination = "/var/run/kaname/bao-keys/{name}.key"', hcl)

    def test_signing_agent_uses_only_the_private_socket_and_its_own_token(self):
        rendered = self.render()
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        docs = {(doc["kind"], doc["metadata"]["name"]): doc for doc in resources(rendered)}
        spec = docs["Deployment", "kaname"]["spec"]["template"]["spec"]
        agents = {container["name"]: container for container in spec["initContainers"]}
        reader = agents["openbao-agent"]
        signing_agent = agents["openbao-private-agent"]
        self.assertNotIn("restartPolicy", reader)
        self.assertEqual(signing_agent["restartPolicy"], "Always")
        self.assertEqual(reader["image"], AGENT_IMAGE)
        self.assertEqual(signing_agent["image"], reader["image"])
        self.assertEqual(signing_agent["command"], ["/usr/bin/bao"])
        self.assertEqual(signing_agent["args"], ["agent", "-config=/etc/iori/bao-private-agent/agent.hcl"])
        self.assertEqual(signing_agent["securityContext"], {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        })
        self.assertTrue(spec["securityContext"]["runAsNonRoot"])
        self.assertFalse(spec.get("shareProcessNamespace", False))
        self.assertFalse({"ports", "startupProbe", "readinessProbe", "livenessProbe"} & signing_agent.keys())
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        self.assertEqual(volumes["bao-private-agent-auth"]["projected"], {
            "defaultMode": 0o440, "sources": [{"serviceAccountToken": {
                "audience": "iori://kind/kaname-signing", "path": "token", "expirationSeconds": 600,
            }}],
        })
        self.assertEqual(volumes["bao-private-agent-config"]["projected"]["sources"], [
            {"configMap": {"name": "kaname-bao-private-agent-config",
                           "items": [{"key": "agent.hcl", "path": "agent.hcl"}]}},
            {"configMap": {"name": "kaname-bao-agent-config",
                           "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
        ])
        self.assertEqual(volumes["bao-private"]["emptyDir"], {"medium": "Memory", "sizeLimit": "1Mi"})
        self.assertCountEqual(signing_agent["volumeMounts"], [
            {"name": "bao-private-agent-config", "mountPath": "/etc/iori/bao-private-agent", "readOnly": True},
            {"name": "bao-private-agent-auth", "mountPath": "/var/run/iori/bao-private-agent-auth", "readOnly": True},
            {"name": "bao-private", "mountPath": "/var/run/kaname/bao-private"},
        ])
        kaname = next(container for container in spec["containers"] if container["name"] == "kaname")
        self.assertIn({"name": "bao-private", "mountPath": "/var/run/kaname/bao-private", "readOnly": True},
                      kaname["volumeMounts"])
        self.assertEqual(kaname["readinessProbe"]["httpGet"]["path"], "/readyz")
        config = docs["ConfigMap", "kaname-bao-private-agent-config"]
        self.assertTrue(config["immutable"])
        self.assertEqual(set(config["data"]), {"agent.hcl"})
        hcl = config["data"]["agent.hcl"]
        self.assertEqual(hcl.count('listener "'), 1)
        for setting in (
            'log_level = "error"', 'address = "https://openbao.prt-openbao.svc.cluster.local:8200"',
            'ca_cert = "/etc/iori/bao-private-agent/ca.crt"', "tls_skip_verify = false", "num_retries = -1",
            'method "kubernetes"', 'mount_path = "auth/k8s-kind"', 'role = "kaname-signing"',
            'token_path = "/var/run/iori/bao-private-agent-auth/token"', 'use_auto_auth_token = "force"',
            'listener "unix"', 'address = "/var/run/kaname/bao-private/agent.sock"',
            'socket_mode = "0600"', 'socket_user = "65532"', 'socket_group = "65532"',
            "tls_disable = true", "require_request_header = true",
        ):
            self.assertIn(setting, hcl)
        for setting in ("sink ", "cache ", "template ", "exit_after_auth", "enable_quit"):
            self.assertNotIn(setting, hcl)

    def check_postgres_dsn(self, dsn, role):
        uri = urlsplit(dsn)
        self.assertEqual((uri.scheme, uri.hostname, uri.port, uri.path),
                         ("postgres", "kaname-postgres-rw.prt-kaname.svc", 5432, "/kaname"))
        self.assertEqual(uri.username, POSTGRES_CERTS[role])
        self.assertIsNone(uri.password)
        mount = f"/etc/kaname/postgres-tls/{role}"
        self.assertEqual(parse_qs(uri.query), {
            "sslmode": ["verify-full"], "sslrootcert": ["/etc/kaname/postgres-ca/ca.crt"],
            "sslcert": [f"{mount}/tls.crt"], "sslkey": [f"{mount}/tls.key"],
        })

    def test_postgres_certificate_only_contract(self):
        rendered = self.render("--set", "kaname.authorityProtocol.publicationFollower.enabled=true")
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        docs = {(doc["kind"], doc["metadata"]["name"]): doc for doc in resources(rendered)}
        cluster = docs["Cluster", "kaname-postgres"]["spec"]
        self.assertEqual(cluster["bootstrap"]["initdb"]["owner"], "kaname_migrator")
        self.assertEqual(cluster["bootstrap"]["initdb"]["secret"], {"name": "kaname-cnpg-owner"})
        self.assertFalse(cluster["enableSuperuserAccess"])
        database = docs["Database", "kaname-postgres-database"]["spec"]
        self.assertEqual(database["cluster"], {"name": "kaname-postgres"})
        self.assertEqual(database["name"], "kaname")
        self.assertEqual(database["owner"], "kaname_migrator")
        # The binding reconciler and role writer each create temporary
        # staging tables. Neither needs CREATE on the database.
        access = [{"name": "public", "type": "revoke"},
                  {"name": "kaname_runtime", "type": "grant"},
                  {"name": "kaname_role_writer", "type": "grant"}]
        self.assertEqual(database["permissions"], {"connect": access, "temporary": access})
        self.assertEqual(cluster["certificates"], {
            "serverCASecret": "kaname-postgres-ca", "clientCASecret": "kaname-postgres-ca",
            "serverTLSSecret": "tls-kaname-postgres-server", "replicationTLSSecret": "tls-kaname-postgres-replication",
        })
        self.assertEqual(cluster["postgresql"], {
            "pg_hba": [
                "hostssl kaname kaname_migrator,kaname_runtime all cert",
                "hostssl kaname kaname_role_writer all cert map=kaname_writer",
                "host all all all reject",
                "host replication all all reject",
            ],
            "pg_ident": ["kaname_writer kaname_runtime kaname_role_writer",
                         "kaname_writer kaname_role_writer kaname_role_writer"],
        })
        for role in ("runtime", "writer"):
            spec = docs["DatabaseRole", f"kaname-postgres-{role}"]["spec"]
            self.assertEqual(spec["password"], {"mode": "setNull"})
            self.assertTrue(spec["login"])
            self.assertFalse(spec["superuser"])
            self.assertFalse(spec["createdb"])
            self.assertFalse(spec["createrole"])
            self.assertFalse(spec["inherit"])
        follower = docs["Deployment", "kaname-authority-publications"]["spec"]["template"]["spec"]
        self.assertEqual(follower["containers"][0]["name"], "authority-publications")
        self.check_postgres_dsn(follower["containers"][0]["env"][0]["value"], "migrator")
        self.assertCountEqual([v["name"] for v in follower["volumes"]], ["postgres-ca", "postgres-tls-migrator"])
        api = docs["Deployment", "kaname"]["spec"]["template"]["spec"]
        volumes = {volume["name"]: volume for volume in api["volumes"]}
        self.assertEqual(volumes["postgres-ca"]["configMap"], POSTGRES_CA)
        self.assertNotIn("postgres-openssl-ca", volumes)
        self.assertNotIn("receipt-script", volumes)
        self.assertEqual(set(docs["ConfigMap", "kaname-publication-owner"]["data"]),
                         {"migration-version", "initial-federation.json"})
        stages = {c["name"]: c for c in api["initContainers"]}
        self.assertEqual(stages["migrate"]["args"], ["kaname-migrate"])
        for probe in ("startupProbe", "readinessProbe"):
            self.assertEqual(stages["migrate"][probe]["httpGet"], {"path": "/readyz", "port": 18081})
        for phase, name in (("claim", "claim-receipt"), ("seal", "publish-receipt")):
            self.assertEqual(stages[name]["args"], ["kaname-publication-receipt", phase])
            self.assertEqual(stages[name]["image"], stages["install-kaname-hook"]["image"])
        for phase, name in (("publish", "publish-catalog"), ("complete", "complete-publication")):
            self.assertEqual(stages[name]["args"], ["kaname-publication-catalog", phase])
            self.assertEqual(stages[name]["command"], ["/var/run/iori/hook/iori-adapter"])
        for stage in stages.values():
            self.assertFalse(set(stage.get("command", [])) & {"/bin/sh", "sh", "python3", "psql"})
        for role in ("migrator", "runtime", "role-writer"):
            self.assertEqual(volumes[f"postgres-tls-{role}"]["secret"], {
                "secretName": f"tls-kaname-postgres-{role}", "defaultMode": 0o440,
                "items": [{"key": key, "path": key} for key in ("tls.crt", "tls.key")],
            })
        config = yaml.safe_load(docs["ConfigMap", "kaname-config"]["data"]["config.yaml"])
        self.check_postgres_dsn(config["repository"]["postgres"]["url"], "runtime")
        self.assertEqual(config["repository"]["postgres"]["password-from-env"], "")
        go_client_mounts = {
            "kaname": {"postgres-ca", "postgres-tls-runtime"},
            "migrate": {"postgres-ca", "postgres-tls-migrator"},
            "publish-catalog": {"postgres-ca", "postgres-tls-migrator", "postgres-tls-role-writer"},
            "complete-publication": {"postgres-ca", "postgres-tls-migrator", "postgres-tls-role-writer"},
        }
        db_clients = {"inspect-database": "inspect", "prepare-database": "prepare",
                      "enroll-writer-seats": "seats", "confirm-database": "confirm"}
        for container in api["initContainers"] + api["containers"]:
            step = container["name"]
            env = {var["name"]: var for var in container.get("env", [])}
            self.assertFalse({"PGPASSWORD", "KANAME_DB_PASSWORD", "KANAME_ROLE_WRITER_PASSWORD"}.intersection(env))
            if step in ("migrate", "publish-catalog", "complete-publication"):
                self.check_postgres_dsn(env["MIGRATOR_DSN"]["value"], "migrator")
            if step in ("publish-catalog", "complete-publication"):
                self.check_postgres_dsn(env["KANAME_EXECUTOR_DSN"]["value"], "role-writer")
            if step in db_clients:
                self.assertEqual(env, {})
                self.assertEqual(container["args"], ["kaname-publication-database", db_clients[step]])
                self.assertEqual(container["image"], stages["install-kaname-hook"]["image"])
            mounts = {m["name"] for m in container.get("volumeMounts", []) if m["name"].startswith("postgres-")}
            expected = ({"postgres-ca", "postgres-tls-migrator"}
                        if step in db_clients else go_client_mounts.get(step, set()))
            self.assertEqual(mounts, expected, step)

    def test_rejects_supplied_postgres_credentials_and_wrong_certificate_identity(self):
        for setting, message in (
            ("database.passwords.owner=fixture", "leave database.passwords empty"),
            ("kaname.db.passwordSecretName=fixture", "connection settings must come from kind-kaname.yaml"),
            ("kaname.env.KANAME_DB_PASSWORD=fixture", "PostgreSQL and SMTP credentials are wired"),
            ("kaname.env.KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__PASSWORD_FROM_ENV=fixture",
             "PostgreSQL and SMTP credentials are wired"),
            ("kaname.secrets.EXTRA.secretName=fixture", "requires only the tls-kaname-bootstrap-signer"),
        ):
            with self.subTest(setting=setting):
                rendered = self.render("--set-string", setting)
                self.assertNotEqual(rendered.returncode, 0)
                self.assertIn(message, rendered.stderr)
        self.server.docs[f"{CERTIFICATE}/tls-kaname-to-postgres-runtime-client"]["spec"]["commonName"] = "kaname_migrator"
        rendered = self.render()
        self.assertNotEqual(rendered.returncode, 0)
        self.assertIn("wrong PostgreSQL role identity", rendered.stderr)

    def test_rejects_unpinned_image_and_untrusted_config(self):
        cases = [
            (BOOTSTRAP_PUBLIC, "immutable", False, "must be immutable and owned by Helm release bao-certificates"),
            (OPENBAO_CA, "data", {"ca.crt": "not PEM"}, "must contain only public PEM ca.crt"),
            (TLS_TRUST, "data", {key: pem("AAAA") for key in self.server.docs[TLS_TRUST]["data"]},
             "requires separate server, internal and login trust anchors"),
        ]
        original = deepcopy(self.server.docs)
        for path, field, value, error in cases:
            with self.subTest(path=path):
                self.server.docs = deepcopy(original)
                self.server.docs[path][field] = value
                rendered = self.render()
                self.assertNotEqual(rendered.returncode, 0)
                self.assertIn(error, rendered.stderr)
        self.server.docs = original
        rendered = self.render("--set-string", "publication.adapterImage=fixture.test/iori-adapter:latest")
        self.assertNotEqual(rendered.returncode, 0)
        self.assertIn("publication.adapterImage must be pinned by sha256 digest", rendered.stderr)


if __name__ == "__main__":
    unittest.main()
