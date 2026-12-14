"""Build the Kaname migrator DSN Secret from the two CNPG-generated credentials."""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote, urlencode


NAMESPACE = "iory-system"
CLUSTER = "kaname-postgres"
OWNER_SECRET = f"{CLUSTER}-app"
WRITER_SECRET = f"{CLUSTER}-writer-password"


def load_secret_docs(kubeconfig):
    command = ["kubectl", "--kubeconfig", str(kubeconfig)]
    context = subprocess.run(command + ["config", "current-context"], capture_output=True, check=True, timeout=8)
    if context.stdout.strip() != b"kind-iori-mvp":
        raise ValueError("expected the kind-iori-mvp kubeconfig")
    command += ["--namespace", NAMESPACE, "get", "secrets", OWNER_SECRET, WRITER_SECRET, "-o", "json"]
    reply = subprocess.run(command, capture_output=True, check=True, timeout=15)
    return {item["metadata"]["name"]: item for item in json.loads(reply.stdout)["items"]}


def credential_url(doc, login):
    fields = doc["data"]
    name = base64.b64decode(fields["username"], validate=True).decode()
    password = base64.b64decode(fields["password"], validate=True).decode()
    if doc["type"] != "kubernetes.io/basic-auth" or doc["metadata"]["namespace"] != NAMESPACE:
        raise ValueError("unexpected CNPG Secret type or namespace")
    if name != login or not password:
        raise ValueError("unexpected CNPG database role or empty password")
    options = urlencode({"sslmode": "verify-full", "sslrootcert": "/etc/kaname/postgres-ca/ca.crt"})
    dsn = f"postgres://{quote(name, safe='')}:{quote(password, safe='')}@{CLUSTER}-rw.{NAMESPACE}.svc:5432/kaname?{options}"
    return base64.b64encode(dsn.encode()).decode()


def manifest(secrets):
    return {"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "kaname-postgres-migration-dsn", "namespace": NAMESPACE},
            "type": "Opaque",
            "data": {"dsn": credential_url(secrets[OWNER_SECRET], "kaname_migrator"),
                     "executor": credential_url(secrets[WRITER_SECRET], "kaname_role_writer")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        value = manifest(load_secret_docs(args.kubeconfig))
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as destination:
            json.dump(value, destination)
            destination.write("\n")
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("Could not prepare the private CNPG migration Secret") from None


if __name__ == "__main__":
    main()
