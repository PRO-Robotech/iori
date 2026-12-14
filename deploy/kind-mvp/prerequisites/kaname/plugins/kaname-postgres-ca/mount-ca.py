"""Mount only the public CNPG server CA in the official Kaname Deployment."""

import sys

import yaml


VOLUME = {
    "name": "postgres-ca",
    "secret": {
        "secretName": "kaname-postgres-ca",
        "items": [{"key": "ca.crt", "path": "ca.crt"}],
    },
}
MOUNT = {"name": "postgres-ca", "mountPath": "/etc/kaname/postgres-ca", "readOnly": True}


def add(entries, expected, identity_key):
    existing = [item for item in entries if item.get(identity_key) == expected[identity_key]]
    if not existing:
        entries.append(expected)
    elif existing != [expected]:
        raise ValueError("the official chart already occupies the CNPG CA mount")


def mount_ca(documents):
    deployment, = [doc for doc in documents if doc.get("kind") == "Deployment"
                   and doc["metadata"].get("name") == "kaname-local"
                   and doc["metadata"].get("namespace") == "iory-system"]
    pod = deployment["spec"]["template"]["spec"]
    migrator, = [container for container in pod["initContainers"] if container["name"] == "migrate"]
    runtime, = [container for container in pod["containers"] if container["name"] == "kaname-local"]
    if not any(env.get("name") == "MIGRATOR_DSN" and
               env.get("valueFrom", {}).get("secretKeyRef") ==
               {"name": "kaname-postgres-migration-dsn", "key": "dsn"} for env in migrator["env"]):
        raise ValueError("the migration init container does not use the CNPG DSN Secret")
    add(pod.setdefault("volumes", []), VOLUME, "name")
    for container in (migrator, runtime):
        mounts = container.setdefault("volumeMounts", [])
        if any(mount.get("mountPath") == MOUNT["mountPath"] and mount != MOUNT for mount in mounts):
            raise ValueError("the official chart already occupies the CNPG CA path")
        add(mounts, MOUNT, "name")


if __name__ == "__main__":
    documents = [doc for doc in yaml.safe_load_all(sys.stdin) if doc is not None]
    mount_ca(documents)
    yaml.safe_dump_all(documents, sys.stdout, sort_keys=False)
