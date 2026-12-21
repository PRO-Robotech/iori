#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Проверяет и публикует фиксированный набор образов Iori."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


REVISION = "bd08ef2c7b62d6cd4efd61a1f89c875310a2fb2b"
REGISTRY_PREFIX = "docker.io/prorobotech/"
IMAGES = {
    "iori-adapter": "sha256:080a71c31072079a80f932b2c27198c31fb42be8c373419bb185ff978805cbc3",
    "iori-admin": "sha256:26e3d62cefc50b8cca309facc2738af665ebd11f4b1a5c2ca3f65f53b92c218f",
    "iori-controller": "sha256:076520f3242345ebc6266e51b6c49fe74947889413b52e7021dfa2e6cce8fdb5",
    "iori-api": "sha256:cdab20dbaf32f9cb5c89bd0f24c17c356da2d5c6b90e0812a923813e832aa3c5",
    "iori-launch-init": "sha256:fe0668b44f75acd55ba7f2c756ef28d270a7153b172d078873e0605d904263e2",
    "iori-vault-projection-owner": "sha256:37af734a2a044909265df0a645515e2fe31092538e34f4933e11148ecbf0cd80",
    "iori-wal-owner": "sha256:fa803883c6d5b4f559c152bb097e1a8ad414cb36ab5f7bc3f58fb382af95d2de",
    "iori-notes": "sha256:4e26ca7d23188e4094315fac45e47574da34f11b5c854aa9a1a1655005d6c13f",
}
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
TAR_LAYER = "application/vnd.oci.image.layer.v1.tar"
NAME_KEY = "org.opencontainers.image.title"
REVISION_KEY = "org.opencontainers.image.revision"
REF_NAME_KEY = "org.opencontainers.image.ref.name"
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST_NOT_FOUND = re.compile(
    r"(?:Error: )?(?:failed to get manifest(?: \S+)?: )?"
    r"(?:request failed: )?not found \[http 404\](?::|$)"
)


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def require_file(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"ожидался обычный файл {path}")


def read_json(path, expected_digest=None):
    require_file(path)
    body = path.read_bytes()
    if expected_digest is not None and sha256(body) != expected_digest:
        raise ValueError(f"контрольная сумма {path.name} не совпадает с {expected_digest}")
    try:
        document = json.loads(body)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"некорректный JSON в {path}: {error}") from error
    if not isinstance(document, dict):
        raise ValueError(f"ожидался объект JSON в {path}")
    return document


def blob_path(directory, descriptor, expected_media_type):
    if not isinstance(descriptor, dict) or descriptor.get("mediaType") != expected_media_type:
        raise ValueError(f"ожидался дескриптор {expected_media_type}")
    digest = descriptor.get("digest")
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ValueError(f"некорректный digest дескриптора {expected_media_type}")
    path = directory / digest.split(":", 1)[1]
    info = path.lstat()
    size = descriptor.get("size")
    if not stat.S_ISREG(info.st_mode) or type(size) is not int or info.st_size != size:
        raise ValueError(f"тип или размер файла {path} не совпадает с дескриптором")
    return path


def require_identity(labels, name):
    if not isinstance(labels, dict) or labels.get(NAME_KEY) != name:
        raise ValueError(f"ожидалось имя образа {name}")
    if labels.get(REVISION_KEY) != REVISION:
        raise ValueError(f"ожидалась ревизия образа {REVISION}")


def verify_image(layout, name, expected_digest):
    for directory in (layout, layout / "blobs", layout / "blobs" / "sha256"):
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ValueError(f"ожидался каталог {directory}")
    blobs = layout / "blobs" / "sha256"
    if set(blobs.parent.iterdir()) != {blobs}:
        raise ValueError("каталог blobs содержит объекты вне sha256")

    if read_json(layout / "oci-layout").get("imageLayoutVersion") != "1.0.0":
        raise ValueError("ожидался OCI Image Layout 1.0.0")
    index = read_json(layout / "index.json")
    descriptors = index.get("manifests")
    if (
        type(index.get("schemaVersion")) is not int
        or index["schemaVersion"] != 2
        or index.get("mediaType") != INDEX
        or not isinstance(descriptors, list)
        or len(descriptors) != 1
        or not isinstance(descriptors[0], dict)
    ):
        raise ValueError("ожидался OCI index с одним манифестом")
    descriptor = descriptors[0]
    if descriptor.get("digest") != expected_digest:
        raise ValueError(f"ожидался манифест {expected_digest}")
    annotations = descriptor.get("annotations")
    if not isinstance(annotations, dict) or annotations.get(REF_NAME_KEY) != name:
        raise ValueError(f"ожидалось имя {name} в OCI index")

    manifest_path = blob_path(blobs, descriptor, MANIFEST)
    manifest = read_json(manifest_path, expected_digest)
    if manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != MANIFEST:
        raise ValueError("ожидался манифест OCI образа")
    require_identity(manifest.get("annotations"), name)

    config_descriptor = manifest.get("config")
    config_path = blob_path(blobs, config_descriptor, CONFIG)
    config = read_json(config_path, config_descriptor["digest"])
    container = config.get("config")
    if not isinstance(container, dict):
        raise ValueError("ожидалась конфигурация контейнера OCI")
    require_identity(container.get("Labels"), name)

    layers = manifest.get("layers")
    if not isinstance(layers, list) or not layers:
        raise ValueError("ожидались несжатые слои OCI образа")
    expected_paths = {manifest_path, config_path}
    for layer in layers:
        path = blob_path(blobs, layer, TAR_LAYER)
        expected_paths.add(path)
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if "sha256:" + digest.hexdigest() != layer["digest"]:
            raise ValueError(f"контрольная сумма {path.name} не совпадает с {layer['digest']}")
    if set(blobs.iterdir()) != expected_paths:
        raise ValueError("набор blob-файлов не совпадает с дескрипторами образа")


def get_remote_digest(ref, *, allow_missing=False):
    result = subprocess.run(
        ["regctl", "manifest", "get", "--format", "raw-body", ref],
        capture_output=True,
        check=False,
    )
    if not result.returncode:
        return sha256(result.stdout)
    message = result.stderr.decode("utf-8", errors="replace").strip()
    # regctl v0.12.0 маркирует отсутствие манифеста HTTP-статусом 404.
    if allow_missing and result.returncode == 1 and not result.stdout and MANIFEST_NOT_FOUND.match(message):
        return None
    raise ValueError(f"regctl manifest get {ref} завершился с кодом {result.returncode}: {message}")


def require_remote_digest(ref, expected_digest, *, allow_missing=False):
    actual_digest = get_remote_digest(ref, allow_missing=allow_missing)
    if actual_digest is None:
        return False
    if actual_digest != expected_digest:
        raise ValueError(f"{ref} указывает на {actual_digest}, ожидался {expected_digest}")
    return True


def verify_publication(ref, expected_digest, *, just_copied):
    # Docker Hub может ещё возвращать 404 сразу после успешного PUT.
    # Повторяем только чтение. Конфликт digest и прочие ошибки фатальны.
    if just_copied:
        for delay in (1, 2, 4, 8):
            if require_remote_digest(ref, expected_digest, allow_missing=True):
                return
            time.sleep(delay)
    require_remote_digest(ref, expected_digest)


def publish(root):
    present = {}
    for name, digest in IMAGES.items():
        tag_ref = f"{REGISTRY_PREFIX}{name}:{REVISION}"
        present[name] = require_remote_digest(tag_ref, digest, allow_missing=True)

    for name, digest in IMAGES.items():
        repository = f"{REGISTRY_PREFIX}{name}"
        tag_ref = f"{repository}:{REVISION}"
        # Повторная проверка сужает интервал между чтением тега и его записью.
        copy_needed = not present[name] and not require_remote_digest(tag_ref, digest, allow_missing=True)
        if copy_needed:
            source = f"ocidir://{root / name}@{digest}"
            result = subprocess.run(
                ["regctl", "image", "copy", source, tag_ref],
                capture_output=True,
                check=False,
            )
            if result.returncode:
                message = result.stderr.decode("utf-8", errors="replace").strip()
                raise ValueError(
                    f"regctl image copy {tag_ref} завершился с кодом {result.returncode}: {message}"
                )

        verify_publication(tag_ref, digest, just_copied=copy_needed)
        verify_publication(f"{repository}@{digest}", digest, just_copied=copy_needed)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path, metavar="ROOT", help="корневой каталог OCI-образов")
    parser.add_argument("--publish", action="store_true", help="опубликовать образы в Docker Hub")
    args = parser.parse_args()

    try:
        root = args.root.resolve(strict=True)
        for name, digest in IMAGES.items():
            try:
                verify_image(root / name, name, digest)
            except (OSError, ValueError) as error:
                raise ValueError(f"{name}: {error}") from error
        if args.publish:
            publish(root)
    except (OSError, ValueError) as error:
        message = " ".join(str(error).splitlines())
        print(f"Ошибка: {message}", file=sys.stderr)
        return 1

    for name, digest in IMAGES.items():
        print(f"{REGISTRY_PREFIX}{name}@{digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
