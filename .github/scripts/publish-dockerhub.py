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


REVISION = "b7ea9c7b59497868ee05f17f10692f5cf82efcfc"
REGISTRY_PREFIX = "docker.io/prorobotech/"
IMAGES = {
    "iori-adapter": "sha256:9d38d2f06cbe87fc8786c0f2cc314b6f98313953004f23131613d6009ca99b2d",
    "iori-admin": "sha256:c04ba543a14c503efe0d8f7acaa8ff6d59afea782ce11a0b309f9af3b63c9918",
    "iori-controller": "sha256:ba5d4fed0b5de51f9231c5946af51d4df98dfd7307de964d33e07e70aec6b6e2",
    "iori-api": "sha256:1b154cc925684b647b12b67e51cadc2693911d4474057f7bca1104b467bf6bf3",
    "iori-launch-init": "sha256:bf32fac7e16e0a26bccd3a677b458e291e53eb9cf39c279f9ee73f7bf32e5116",
    "iori-vault-projection-owner": "sha256:62dd1f94ac997617cf2a548b61864223008858babfbcada8932d5a32bb5c7c40",
    "iori-wal-owner": "sha256:c622747f7cd52a23a0c61c7cbaa8fea3be1e2e14d6cd2c6d367ff7e06b1ac66c",
    "iori-notes": "sha256:2777777031a251b5eb857e93743b8817ffe832e144be53af856d73a072517d79",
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


def publish(root):
    present = {}
    for name, digest in IMAGES.items():
        tag_ref = f"{REGISTRY_PREFIX}{name}:{REVISION}"
        present[name] = require_remote_digest(tag_ref, digest, allow_missing=True)

    for name, digest in IMAGES.items():
        repository = f"{REGISTRY_PREFIX}{name}"
        tag_ref = f"{repository}:{REVISION}"
        # Повторная проверка сужает интервал между чтением тега и его записью.
        if not present[name] and not require_remote_digest(tag_ref, digest, allow_missing=True):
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

        require_remote_digest(tag_ref, digest)
        require_remote_digest(f"{repository}@{digest}", digest)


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
