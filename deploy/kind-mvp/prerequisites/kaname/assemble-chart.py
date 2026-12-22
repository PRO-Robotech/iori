"""Build the standalone Helm artifact from the exact Kaname Git object."""

import argparse
import gzip
import hashlib
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile
import tempfile

import yaml


HERE = Path(__file__).resolve().parent
REVISION = "f564026b1a9776b19a08a781a6ddbbd8fe239764"
CHART_TREE = "71be0a69e66e70a7137723524aff909d823e88a6"


RUNTIME_PATCH = HERE.parent / "kaname-runtime/patches/openbao-private-material.patch"
RUNTIME_DIGEST = "9187d75a08ff28dbe7dad97d7d8c9e3de2c8561cce2f22ad9876de08fd76d68f"
MIGRATIONS = ("internal/migrations/20261216120000_totp_seed_generations_in_bao.sql",
              "internal/migrations/20261217120000_mail_code_references.sql",
              "internal/migrations/20261217130000_operation_key_delivery.sql",
              "internal/migrations/20261217140000_authority_ticket_receipts.sql",
              "internal/migrations/20261217150000_iori_database_grant_read.sql",
              "internal/migrations/20261220050000_iori_environment_withdrawal.sql")


def merge(base, overlay):
    for name, value in overlay.items():
        if isinstance(value, dict) and isinstance(base.get(name), dict):
            merge(base[name], value)
        else:
            base[name] = value


def normalize_package(package, destination):
    with tarfile.open(package, "r:gz") as source, destination.open("wb") as out:
        with gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as target:
                for file in sorted(source.getmembers(), key=lambda item: item.name):
                    if not file.isfile():
                        raise ValueError(f"unexpected Helm archive member: {file.name}")
                    header = tarfile.TarInfo(file.name)
                    header.size = file.size
                    header.mode = file.mode
                    with source.extractfile(file) as contents:
                        target.addfile(header, contents)


def assemble(repository, output, *, native_publication=False):
    chart = yaml.safe_load((HERE / "Chart.yaml").read_text())
    if chart["appVersion"] != REVISION:
        raise ValueError("Chart appVersion differs from the pinned Kaname revision")
    git = ["git", "-C", str(repository)]
    tree = subprocess.check_output(git + ["rev-parse", f"{REVISION}:deploy"], text=True).strip()
    if tree != CHART_TREE:
        raise ValueError(f"unexpected Kaname deployment tree: {tree}")

    with tempfile.TemporaryDirectory(prefix="kaname-helm-") as directory:
        scratch = Path(directory)
        upstream = scratch / "upstream"
        upstream.mkdir()
        archive = scratch / "upstream.tar"
        paths = ["deploy/Chart.yaml", "deploy/values.yaml", "deploy/values.prod.yaml",
                 "deploy/templates", "LICENSE"]
        with archive.open("wb") as result:
            subprocess.run(git + ["archive", REVISION, *paths], stdout=result, check=True)
        with tarfile.open(archive) as source:
            source.extractall(upstream, filter="data")

        installation = scratch / "chart"
        installation.mkdir()
        for item in ("Chart.yaml", "values.yaml"):
            shutil.copy2(HERE / item, installation / item)
        if native_publication:
            chart["version"] = "0.1.29"
            chart["description"] = "Pinned Kaname dependency for native publication"
            (installation / "Chart.yaml").write_text(yaml.safe_dump(chart, sort_keys=False))
        # Keep the standalone chart reproducible as the parent installation guide evolves.
        shutil.copy2(HERE / "README.md.in", installation / "README.md")
        if not native_publication:
            shutil.copytree(HERE / "templates", installation / "templates")
        (installation / "files").mkdir()
        dependency = installation / "upstream/kaname"
        (installation / "upstream").mkdir()
        shutil.move(upstream / "deploy", dependency)
        shutil.copy2(upstream / "LICENSE", dependency / "LICENSE")

        patch_hashes = []
        chart_patches = [
            ("PostgreSQL CA", "postgres-ca.patch"),
            ("Migration sidecar", "migration-sidecar.patch"),
            ("Publication lifecycle", "publication-lifecycle.patch"),
            ("Kind PostgreSQL mTLS", "postgres-mtls.patch"),
            ("Native migration readiness", "native-migration.patch"),
            ("Kind signing Agent socket", "private-agent-socket.patch"),
        ]
        if native_publication:
            chart_patches.append(("Native publication and finite Goose", "native-publication.patch"))
        for subject, filename in chart_patches:
            patch = HERE / "patches" / filename
            subprocess.run(["git", "apply", "--check", str(patch)], cwd=dependency, check=True)
            subprocess.run(["git", "apply", str(patch)], cwd=dependency, check=True)
            patch_hashes.append(f"{subject} patch SHA-256 {hashlib.sha256(patch.read_bytes()).hexdigest()}\n")

        default = dependency / "values.yaml"
        production = dependency / "values.prod.yaml"
        profile = yaml.safe_load(default.read_text())
        merge(profile, yaml.safe_load(production.read_text()))
        default.write_text(yaml.safe_dump(profile, sort_keys=False))

        # Only the approved migration ID is needed by the typed publication stages.
        documents = installation / "files"
        migration_names = subprocess.check_output(
            git + ["ls-tree", "--name-only", f"{REVISION}:internal/migrations"], text=True)
        versions = [int(match.group(1)) for name in migration_names.splitlines()
                    if (match := re.fullmatch(r"(\d+)_.*\.sql", name))]
        runtime = RUNTIME_PATCH.read_bytes()
        if hashlib.sha256(runtime).hexdigest() != RUNTIME_DIGEST:
            raise ValueError("Kaname runtime patch digest mismatch")
        version = max(versions)
        for migration in MIGRATIONS:
            current = int(Path(migration).name.split("_", 1)[0])
            if runtime.splitlines().count(f"+++ b/{migration}".encode("ascii")) != 1 or current <= version:
                raise ValueError("Kaname runtime patch and expected migrations disagree")
            version = current
        patch_hashes.append(f"Kaname runtime patch SHA-256 {RUNTIME_DIGEST}\n")
        if native_publication:
            builder = runpy.run_path(str(HERE.parents[3] / "scripts/build-kind-kaname-oci.py"))
            native_lock, native_patches = builder["native_runtime_patches"]()
            model_migration = builder["NATIVE_MODEL_MIGRATION"]
            model_version = int(Path(model_migration.decode()).name.split("_", 1)[0])
            if model_version <= version or sum(contents.splitlines().count(b"+++ b/" + model_migration)
                                               for _, contents, _ in native_patches) != 1:
                raise ValueError("Kaname native runtime patch and expected migration disagree")
            version = model_version
            for name, _, digest in native_patches:
                patch_hashes.append(f"Kaname {name} SHA-256 {digest}\n")
            patch_hashes.append(f"Kaname native runtime lock SHA-256 {hashlib.sha256(native_lock).hexdigest()}\n")
        (documents / "migration-version").write_text(f"{version}\n")
        (installation / "PROVENANCE").write_text(
            f"Kaname revision {REVISION}\nDeployment tree {CHART_TREE}\n"
            + "".join(patch_hashes)
        )

        subprocess.run(["helm", "dependency", "update", "--skip-refresh", str(installation)], check=True)
        shutil.rmtree(installation / "upstream")
        lock = installation / "Chart.lock"
        resolved = yaml.safe_load(lock.read_text())
        resolved["generated"] = "1970-01-01T00:00:00Z"
        lock.write_text(yaml.safe_dump(resolved, sort_keys=False))

        subprocess.run(["helm", "package", str(installation), "--destination", str(scratch)], check=True)
        package, = scratch.glob("*.tgz")
        output.mkdir(parents=True, exist_ok=True)
        normalize_package(package, output / package.name)
        print(output / package.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kaname_repository", type=Path)
    parser.add_argument("output_directory", type=Path)
    parser.add_argument("--native-publication", action="store_true", help="package the pinned native Kaname dependency")
    args = parser.parse_args()
    assemble(args.kaname_repository.resolve(), args.output_directory.resolve(),
             native_publication=args.native_publication)
