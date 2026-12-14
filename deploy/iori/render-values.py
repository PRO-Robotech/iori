#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Render an installation's Iori component profiles as Helm values."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("profiles", type=Path, help="JSON object from renderer role to a list of renderer arguments")
    args = parser.parse_args()
    renderer = Path(__file__).resolve().parents[2] / "scripts" / "render-release-components.py"

    try:
        profiles = json.loads(args.profiles.read_text(encoding="utf-8"))
        if not isinstance(profiles, dict):
            raise ValueError("component profiles must be a JSON object")
        components = []
        for role, options in profiles.items():
            if role == "migrate" or role.startswith("-"):
                raise ValueError(f"invalid component role: {role}")
            if not isinstance(options, list) or not all(isinstance(option, str) for option in options):
                raise ValueError(f"arguments for {role} must be a list of strings")
            if any(option.split("=", 1)[0] in {"--release", "--namespace"} for option in options):
                raise ValueError(f"{role} cannot override the release or namespace")
            rendered = subprocess.check_output([
                sys.executable, str(renderer), role, "--release", str(args.release),
                "--namespace", args.namespace, *options,
            ])
            manifest = json.loads(rendered)
            components.extend(manifest["items"] if manifest.get("kind") == "List" else [manifest])
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        parser.exit(1, f"cannot render Iori components: {err}\n")
    json.dump({"components": components}, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
