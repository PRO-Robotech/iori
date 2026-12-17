#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Verify the pinned Iori bc521284 local builder evidence offline."""

from pathlib import Path
import runpy


if __name__ == "__main__":
    verifier = runpy.run_path(str(Path(__file__).resolve().with_name("verify_local.py")))
    verifier["main"](fixed_pin=verifier["BC521284"])
