#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

"""Run the verified OpenBao and Zot acceptance hooks on the specified cluster."""

import argparse
import json
import subprocess
import sys

CHECKS = {
    "openbao": {"iori-openbao-https-health": "https-health.yaml"},
    "zot": {"iori-zot-anonymous-authentication": "authenticated-registry.yaml",
            "iori-zot-carrier-read": "authenticated-registry.yaml"},
}


def test_hook_state(status, release):
    if (status["name"] != release or status["namespace"] != "prt-" + release
            or status["info"]["status"] != "deployed"):
        raise ValueError(f"expected a deployed {release} release in prt-{release}")
    hooks = {}
    for hook in status.get("hooks", []):
        if "test" in hook["events"]:
            name = hook["name"]
            if name not in CHECKS[release]:
                raise ValueError(f"unexpected Helm test {name} in prt-{release}")
            if name in hooks:
                raise ValueError(f"duplicate Helm test {name}")
            hooks[name] = hook
    for name, template in CHECKS[release].items():
        hook = hooks.get(name, {})
        if hook.get("path") != f"iori-{release}/templates/tests/{template}" or hook.get("kind") != "Pod":
            raise ValueError(f"missing parent Helm test {name} in prt-{release}")
    return {name: hook.get("last_run") or {} for name, hook in hooks.items()}


def verify_test_run(release, before, after):
    previous = test_hook_state(before, release)
    observed = test_hook_state(after, release)
    if (before["version"] != after["version"] or before["info"].get("last_deployed") != after["info"].get("last_deployed")
            or previous.keys() != observed.keys()):
        raise ValueError(f"the {release} release changed during acceptance")
    changed = {name for name in observed if observed[name] != previous[name]}
    if changed != CHECKS[release].keys():
        raise ValueError(f"Helm did not run exactly the selected {release} tests")
    for name in changed:
        last_run = observed[name]
        if (last_run.get("phase") != "Succeeded" or not last_run.get("started_at") or not last_run.get("completed_at")
                or last_run["started_at"] == previous[name].get("started_at")):
            raise ValueError(f"missing fresh successful Helm result for {name}")


def run_acceptance(kubeconfig, context):
    kubernetes = ["--kubeconfig", kubeconfig, "--kube-context", context]
    for release, checks in CHECKS.items():
        target = [release, "--namespace", "prt-" + release, *kubernetes]
        status = ["helm", "status", *target, "--output", "json"]
        before = json.loads(subprocess.run(status, capture_output=True, check=True).stdout)
        test_hook_state(before, release)
        for name in checks:
            subprocess.run(["helm", "test", *target, "--filter", f"name={name}"], capture_output=True, check=True)
        after = json.loads(subprocess.run(status, capture_output=True, check=True).stdout)
        verify_test_run(release, before, after)
        for name in checks:
            print(f"prt-{release}/{release} {name} Succeeded")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accept", action="store_true", required=True, help="run the selected Helm tests")
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--kube-context", required=True)
    args = parser.parse_args()
    try:
        run_acceptance(args.kubeconfig, args.kube_context)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as err:
        sys.exit(str(err))


if __name__ == "__main__":
    main()
