# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import tempfile
import unittest

import yaml


SOURCE = Path(__file__).resolve().parents[1]


class RegistrationWriterConfigTest(unittest.TestCase):
    def test_installation_profile_retires_the_cluster_writer_and_pins_bootstrap_forwarders(self):
        chart = yaml.safe_load((SOURCE / "Chart.yaml").read_text())
        package = Path(os.environ.get("KANAME_INSTALLATION_CHART")
                       or SOURCE.parent / "helm" / f'{chart["name"]}-{chart["version"]}.tgz')
        dependency = f'{chart["name"]}/charts/kaname'
        profile = yaml.safe_load((SOURCE / "values.yaml").read_text())["kaname"]
        profile["image"] = "example.test/kaname@sha256:" + "a" * 64
        profile["inviteMail"].update({
            "relay": "kaname-mailbox.prt-kaname.svc.cluster.local:465",
            "from": "no-reply@kaname-helm.test",
        })
        auth_edge_readme = SOURCE.parent / "helm" / "kaname-auth-edge" / "README.md"
        auth_edge_profile = yaml.safe_load(
            auth_edge_readme.read_text().split("```yaml\n", 1)[1].split("```", 1)[0]
        )["kaname"]["authn"]
        documented_forwarders = auth_edge_profile.pop("trustedForwarderSANs")
        profile["authn"].update(auth_edge_profile)
        forwarder_line, = (line for line in (SOURCE.parent / "README.md").read_text().splitlines()
                           if line.lstrip().startswith("--set-json 'kaname.authn.trustedForwarderSANs="))
        flag, value = shlex.split(forwarder_line.strip().removesuffix(" \\"))
        self.assertEqual(flag, "--set-json")
        subchart_value = value.removeprefix("kaname.")
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            with tarfile.open(package) as archive:
                members = [entry for entry in archive if entry.name.startswith(dependency + "/")]
                archive.extractall(scratch, members=members, filter="data")
            values = scratch / "profile.yaml"
            values.write_text(yaml.safe_dump(profile))
            rendered = subprocess.check_output([
                "helm", "template", "kaname", str(scratch / dependency),
                "--namespace", "prt-kaname", "--kube-version", "1.35.0",
                "--show-only", "templates/configmap.yaml", "--values", str(values),
                flag, subchart_value,
            ], text=True)
        config, = (doc for doc in yaml.safe_load_all(rendered)
                   if doc and doc["kind"] == "ConfigMap" and doc["metadata"]["name"] == "kaname-config")
        settings = yaml.safe_load(config["data"]["config.yaml"])
        writers = settings["registration-account-writers"]
        self.assertIs(writers.get("retire-cluster-writer"), True)
        self.assertNotIn("retireClusterWriter", writers)
        self.assertEqual(writers["assignments"], [])
        authn = settings["authn"]
        self.assertIn("prt-iori/kacho-api-gateway=edge@internal", authn["module-identities"])
        self.assertIn("prt-kaname/kacho-api-gateway=edge@login-edge", authn["module-identities"])
        self.assertCountEqual(authn["trusted-forwarder-sans"], documented_forwarders)
        self.assertCountEqual(authn["trusted-forwarder-sans"], [
            "spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway",
            "spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname",
        ])
