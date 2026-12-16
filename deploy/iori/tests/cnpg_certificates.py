#!/usr/bin/env python3
"""Check CNPG TLS ownership and the Iori Pod projections of certificate Secrets."""

import unittest

import proxy as fixture
from workload_observation import WorkloadObservationRenderTests as ObservationFixture


CERTIFICATES = {
    "serverCASecret": "iori-postgres-ca",
    "serverTLSSecret": "iori-postgres-server",
    "clientCASecret": "iori-postgres-ca",
    "replicationTLSSecret": "iori-postgres-replication",
}
PUBLIC_KEYS = {
    "iori-postgres-ca": "ca.crt",
    "iori-postgres-server": "tls.crt",
    "iori-postgres-replication": "tls.crt",
}


class CNPGCertificates(fixture.ProxyRenderTests):
    def test_kind_database_uses_all_four_external_tls_fields(self):
        values = {"walAdmission": {"enabled": False}, "postgresql": {"instances": 2, "synchronous": {
            "method": "any", "number": 1, "dataDurability": "required",
        }}}
        docs = self.render(values, release="iori-postgres", server=False)
        spec = docs["Cluster", "iori-postgres"]["spec"]
        self.assertEqual(spec["certificates"], CERTIFICATES)
        self.assertEqual(spec["instances"], 2)
        self.assertEqual(spec["postgresql"]["synchronous"], values["postgresql"]["synchronous"])
        values["postgresql"]["certificates"] = {**CERTIFICATES, "replicationTLSSecret": "other-client"}
        self.render(values, release="iori-postgres", server=False, expected="installed iori-postgres cert-manager Secrets")

    def test_other_database_can_pin_a_complete_set_of_tls_secrets(self):
        values = {"walAdmission": {"enabled": False}, "postgresql": {"name": "other-database"}}
        docs = self.render(values, release="iori-postgres", server=False)
        self.assertNotIn("certificates", docs["Cluster", "other-database"]["spec"])
        values["postgresql"]["certificates"] = {"serverCASecret": "postgres-ca.internal"}
        self.render(values, release="iori-postgres", server=False, expected="requires serverCASecret")
        custom = {**values["postgresql"]["certificates"], "serverTLSSecret": "postgres-server",
                  "clientCASecret": "postgres-ca.internal", "replicationTLSSecret": "postgres-replica"}
        values["postgresql"]["certificates"] = custom
        docs = self.render(values, release="iori-postgres", server=False)
        self.assertEqual(docs["Cluster", "other-database"]["spec"]["certificates"], custom)
        values["postgresql"]["certificates"] = {**custom, "replicationTLSSecret": "postgres-server"}
        self.render(values, release="iori-postgres", server=False, expected="separate PostgreSQL server and streaming_replica keypairs")

    def test_application_workloads_receive_only_public_postgres_keys(self):
        values = ObservationFixture.observation_values(self)
        values["registryOwner"].pop("emptyScopes")
        values["walOwner"]["allowedCallers"]["assignmentController"] = {
            "uri": "spiffe://fixture.test/ns/prt-iori/sa/iori-controller-wal", "spkiSha256": "f1" * 32,
        }
        values["vaultRoute"].pop("bodyKeyBase64")
        docs = self.render(values, release="iori", base_values=fixture.KIND)
        checked = {}
        for (kind, name), obj in docs.items():
            if kind in {"Role", "ClusterRole"}:
                for rule in obj.get("rules", []):
                    if (set(rule["apiGroups"]) & {"", "*"} and set(rule["resources"]) & {"secrets", "*"}
                            and set(rule["verbs"]) & {"get", "list", "watch", "*"}):
                        names = set(rule.get("resourceNames", []))
                        self.assertTrue(names and not names.intersection(PUBLIC_KEYS),
                                        f"{kind}/{name} grants an application access to PostgreSQL TLS Secrets")
            if kind == "Pod":
                pod = obj["spec"]
            elif kind == "CronJob":
                pod = obj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
            elif kind in {"DaemonSet", "Deployment", "Job", "ReplicaSet", "StatefulSet"}:
                pod = obj["spec"]["template"]["spec"]
            else:
                continue
            checked[name] = self.check_pod_public_projections(pod)
        self.assertIn("iori-postgres-ca", checked["iori-api"])
        self.assertEqual(checked["iori-proxy"], set(PUBLIC_KEYS))

    def test_projection_check_rejects_unfiltered_secrets_and_private_keys(self):
        for invalid in ({}, {"items": []}, {"items": [{"key": "tls.key", "path": "ca.crt"}]}):
            for projection in (
                {"secret": {"secretName": "iori-postgres-ca", **invalid}},
                {"projected": {"sources": [{"secret": {"name": "iori-postgres-ca", **invalid}}]}},
            ):
                with self.subTest(projection=projection), self.assertRaises(AssertionError):
                    self.check_pod_public_projections({"volumes": [{"name": "ca", **projection}]})
        for invalid in (
            {"envFrom": [{"secretRef": {"name": "iori-postgres-ca"}}]},
            {"env": [{"valueFrom": {"secretKeyRef": {"name": "iori-postgres-ca", "key": "tls.key"}}}]},
        ):
            with self.subTest(container=invalid), self.assertRaises(AssertionError):
                self.check_pod_public_projections({"initContainers": [invalid]})

    def check_pod_public_projections(self, pod):
        checked = set()
        for volume in pod.get("volumes", []):
            sources = [(volume["secret"], "secretName")] if "secret" in volume else []
            sources.extend((source["secret"], "name") for source in volume.get("projected", {}).get("sources", [])
                           if "secret" in source)
            for secret, name_field in sources:
                name = secret[name_field]
                if name in PUBLIC_KEYS:
                    self.assertEqual([item["key"] for item in secret.get("items", [])], [PUBLIC_KEYS[name]],
                                     f'{volume["name"]} must project only the public key of {name}')
                    checked.add(name)
        for group in ("containers", "initContainers", "ephemeralContainers"):
            for container in pod.get(group, []):
                for source in container.get("envFrom", []):
                    self.assertNotIn(source.get("secretRef", {}).get("name"), PUBLIC_KEYS)
                for variable in container.get("env", []):
                    ref = variable.get("valueFrom", {}).get("secretKeyRef", {})
                    if ref.get("name") in PUBLIC_KEYS:
                        self.assertEqual(ref["key"], PUBLIC_KEYS[ref["name"]])
        return checked


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(CNPGCertificates(name) for name in loader.getTestCaseNames(CNPGCertificates)
                              if name in CNPGCertificates.__dict__)


if __name__ == "__main__":
    unittest.main()
