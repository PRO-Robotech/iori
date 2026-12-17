#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Local checks of acceptance framing, context selection, and safe errors."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import accept_openbao_kind as acceptance


class CertificateInventoryTest(unittest.TestCase):
    def setUp(self):
        self.items = []
        for namespace, count in zip(("iori", "kaname", "openbao", "envoy", "cnpg", "zot", "oci-publish", "observability", "kyverno"),
                                    (33, 11, 4, 4, 1, 2, 2, 1, 2)):
            for i in range(count):
                for kind, name in (("Issuer", f"bao-{i}"), ("Certificate", f"tls-{i}-client")):
                    self.items.append({
                        "kind": kind, "metadata": {"namespace": "prt-" + namespace, "name": name, "generation": 2},
                        "status": {"conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}]},
                        "spec": {"secretName": name, "issuerRef": {"name": f"bao-{i}"}, "usages": ["client auth"]},
                    })

    def test_inventory_and_current_readiness(self):
        acceptance.verify_installed_certificates(self.items)
        for bad in (self.items[:-2], self.items + self.items[:2]):
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(bad)
        for field, bad in (("status", "False"), ("observedGeneration", 1)):
            condition = self.items[0]["status"]["conditions"][0]
            old, condition[field] = condition[field], bad
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(self.items)
            condition[field] = old

    def test_role_issuer_and_output_must_agree(self):
        spec = self.items[1]["spec"]
        for field, bad in (("usages", ["server auth"]), ("issuerRef", {"name": "bao-1"}), ("secretName", "tls-1-client")):
            old, spec[field] = spec[field], bad
            with self.assertRaises(acceptance.AcceptanceFailure):
                acceptance.verify_installed_certificates(self.items)
            spec[field] = old


class WorkerSpecTest(unittest.TestCase):
    def test_delivery_reads_only_the_ready_replica_of_the_bound_revision(self):
        check = acceptance.Acceptance()
        check.kubectl = ("kubectl",)

        def pod(name, revision="2", generation="1", env="env", phase="Running", ready="True"):
            return {
                "metadata": {"name": name, "labels": {"iori.pro-robotech.io/environment-id": env},
                             "annotations": {"iori.pro-robotech.io/spec-revision": revision,
                                             "iori.pro-robotech.io/assignment-generation": generation,
                                             "iori.pro-robotech.io/vault-delivery": "kaname-jwt"}},
                "spec": {"serviceAccountName": "app", "containers": [{"name": "app", "image": "image"}]},
                "status": {"phase": phase, "conditions": [{"type": "Ready", "status": ready}],
                           "initContainerStatuses": [{"name": "iori-delivery",
                                                       "state": {"terminated": {"exitCode": 0}}}]},
            }

        items = [pod("old", revision="1"), pod("superseded", generation="2"), pod("elsewhere", env="other"),
                 pod("stopped", phase="Succeeded"), pod("starting", ready="False")]
        with patch.object(check, "read_kube", return_value={"items": items}), patch.object(check, "phase"), \
                patch.object(acceptance, "output", return_value=b"iori-bindings-ok\n") as log:
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "no Pod successfully delivered"):
                check.verify_delivery("account", "app", "env", "2", "image")
            log.assert_not_called()
            items.append(pod("current"))
            check.verify_delivery("account", "app", "env", "2", "image")
            log.assert_called_once_with("kubectl", "logs", "-n", "account", "current", "-c", "app", "--tail=8")

    def test_first_revision_runs_without_delivery(self):
        worker, = acceptance.worker_spec("image")["components"]
        self.assertNotIn("bindings", worker)
        self.assertNotIn("readinessProbe", worker)
        self.assertEqual(worker["command"]["values"], ["/bin/sleep"])

    def test_delivery_requires_both_versions_before_serving_readiness(self):
        bindings = [{"envName": name} for name in ("SMOKE_SECRET", "SMOKE_CONFIG")]
        worker, = acceptance.worker_spec("image", bindings=bindings)["components"]
        self.assertEqual(worker["bindings"], bindings)
        self.assertEqual(worker["readinessProbe"], {"port": 8080, "path": "/ready"})
        self.assertEqual(worker["command"]["values"], ["/bin/sh"])
        flags, script = worker["args"]["values"]
        self.assertEqual(flags, "-ec")
        checks, listener = script.split("unset SMOKE_SECRET SMOKE_CONFIG; ")
        self.assertIn('test "${#SMOKE_SECRET}" -eq 32;', checks)
        self.assertIn('test "${#SMOKE_CONFIG}" -eq 8;', checks)
        self.assertNotIn("SMOKE_", listener)
        self.assertLess(listener.index("iori-bindings-ok"), listener.index("nc -l -p 8080"))


class AdminStreamTest(unittest.TestCase):
    def test_grant_failures_identify_only_the_failed_step(self):
        for marker, expected in acceptance.GRANT_FAILURES.items():
            with self.subTest(marker=marker):
                stream, writer = self.stream()
                writer.write(b"Kaname workload binding acb00000000000000001\n" +
                             marker + b" private diagnostic\niori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.COMMAND_NOTICE)
                self.assertEqual(str(error.exception), expected)

    def stream(self):
        streams = ExitStack()
        self.addCleanup(streams.close)
        reader, writer = os.pipe()
        read_pipe = streams.enter_context(os.fdopen(reader, "rb", buffering=0))
        write_pipe = streams.enter_context(os.fdopen(writer, "wb", buffering=0))
        stdin = streams.enter_context(open(os.devnull, "wb", buffering=0))
        return acceptance.AdminStream(SimpleNamespace(stdin=stdin, stdout=read_pipe)), write_pipe

    def test_keeps_reply_when_prompt_and_receipt_arrive_together(self):
        stream, writer = self.stream()
        writer.write(b"Open https://iori.example.test/cli/v1/sessions/test\n"
                     b"Confirm the browser sign-in with code sample.\n"
                     b'{"profile":"default"}\niori> ')
        prompt = stream.expect(acceptance.LOGIN_PROMPT)
        self.assertEqual(acceptance.LOGIN_PROMPT.search(prompt)[2], b"sample")
        self.assertEqual(stream.reply(), {"profile": "default"})

    def test_timeout_with_partial_output_on_an_open_pipe(self):
        stream, writer = self.stream()
        writer.write(b"partial response")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "timed out waiting for the CLI reply"):
            stream.expect(acceptance.LOGIN_PROMPT, timeout=0.05)

    def test_status_can_retry_only_a_complete_recognized_unavailable_reply(self):
        stream, writer = self.stream()
        writer.write(b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)\n"
                     b"Iori request ID 00000000-0000-4000-8000-000000000000\niori> "
                     b'{"result":"ready"}\niori> ')
        with self.assertRaises(acceptance.StatusUnavailable):
            stream.reply(status_read=True)
        self.assertEqual(stream.reply(status_read=True), {"result": "ready"})

    def test_status_refuses_unexpected_frames_without_exposing_contents(self):
        for frame in (
            b'Iori request transport is unavailable\nprivate response\n',
            b'private response\n{"result":"ready"}\n',
            b'{private response}\n',
            b'{"result":"wait","result":"ready","detail":"private response"}\n',
            b'{"result":"ready"}\n{"error":"private response"}\n',
        ):
            with self.subTest():
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(status_read=True)
                self.assertNotIsInstance(error.exception, acceptance.StatusUnavailable)
                self.assertNotIn("private response", str(error.exception))

    def test_status_authentication_failure_is_not_retryable(self):
        stream, writer = self.stream()
        writer.write(b"Iori credential verification failed\niori> ")
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "verify the active Iori credential") as error:
            stream.reply(status_read=True)
        self.assertNotIsInstance(error.exception, acceptance.StatusUnavailable)

    def test_known_command_progress_can_accompany_a_receipt(self):
        stream, writer = self.stream()
        writer.write(b"Kaname project grant operation iop00000000000000001\n"
                     b"Iori intent file /workspace/private/first.intent.json\n"
                     b'{"grants":[]}\niori> ')
        self.assertEqual(stream.reply(notices=acceptance.COMMAND_NOTICE), {"grants": []})


    def test_vault_retry_notice_only_accompanies_a_single_vault_receipt(self):
        frame = (b"Iori intent file /workspace/session/vault.intent.json\n"
                 b"Iori Vault retrying the saved intent\n")
        receipt = b'{"operation":{"done":true}}\n'
        stream, writer = self.stream()
        writer.write(frame + receipt + b"iori> ")
        self.assertEqual(stream.reply(notices=acceptance.VAULT_MUTATION_NOTICE), {"operation": {"done": True}})
        for notices, suffix in (
            (acceptance.COMMAND_NOTICE, receipt),
            (acceptance.VAULT_MUTATION_NOTICE, receipt + receipt),
            (acceptance.VAULT_MUTATION_NOTICE, b"private response\n" + receipt),
            (acceptance.VAULT_MUTATION_NOTICE, b"Iori Vault recovery stopped after 5 request(s)\n"),
        ):
            with self.subTest(notices=notices, suffix=suffix):
                stream, writer = self.stream()
                writer.write(frame + suffix + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=notices)
                self.assertNotIn("private response", str(error.exception))

    def test_recovery_reports_bounded_503_without_exposing_console_contents(self):
        failure = (b"Iori Vault recovery stopped after 5 request(s), "
                   b"another full request does not fit in the remaining time: "
                   b"Iori request failed (HTTP 503, DEPENDENCY_UNAVAILABLE)")
        for suffix in (b"", b" private response", b"\nunexpected"):
            with self.subTest(suffix=suffix):
                stream, writer = self.stream()
                writer.write(b"Iori intent file /workspace/session/original.intent.json\n"
                             b"Iori Vault retrying the saved intent\n" + failure + suffix +
                             b"\nIori request ID 00000000-0000-4000-8000-000000000000\niori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.VAULT_MUTATION_NOTICE)
                message = str(error.exception)
                self.assertNotIn("private response", message)
                self.assertNotIn("/workspace", message)
                self.assertEqual("after 5 requests (HTTP 503)" in message, not suffix)

    def test_assignment_unavailability_requires_exact_saved_intent_and_frame(self):
        stream, writer = self.stream()
        writer.write(b"Iori intent file /workspace/session/assignment.intent.json\n"
                     b"Iori assignment response http=503 phase=response retry=true\n"
                     b"Iori mutation outcome is unknown\n"
                     b"Iori request ID 00000000-0000-4000-8000-000000000027\niori> "
                     b'{"operation":{"done":true}}\niori> ')
        with self.assertRaisesRegex(acceptance.AssignmentUnavailable, "00000000-0000-4000-8000-000000000027"):
            stream.reply(notices=acceptance.COMMAND_NOTICE, assignment_write=True)
        self.assertEqual(stream.reply(assignment_write=True), {"operation": {"done": True}})

    def test_assignment_never_resumes_ambiguous_or_denied_console_frames(self):
        intent = b"Iori intent file /workspace/session/assignment.intent.json\n"
        retry = b"Iori assignment response http=503 phase=response retry=true\n"
        failure = b"Iori mutation outcome is unknown\n"
        for frame in (
            retry + failure,
            intent.replace(b"assignment.intent.json", b"other.intent.json", 1) + retry + failure,
            intent + retry + failure + b"private response\n",
            intent + retry + b'{"operation":{"done":true}}\n',
            intent + retry.replace(b"503", b"403", 1) + failure,
            intent + retry.replace(b"503", b"200", 1) + failure,
            intent + retry.replace(b"true", b"false", 1) + failure,
        ):
            with self.subTest():
                stream, writer = self.stream()
                writer.write(frame + b"iori> ")
                with self.assertRaises(acceptance.AcceptanceFailure) as error:
                    stream.reply(notices=acceptance.COMMAND_NOTICE, assignment_write=True)
                self.assertNotIsInstance(error.exception, acceptance.AssignmentUnavailable)
                self.assertNotIn("private response", str(error.exception))


class AssignmentTest(unittest.TestCase):
    address = {"accountId": "account", "projectId": "project", "applicationId": "app", "environmentId": "env"}

    def result(self, **fields):
        return {"operation": {"id": "ior00000000000000001", "done": True, "response": {
            "@type": "type.googleapis.com/kacho.cloud.iori.v1.AssignmentReceipt",
            "result": "requested", "generation": "1", "address": self.address, **fields,
        }}}

    def run_assignment(self, console):
        runner = acceptance.Acceptance()
        runner.ensure_sign_in = Mock()
        with redirect_stdout(io.StringIO()):
            runner.assign_initial_environment(console, *self.address.values())

    def test_resumes_only_the_original_assignment_once(self):
        console = Mock()
        console.reply.side_effect = [acceptance.AssignmentUnavailable("temporary outage"), self.result()]
        self.run_assignment(console)
        self.assertEqual([call.args for call in console.command.call_args_list], [
            ("env", "assign", "--env", "env", "--controller", acceptance.KIND_CONTROLLER,
             "--expected-generation", "0", "--intent-file", acceptance.ASSIGNMENT_INTENT),
            ("resume", "--intent-file", acceptance.ASSIGNMENT_INTENT),
        ])

    def test_repeat_failure_and_mismatched_receipt_stop_acceptance(self):
        transient = acceptance.AssignmentUnavailable("temporary outage")
        wrong_scope = self.result(address={**self.address, "projectId": "different"})
        cases = (
            ([transient, transient, self.result()], "temporary outage", 2),
            ([transient, self.result(generation="2")], "did not reach generation", 2),
            ([transient, wrong_scope], "changed scope", 2),
            ([acceptance.AcceptanceFailure("denied"), self.result()], "denied", 1),
        )
        for replies, message, calls in cases:
            with self.subTest(message=message):
                console = Mock()
                console.reply.side_effect = replies
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, message):
                    self.run_assignment(console)
                self.assertEqual(console.command.call_count, calls)


class VaultItemTest(unittest.TestCase):
    def test_only_create_and_update_use_the_recovery_deadline(self):
        for kind, prefix in (("secret", "ise-"), ("config", "icf-")):
            with self.subTest(kind=kind):
                runner = acceptance.Acceptance()
                console = Mock()
                env, key, item_id = "environment", "sample", prefix + "0" * 17
                item = {"id": item_id, "kind": kind, "version": "1", "keys": [key], "registration": "pending"}
                registration = {"itemId": item_id, "createOperationId": "operation", "kind": kind}
                grant = {"environmentId": env, "roleId": acceptance.WORKLOAD_USE_ROLE, "status": "ACTIVE",
                         "target": {"id": item_id}, "bindingId": "binding", "serviceAccountId": "service-account"}
                runner.command = Mock(side_effect=[
                    {"operation": {"id": "operation", "response": {"item": item}}},
                    {"operation": {"response": registration}},
                    grant,
                    grant,
                    {"operation": {"response": {"item": {**item, "version": "2", "registration": "registered"}}}},
                ])
                with redirect_stdout(io.StringIO()):
                    binding, _, _ = runner.item(console, env, kind, key, 4, 6)
                self.assertEqual(binding["ref"], {"id": item_id, "version": "1"})
                commands = runner.command.call_args_list
                recovery = {"timeout": 135, "notices": acceptance.VAULT_MUTATION_NOTICE}
                self.assertEqual([(command.args[2:4], command.kwargs) for command in commands], [
                    ((kind, "create"), recovery),
                    ((kind, "confirm-registration"), {}),
                    (("workload", "grant"), {}),
                    (("workload", "grant"), {}),
                    ((kind, "update"), recovery),
                ])


class ObserveTest(unittest.TestCase):
    env = "ien-00000000000000001"

    def observe(self, replies, *, expiry=1000):
        runner = acceptance.Acceptance()
        runner.login_expiries = {"primary": expiry, "registration": 0, "vault": 0}

        def renew(_console, name, _origin, *, deadline):
            runner.login_expiries[name] = 1000

        runner.sign_in = Mock(side_effect=renew)
        console = Mock()
        console.reply.side_effect = replies
        with (
            redirect_stdout(io.StringIO()),
            patch.object(acceptance.time, "time", return_value=100),
            patch.object(acceptance.time, "sleep"),
        ):
            runner.observe(console, self.env, "1")
        return runner, console

    def status(self, **fields):
        return {
            "address": {"environmentId": self.env}, "revision": "1", "desiredRevision": "1",
            "currentAssignmentGeneration": "1", "result": "ready", "state": "ready", **fields,
        }

    def test_observation_reauthenticates_and_retries_the_pinned_status(self):
        runner, console = self.observe([
            acceptance.StatusUnavailable("transient"),
            self.status(result="wait", state="reconciling"),
            self.status(),
        ], expiry=120)
        runner.sign_in.assert_called_once()
        self.assertEqual(runner.sign_in.call_args.args[1:], acceptance.PORTALS[0])
        self.assertEqual([call.args for call in console.command.call_args_list],
                         [("status", "--env", self.env, "--revision", "1")] * 3)

    def test_terminal_or_mismatched_status_never_reaches_a_later_ready_reply(self):
        for status, reason in (
            (self.status(result="attempt_failed", state="needs_intervention"), "terminal failure"),
            (self.status(result="superseded", state="superseded"), "superseded"),
            (self.status(result="wait", state="unrecognized"), "unexpected worker revision status"),
            (self.status(revision="2"), "different revision"),
            (self.status(currentAssignmentGeneration="2"), "different revision or assignment"),
            (self.status(error={}), "invalid response shape"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(acceptance.AcceptanceFailure, reason):
                    self.observe([status, self.status()])

    def test_unavailability_has_a_retry_limit(self):
        with self.assertRaisesRegex(acceptance.AcceptanceFailure, "after five retries"):
            self.observe([acceptance.StatusUnavailable("transient")] * 6 + [self.status()])


class SignInTest(unittest.TestCase):
    def test_saved_expiry_drives_renewal_without_echoing_receipt(self):
        runner = acceptance.Acceptance()
        runner.browser = Mock()
        console = Mock()
        console.expect.return_value = (b"Open https://iori.example.test/cli/v1/sessions/private\n"
                                       b"Confirm the browser sign-in with code private.\n")
        console.reply.side_effect = [
            {"profile": "default", "expiresAt": "2030-01-01T00:00:00Z"},
            {"profile": "default", "expiresAt": "private invalid expiry"},
        ]
        with patch.object(acceptance.time, "time", return_value=100):
            runner.sign_in(console, *acceptance.PORTALS[0])
            self.assertEqual(runner.login_expiries["primary"], 1893456000)
            runner.ensure_sign_in(console, acceptance.PORTALS[:1])
            self.assertEqual(console.reply.call_count, 1)
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "invalid console sign-in receipt") as error:
                runner.sign_in(console, *acceptance.PORTALS[0])
            self.assertNotIn("private", str(error.exception))


class AcceptanceInputTest(unittest.TestCase):
    def test_context_mismatch_stops_before_helm_or_port_forward(self):
        with (
            patch.object(acceptance, "output", return_value=b"kind-another\n") as output,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(acceptance.AcceptanceFailure, "differs from kubectl current-context"):
                acceptance.Acceptance().run("kind-isolated", Path("/fixture/bin/iori"), "192.0.2.1:5050")
        output.assert_called_once_with("kubectl", "config", "current-context")

    def test_unexpected_argument_is_not_echoed(self):
        stderr = io.StringIO()
        argv = ["accept_openbao_kind.py", "--context", "kind-isolated", "--package", "/fixture",
                "--registry", "192.0.2.1:5050", "--unexpected", "private-input"]
        with patch.object(sys, "argv", argv), redirect_stderr(stderr):
            self.assertEqual(acceptance.main(), 1)
        self.assertIn("FAIL arguments", stderr.getvalue())
        self.assertNotIn("private-input", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
