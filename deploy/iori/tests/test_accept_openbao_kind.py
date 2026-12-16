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


class AdminStreamTest(unittest.TestCase):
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
