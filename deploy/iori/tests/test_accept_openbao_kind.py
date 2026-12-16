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
from unittest.mock import patch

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
