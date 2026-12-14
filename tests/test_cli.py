import io
import os
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent))
os.environ.setdefault("ALLOWED_SCOPE", "example.com,10.0.0.0/24")

import cli
import config


class CliHelpTests(unittest.TestCase):
    def test_help_lists_commands(self):
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
            cli.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        out = buf.getvalue()
        for word in ("check", "models", "recon", "origin", "ask"):
            self.assertIn(word, out)

    def test_no_command_prints_help(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main([]), 0)
        self.assertIn("bugstrike", buf.getvalue())

    def test_check_runs_without_network(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["check"]), 0)
        self.assertIn("Registry tools", buf.getvalue())


class CliScopeTests(unittest.TestCase):
    def test_declined_scope_runs_nothing(self):
        lines = []
        with mock.patch.object(config, "ALLOWED_SCOPE", []), \
                mock.patch.object(cli, "confirm_scope") as confirm:
            host = cli.ensure_scope("newtarget.example.org",
                                    input_fn=lambda prompt: "n",
                                    out=lines.append)
        self.assertIsNone(host)
        confirm.assert_not_called()

    def test_confirmed_scope_merges_existing(self):
        saved = {}

        def fake_confirm(entries):
            saved["entries"] = entries
            return entries

        with mock.patch.object(config, "ALLOWED_SCOPE", ["example.com"]), \
                mock.patch.object(cli, "confirm_scope", fake_confirm):
            host = cli.ensure_scope("https://other.example.net/path",
                                    input_fn=lambda prompt: "y",
                                    out=lambda *a: None)
        self.assertEqual(host, "other.example.net")
        # Existing scope preserved, new host appended (not overwritten).
        self.assertEqual(saved["entries"], ["example.com", "other.example.net"])

    def test_already_in_scope_no_prompt(self):
        def boom(prompt):
            raise AssertionError("should not prompt")

        with mock.patch.object(config, "ALLOWED_SCOPE", ["example.com"]):
            self.assertEqual(
                cli.ensure_scope("api.example.com", input_fn=boom,
                                 out=lambda *a: None),
                "api.example.com")

    def test_recon_declined_does_not_start_workflow(self):
        buf = io.StringIO()
        with mock.patch.object(config, "ALLOWED_SCOPE", []), \
                mock.patch("builtins.input", return_value="n"), \
                redirect_stdout(buf):
            code = cli.main(["recon", "declined.example.org"])
        self.assertEqual(code, 2)
        self.assertIn("kuch run nahi hua", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
