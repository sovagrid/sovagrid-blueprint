# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Embedded-program discovery must read source without running remote commands."""

import ast
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import check_python_quality as quality


class PythonQualityTests(unittest.TestCase):
    def test_literal_resolver_does_not_import_or_run_module(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.py"
            path.write_text("raise RuntimeError('must not execute')\n"
                            "PREFIX = 'import sys\\n'\n"
                            "PROGRAM = PREFIX + 'raise SystemExit(0)\\n'\n")
            self.assertEqual(quality.string_constants(path)["PROGRAM"],
                             "import sys\nraise SystemExit(0)\n")

    def test_shell_payload_discovery_does_not_run_shell_or_python(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "fixture.sh"
            script.write_text("python3 -I - \\\n  argument <<'PAYLOAD'\n"
                              "raise RuntimeError('heredoc must not execute')\nPAYLOAD\n"
                              "python3 -c 'raise RuntimeError(\"command must not execute\")'\n")
            with patch.object(quality, "ROOT", root):
                programs = list(quality.shell_programs(script))
            self.assertEqual(len(programs), 2)
            self.assertTrue(all("must not execute" in source for _, source in programs))

    def test_amnezia_renderer_never_imports_ssh_or_runs_subprocess(self):
        with patch.dict(sys.modules, {"sovagrid_connect": None, "web_agent_target_ssh": None}), \
                patch.object(quality.subprocess, "run", side_effect=AssertionError("must not execute")):
            programs = list(quality.amnezia_programs())
        self.assertEqual([name for name, _ in programs],
                         ["web_amnezia_preview", "web_amnezia_apply", "web_amnezia_recover"])
        for _, source in programs:
            ast.parse(source)
            quality.check_annotations(source, "fixture")

    def test_new_untyped_function_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "untyped embedded function work"):
            quality.check_annotations("def work(value):\n return value\n", "fixture")


if __name__ == "__main__":
    unittest.main()
