"""Bounded synthetic security regressions; no live target or secret access."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from actionready.scanner import scan
from actionready.reports import sarif, html_report

WORKFLOW = "on: push\npermissions: read-all\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"

class SecurityRegressionTests(unittest.TestCase):
    def test_isolated_interpreter_ignores_local_module(self):
        # A harmless stand-in proves ordinary Python module lookup can select
        # checkout content. The hardened invocation must select the installed tool.
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "actionready.py").write_text("print('synthetic-local-module')\n", encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=d, PYTHONIOENCODING="utf-8")
            ordinary = subprocess.run([sys.executable, "-m", "actionready", "--version"],
                                      cwd=p, env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(ordinary.stdout.strip(), "synthetic-local-module")
            isolated = subprocess.run([sys.executable, "-I", "-m", "actionready", "--version"],
                                      cwd=p, env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(isolated.returncode, 0, isolated.stderr)
            self.assertRegex(isolated.stdout.strip(), r"^0\.\d+\.\d+$")
            self.assertNotIn("synthetic-local-module", isolated.stdout)
    def test_composite_action_uses_isolated_interpreter(self):
        action = (Path(__file__).resolve().parents[1] / "action.yml").read_text(encoding="utf-8")
        self.assertIn("python -I -m pip install", action)
        self.assertIn("python -I -m actionready", action)
        self.assertEqual(action.count("working-directory: ${{ runner.temp }}"), 2)
    def test_invalid_unicode_scalar_is_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); folder = root / ".github/workflows"; folder.mkdir(parents=True)
            (folder / "test.yml").write_text(WORKFLOW.replace("check:", '"\\uD800":'), encoding="utf-8")
            report = scan(root)
            self.assertTrue(report.incomplete)
            self.assertIn("AR000", {f.rule for f in report.findings})
            html_report(report).encode("utf-8")
            json.dumps(sarif(report))
    def test_total_budget(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); folder = root / ".github/workflows"; folder.mkdir(parents=True)
            for name in ("a.yml", "b.yml"):
                (folder / name).write_text(WORKFLOW, encoding="utf-8")
            with patch("actionready.scanner.MAX_TOTAL_BYTES", len(WORKFLOW.encode()) + 1):
                report = scan(root)
            self.assertTrue(report.incomplete)
            self.assertTrue(any("byte limit" in f.message for f in report.findings))
    def test_finding_budget(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); folder = root / ".github/workflows"; folder.mkdir(parents=True)
            (folder / "test.yml").write_text(WORKFLOW + "      - uses: actions/setup-python@v5\n", encoding="utf-8")
            with patch("actionready.scanner.MAX_FINDINGS", 2):
                report = scan(root)
            self.assertTrue(report.incomplete)
            self.assertEqual(len(report.findings), 2)
            self.assertEqual(report.findings[-1].rule, "AR000")
    @unittest.skipUnless(os.name == "posix", "POSIX raw filenames only")
    def test_non_unicode_filename_reports_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); folder = root / ".github/workflows"; folder.mkdir(parents=True)
            raw = os.fsencode(folder) + b"/bad-\xff.yml"
            try:
                with open(raw, "wb") as handle:
                    handle.write(WORKFLOW.encode())
            except OSError as exc:
                if exc.errno in (__import__("errno").EILSEQ, __import__("errno").EINVAL):
                    self.skipTest("Filesystem rejects non-Unicode filenames")
                raise
            report = scan(root)
            self.assertTrue(report.incomplete)
            html_report(report).encode("utf-8")
            json.dumps(sarif(report))
