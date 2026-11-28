import json
import subprocess
import sys
import unittest
from actionready.models import Finding, Report
from actionready.reports import sarif, html_report

class ReportTests(unittest.TestCase):
    def setUp(self):
        self.report = Report(1, [Finding("AR101", "warning", ".github/workflows/a b.yml", "on",
                                         "<script>alert(1)</script>", "review")])
    def test_sarif(self):
        out = sarif(self.report)
        self.assertEqual(out["version"], "2.1.0")
        run = out["runs"][0]
        self.assertEqual(run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         ".github/workflows/a%20b.yml")
        self.assertEqual(run["results"][0]["level"], "warning")
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], "AR101")
    def test_html_escape(self):
        out = html_report(self.report)
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("Content-Security-Policy", out)
    def test_incomplete(self):
        self.report.incomplete = True
        self.assertFalse(sarif(self.report)["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertIn("Incomplete scan", html_report(self.report))
    def test_cli_sarif(self):
        p = subprocess.run([sys.executable, "-m", "actionready", "examples/demo", "--format", "sarif", "--fail-on", "none"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertGreater(len(json.loads(p.stdout)["runs"][0]["results"]), 0)
    def test_cli_html(self):
        p = subprocess.run([sys.executable, "-m", "actionready", "examples/demo", "--format", "html", "--fail-on", "none"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("<!doctype html>", p.stdout)
