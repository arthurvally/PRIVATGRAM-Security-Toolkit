"""Contract checks for the report comparator and native adapter."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr
import io
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from compare import check_report
from verify_native import native_report, main as native_main
from verify import main as python_main
from cryptography.exceptions import UnsupportedAlgorithm

BASE = json.loads((ROOT / "fixtures/v1.json").read_text())


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.report = {"schema": "pst-report-v1", "total": 1, "passed": 1,
                       "failed": 0, "results": [{"id": "case", "pass": True}]}

    def test_good_report(self):
        self.assertEqual(check_report(self.report, ["case"], 0), self.report)

    def test_wrong_count(self):
        self.report["passed"] = 0
        with self.assertRaises(ValueError):
            check_report(self.report, ["case"], 0)

    def test_wrong_id(self):
        with self.assertRaises(ValueError):
            check_report(self.report, ["other"], 0)

    def test_wrong_exit(self):
        with self.assertRaises(ValueError):
            check_report(self.report, ["case"], 1)

    def test_wrong_boolean(self):
        self.report["results"][0]["pass"] = 1
        with self.assertRaises(ValueError):
            check_report(self.report, ["case"], 0)

    def test_comparison_reports_failure(self):
        doc = copy.deepcopy(BASE)
        doc["cases"][0]["tag"] = "00" * 16
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "fixture.json"
            output = Path(tmp) / "report.json"
            fixture.write_text(json.dumps(doc))
            proc = subprocess.run([sys.executable, str(ROOT / "compare.py"),
                                   str(fixture), "--output", str(output)],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertFalse(json.loads(output.read_text())["pass"])

    def assert_fixture_preserved(self, fixture, output):
        before = fixture.read_bytes()
        proc = subprocess.run([sys.executable, str(ROOT / "compare.py"),
                               str(fixture), "--output", str(output)],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("report output must not refer to the input fixture", proc.stderr)
        self.assertEqual(fixture.read_bytes(), before)

    def test_same_output_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "fixture.json"
            fixture.write_text(json.dumps(BASE))
            self.assert_fixture_preserved(fixture, fixture)

    def test_output_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "fixture.json"
            fixture.write_text(json.dumps(BASE))
            alias = Path(tmp) / "report.json"
            try:
                alias.symlink_to(fixture)
            except OSError as error:
                self.skipTest(f"symlink unavailable: {error}")
            self.assert_fixture_preserved(fixture, alias)
            self.assertTrue(alias.is_symlink())

    def test_output_hardlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "fixture.json"
            fixture.write_text(json.dumps(BASE))
            alias = Path(tmp) / "report.json"
            try:
                os.link(fixture, alias)
            except OSError as error:
                self.skipTest(f"hardlink unavailable: {error}")
            self.assert_fixture_preserved(fixture, alias)
            self.assertTrue(fixture.samefile(alias))

    def test_existing_report_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "fixture.json"
            fixture.write_text(json.dumps(BASE))
            output = Path(tmp) / "report.json"
            output.write_text("old report")
            before = fixture.read_bytes()
            proc = subprocess.run([sys.executable, str(ROOT / "compare.py"),
                                   str(fixture), "--output", str(output)],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(output.read_text())["pass"])
            self.assertEqual(fixture.read_bytes(), before)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["fixture.json", "report.json"])

    def test_python_unsupported_provider_diagnostic(self):
        with patch.object(sys, "argv", ["verify.py", str(ROOT / "fixtures/v1.json")]), \
                patch("verify.verify_cases", side_effect=UnsupportedAlgorithm("unavailable")), \
                redirect_stderr(io.StringIO()) as err:
            self.assertEqual(python_main(), 2)
            self.assertIn("Backend error:", err.getvalue())

    def test_native_invalid_fixture_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "invalid.json"
            fixture.write_text("{}")
            with patch.object(sys, "argv", ["verify_native.py", "java", str(fixture)]), \
                    patch("verify_native.run_backend") as backend, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(native_main(), 2)
                self.assertIn("Invalid fixture:", err.getvalue())
                backend.assert_not_called()

    def test_missing_native_backend_diagnostic(self):
        with patch.object(sys, "argv", ["verify_native.py", "java", str(ROOT / "fixtures/v1.json")]), \
                patch("verify_native.subprocess.run", side_effect=FileNotFoundError("java")), \
                redirect_stderr(io.StringIO()) as err:
            self.assertEqual(native_main(), 2)
            self.assertIn("Backend error:", err.getvalue())

    def test_backend_reject_cases(self):
        # Native jobs opt in with a real backend; Python/Node matrix need neither.
        backend = os.getenv("PST_TEST_NATIVE")
        if not backend:
            self.skipTest("set PST_TEST_NATIVE=java or swift")
        doc = copy.deepcopy(BASE)
        doc["cases"][0]["tag"] = "00" * 16
        case = {k: v for k, v in BASE["cases"][2].items() if k != "plaintext"}
        case.update(operation="reject", id="valid-message-must-not-reject")
        doc["cases"].append(case)
        doc["cases"][4]["okm"] = "00" * 42
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "fixture.json"
            fixture.write_text(json.dumps(doc))
            actual = native_report(fixture, backend)
            self.assertEqual(actual["failed"], 3)
            self.assertEqual([r["id"] for r in actual["results"] if not r["pass"]],
                             [doc["cases"][0]["id"], doc["cases"][4]["id"], case["id"]])
            # The gateway must reject ambiguity before invoking the backend.
            fixture.write_text(json.dumps(BASE).replace('"schema":',
                               '"schema": "wrong", "schema":', 1))
            with self.assertRaises(ValueError):
                native_report(fixture, backend)
