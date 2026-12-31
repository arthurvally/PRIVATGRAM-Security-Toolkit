"""Guard mobile generation and fail-closed comparison without claiming device execution."""
import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.prepare_mobile import build_inputs, java_core, swift_core
from tools.check_mobile_report import check_report


class MobileReportTests(unittest.TestCase):
    def setUp(self):
        self.cases, self.data, self.meta = build_inputs()
        self.report = {
            "schema": "pst-mobile-report-v1", "version": self.meta["version"],
            "fixture_sha256": self.meta["fixture_sha256"], "platform": "android",
            "environment": "emulator", "os_version": "15", "api_level": 35,
            "provider": "synthetic-test-provider", "total": len(self.cases),
            "passed": len(self.cases), "failed": 0, "errors": 0,
            "results": [{"id": c["id"], "status": "pass"} for c in self.cases],
        }

    def test_corpus_matches_reference(self):
        self.assertEqual(len(self.cases), 292)
        self.assertEqual(len(self.data.splitlines()), 292)
        self.assertEqual(len({c["id"] for c in self.cases}), 292)
        self.assertEqual(build_inputs(), (self.cases, self.data, self.meta))

    def test_valid_complete_report(self):
        self.assertEqual(check_report(self.report, "android", "emulator"), 292)

    def test_ios_schema(self):
        report = dict(self.report, platform="ios", environment="simulator")
        del report["api_level"]
        self.assertEqual(check_report(report, "ios", "simulator"), 292)

    def test_wrong_environment_and_platform(self):
        with self.assertRaises(ValueError):
            check_report(self.report, "ios")
        with self.assertRaises(ValueError):
            check_report(self.report, "android", "device-reported")

    def test_digest_and_version(self):
        for key, value in (("fixture_sha256", "0"*64), ("version", "0.0.0")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_report(dict(self.report, **{key: value}))

    def test_missing_reordered_duplicate_and_bad_counts(self):
        for mutate in (
            lambda r: r["results"].pop(),
            lambda r: r["results"].reverse(),
            lambda r: r["results"].__setitem__(1, r["results"][0]),
            lambda r: r.update(passed=291),
            lambda r: r.update(total=True),
        ):
            report = copy.deepcopy(self.report)
            mutate(report)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                check_report(report)

    def test_mismatch_and_backend_error(self):
        for status, field in (("fail", "failed"), ("error", "errors")):
            report = copy.deepcopy(self.report)
            report["results"][0]["status"] = status
            report["passed"] -= 1
            report[field] += 1
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "mobile mismatches"):
                check_report(report)

    def test_mobile_core_generation(self):
        self.assertIn("final class VectorCore", java_core())
        self.assertNotIn("HexFormat", java_core())
        self.assertNotIn("public static void main", java_core())
        self.assertIn("import CryptoKit", swift_core())
        self.assertNotIn("readLine()", swift_core())
