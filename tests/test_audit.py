import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_audit_report import check_report


class AuditReportTests(unittest.TestCase):
    def test_clean_report(self):
        check_report({"dependencies": [{"name": "cryptography", "version": "51.0.1", "vulns": []}]}, "51.0.1")

    def test_reject_incomplete_or_vulnerable_report(self):
        for dep in ({"name": "cryptography", "skip_reason": "unavailable"},
                    {"name": "cryptography", "version": "51.0.1", "vulns": [{"id": "synthetic"}]},
                    {"name": "cryptography", "version": "50.0.0", "vulns": []}):
            with self.subTest(dep=dep), self.assertRaises(ValueError):
                check_report({"dependencies": [dep]}, "51.0.1")
