"""Run both independent CLIs against the same baseline and adversarial inputs."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = json.loads((ROOT / "fixtures/v1.json").read_text())
COMMANDS = [[sys.executable, str(ROOT / "verify.py")], ["node", str(ROOT / "verify.mjs")]]


class FixtureTest(unittest.TestCase):
    def run_dual(self, doc, code, raw=False):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fixture.json"
            p.write_bytes(doc if raw else json.dumps(doc).encode())
            reports = []
            for cmd in COMMANDS:
                result = subprocess.run(cmd + [str(p), "--json"], capture_output=True,
                                        text=True, timeout=15, cwd=ROOT)
                self.assertEqual(result.returncode, code, (cmd, result.stdout, result.stderr))
                if code != 2:
                    reports.append(json.loads(result.stdout))
                else:
                    self.assertIn("Invalid fixture:", result.stderr)
            if reports:
                self.assertTrue(all(report == reports[0] for report in reports))
                return reports[0]

    def mutated(self, fn, code):
        doc = copy.deepcopy(BASE)
        fn(doc)
        return self.run_dual(doc, code)

    def test_baseline(self):
        report = self.run_dual(BASE, 0)
        self.assertEqual(report["total"], 12)
        self.assertEqual(report["passed"], 12)

    def test_modified_positive_tag(self):
        report = self.mutated(lambda d: d["cases"][0].update(tag="00"*16), 1)
        self.assertEqual(report["failed"], 1)

    def test_modified_expected_kdf(self):
        self.mutated(lambda d: d["cases"][4].update(okm="00"*42), 1)

    def test_reject_fixture_with_valid_ciphertext_fails(self):
        def make_valid(doc):
            case = {k:v for k,v in doc["cases"][2].items() if k != "plaintext"}
            case.update(operation="reject", id="valid-data-must-not-reject")
            doc["cases"] = [case]
        self.mutated(make_valid, 1)

    def test_duplicate_id(self):
        self.mutated(lambda d: d["cases"].append(d["cases"][0]), 2)

    def test_wrong_schema(self):
        self.mutated(lambda d: d.update(schema="unknown"), 2)

    def test_extra_field(self):
        self.mutated(lambda d: d["cases"][0].update(extra="bad"), 2)

    def test_odd_hex(self):
        self.mutated(lambda d: d["cases"][0].update(key="abc"), 2)

    def test_trailing_whitespace_hex(self):
        self.mutated(lambda d: d["cases"][0].update(key=d["cases"][0]["key"]+"\n"), 2)

    def test_short_nonce(self):
        self.mutated(lambda d: d["cases"][0].update(nonce="00"), 2)

    def test_wrong_length(self):
        self.mutated(lambda d: d["cases"][4].update(length=41), 2)

    def test_integer_valued_json_number(self):
        self.mutated(lambda d: d["cases"][4].update(length=42.0), 0)

    def test_hkdf_info_limit(self):
        self.mutated(lambda d: d["cases"][4].update(info="00"*1025), 2)

    def test_bool_length(self):
        self.mutated(lambda d: d["cases"][4].update(length=True), 2)

    def test_invalid_utf8(self):
        self.run_dual(b'{"schema":"\xff"}', 2, raw=True)

    def test_invalid_json(self):
        self.run_dual(b'{"schema":', 2, raw=True)

    def test_invalid_id(self):
        self.mutated(lambda d: d["cases"][0].update(id="test\n"), 2)

    def test_duplicate_root_member(self):
        raw = json.dumps(BASE).replace('"schema": "pst-fixtures-v1"', '"schema": "wrong", "schema": "pst-fixtures-v1"')
        self.run_dual(raw.encode(), 2, raw=True)

    def test_duplicate_escaped_member(self):
        raw = json.dumps(BASE).replace('"schema":', r'"sch\u0065ma": "wrong", "schema":', 1)
        self.run_dual(raw.encode(), 2, raw=True)

    def test_duplicate_case_member(self):
        raw = json.dumps(BASE).replace('"id": "aes-zero-block"', '"id": "wrong", "id": "aes-zero-block"')
        self.run_dual(raw.encode(), 2, raw=True)

    def test_valid_escaped_member(self):
        raw = json.dumps(BASE).replace('"schema":', r'"sch\u0065ma":', 1)
        self.run_dual(raw.encode(), 0, raw=True)

    def test_non_json_constant(self):
        raw = json.dumps(BASE).replace('"length": 42', '"length": NaN', 1)
        self.run_dual(raw.encode(), 2, raw=True)

    def test_deep_input(self):
        self.run_dual(b"[" * 3000 + b"0" + b"]" * 3000, 2, raw=True)

    def test_edge_suite(self):
        doc = json.loads((ROOT / "fixtures/edge-cases.json").read_text())
        report = self.run_dual(doc, 0)
        self.assertEqual(report["total"], 132)

    def test_reference_aes(self):
        doc = json.loads((ROOT / "fixtures/reference/wycheproof-aes-gcm.json").read_text())
        self.assertEqual(self.run_dual(doc, 0)["total"], 66)

    def test_reference_hkdf(self):
        doc = json.loads((ROOT / "fixtures/reference/wycheproof-hkdf-sha256.json").read_text())
        self.assertEqual(self.run_dual(doc, 0)["total"], 82)

    def test_hkdf_zero_length(self):
        self.mutated(lambda d: d["cases"][4].update(length=0, okm=""), 2)

    def test_hkdf_over_limit(self):
        self.mutated(lambda d: d["cases"][4].update(length=8161, okm="00"*8161), 2)

    def test_short_key(self):
        self.mutated(lambda d: d["cases"][0].update(key="00"*31), 2)

    def test_short_tag(self):
        self.mutated(lambda d: d["cases"][0].update(tag="00"*15), 2)

    def test_empty_cases(self):
        self.mutated(lambda d: d.update(cases=[]), 2)

    def test_size_limit(self):
        self.run_dual(b" "*(1024*1024+1), 2, raw=True)


if __name__ == "__main__":
    unittest.main()
