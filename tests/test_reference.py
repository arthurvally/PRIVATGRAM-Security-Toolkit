"""Regression checks for upstream integrity and the translated corpus."""
import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.import_wycheproof import (SOURCE, OUTPUT, SOURCES, REVISION,
                                    existing_cases, fingerprint, generate, read_source)


class ReferenceTests(unittest.TestCase):
    def test_exact_regeneration(self):
        for name, data in generate().items():
            self.assertEqual((OUTPUT / name).read_bytes(), data, name)

    def test_counts_and_exclusions(self):
        manifest = json.loads((OUTPUT / "manifest.json").read_text())
        self.assertEqual(manifest["revision"], REVISION)
        self.assertEqual(manifest["license"], "Apache-2.0")
        self.assertEqual([s["included"] for s in manifest["sources"]], [66, 82])
        self.assertEqual(manifest["sources"][0]["included_by_operation"],
                         {"roundtrip": 39, "reject": 27})
        for record in manifest["sources"]:
            self.assertEqual(record["included"] + len(record["excluded"]),
                             record["upstream_cases"])
            self.assertEqual(sum(record["excluded_by_reason"].values()),
                             len(record["excluded"]))

    def test_unique_new_case_contents(self):
        seen = existing_cases()
        for filename in ("wycheproof-aes-gcm.json", "wycheproof-hkdf-sha256.json"):
            cases = json.loads((OUTPUT / filename).read_text())["cases"]
            self.assertEqual(len({c["id"] for c in cases}), len(cases))
            for case in cases:
                key = fingerprint(case)
                self.assertNotIn(key, seen)
                seen.add(key)

    def test_tampered_upstream_rejected(self):
        for name in SOURCES:
            data = bytearray(gzip.decompress((SOURCE / (name + ".gz")).read_bytes()))
            data[0] ^= 1
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                (directory / (name + ".gz")).write_bytes(gzip.compress(data))
                with self.assertRaisesRegex(ValueError, "source checksum mismatch"):
                    read_source(name, directory)
