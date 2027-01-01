import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tools.check_pqc_sources import checked, ROOT


class PQCCorpusTests(unittest.TestCase):
    def test_pinned_corpus(self):
        self.assertEqual(checked(), 10)

    def test_modified_fixture_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "pqc"
            shutil.copytree(ROOT, target)
            with (target / "ml-dsa-44.json").open("ab") as out:
                out.write(b" ")
            with self.assertRaisesRegex(ValueError, "digest"):
                checked(target)

    def test_duplicate_case_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "pqc"
            shutil.copytree(ROOT, target)
            m = target / "manifest.json"
            manifest = json.loads(m.read_bytes())
            manifest["files"].append(manifest["files"][0])
            m.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                checked(target)

    def test_unlisted_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "pqc"
            shutil.copytree(ROOT, target)
            (target / "unlisted.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unlisted"):
                checked(target)


if __name__ == "__main__":
    unittest.main()
