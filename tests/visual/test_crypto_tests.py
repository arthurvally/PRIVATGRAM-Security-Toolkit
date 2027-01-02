"""Real existing backends and report-contract/cancellation regression tests."""
import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from visual_toolkit.crypto_tests import checked_options, validate_classical, validate_pqc
from visual_toolkit.jobs import ACTIVE, Job
from visual_toolkit.reports import Report
from test_backend import await_job

NODE = shutil.which("node")
JAVA = shutil.which("java")


def run_tests(module, suite="all", runtimes=None, seconds=90):
    job = Job(module)
    job.start(crypto={"suite": suite, "runtimes": runtimes or {}})
    try:
        status = await_job(job, seconds)
    finally:
        if job.status in ACTIVE:
            job.cancel()
    if status != "completed":
        raise AssertionError(f"{module} job ended {status}")
    return job.result


class CryptoAdapterTests(unittest.TestCase):
    def test_python_full_corpus(self):
        report = run_tests("crypto")
        data = report.data
        self.assertEqual((data["case_count"], data["execution_count"], data["passed"], data["failed"]), (292, 292, 292, 0))
        self.assertEqual(data["backends"], ["python"])
        for group in data["suites"]:
            self.assertEqual(group["reports"]["python"]["passed"], len(group["cases"]))
        # No fixture secrets or algorithm output bytes in report.
        for name in ("key", "ikm", "plaintext", "ciphertext", "okm", "nonce"):
            self.assertNotIn(f'"{name}":', report.json_bytes.decode())

    @unittest.skipUnless(NODE and JAVA, "Node and Java must be installed")
    def test_classical_three_runtimes_all(self):
        report = run_tests("crypto", runtimes={"node": NODE, "java": JAVA})
        data = report.data
        self.assertEqual(data["backends"], ["python", "node", "java"])
        self.assertEqual((data["case_count"], data["execution_count"], data["passed"], data["failed"], data["disagreements"]),
                         (292, 876, 876, 0, 0))
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "report"
            report.export(target)
            self.assertEqual(json.loads((target / "report.json").read_bytes()), data)

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("swiftc"), "Swift/CryptoKit requires macOS")
    def test_classical_swift(self):
        data = run_tests("crypto", runtimes={"swift": shutil.which("swiftc")}, seconds=180).data
        self.assertEqual((data["execution_count"], data["passed"], data["failed"], data["disagreements"]),
                         (584, 584, 0, 0))

    @unittest.skipUnless(NODE, "Node.js 24 required")
    def test_real_pqc(self):
        # CI installs Node.js 24; a mismatched local runtime is not a successful report.
        report = run_tests("pqc", runtimes={"node": NODE})
        data = report.data
        self.assertEqual((data["source_cases"], data["total"], data["passed"], data["failed"]), (10, 22, 22, 0))
        self.assertEqual(len(data["vectors"]["results"]), 17)
        self.assertEqual(len(data["interop"]["results"]), 5)
        self.assertEqual(data["certification"], "not_assessed")
        self.assertEqual(data["implementation_independence"], "not_established")
        for name in ("key", "secret", "signature", "ciphertext", "sharedKey"):
            self.assertNotIn(f'"{name}":', report.json_bytes.decode())
        malformed = copy.deepcopy(data)
        malformed["vectors"]["results"][0]["tcId"] = 999
        with self.assertRaises(ValueError):
            validate_pqc(malformed)

    def test_multiline_windows_runtime_metadata(self):
        from visual_toolkit.crypto_tests import version_metadata, _versions
        java_version = "openjdk 17.0.21\r\nOpenJDK Runtime Environment\r\nOpenJDK 64-Bit Server VM\r\n"
        with patch("visual_toolkit.crypto_tests.run_tool", return_value=(0, java_version)):
            versions = version_metadata({"java": "java"})
        self.assertNotIn("\r", versions["java"]["runtime"])
        self.assertIn("\n", versions["java"]["runtime"])
        _versions(versions, ("python", "java"))

    def test_modified_bundled_fixture_rejected(self):
        from visual_toolkit.crypto_tests import classical, ROOT
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "fixtures").mkdir()
            target = root / "fixtures/v1.json"
            target.write_bytes((ROOT / "fixtures/v1.json").read_bytes() + b" ")
            with patch("visual_toolkit.crypto_tests.ROOT", root), self.assertRaisesRegex(ValueError, "digest"):
                classical({"suite": "baseline", "runtimes": {}}, root)

    def test_missing_runtime_and_invalid_selection(self):
        for module, options in (("pqc", {"suite": "all", "runtimes": {}}),
                                ("crypto", {"suite": "../private", "runtimes": {}}),
                                ("crypto", {"suite": "all", "runtimes": {"node": "node"}})):
            job = Job(module); job.start(crypto=options)
            self.assertEqual(job.status, "runtime_missing")
            self.assertIsNone(job.result)

    def test_report_counts_and_foreign_fields_rejected(self):
        data = run_tests("crypto", "baseline").data
        wrong = copy.deepcopy(data)
        wrong["passed"] -= 1
        with self.assertRaises(ValueError):
            validate_classical(wrong)
        wrong = copy.deepcopy(data)
        wrong["suites"][0]["reports"]["python"]["results"][0]["key"] = "unexpected"
        with self.assertRaises(ValueError):
            Report("crypto", "local", json.dumps(wrong).encode(), b"x")

    @unittest.skipUnless(os.name == "posix", "synthetic executable boundary test")
    def test_mismatch_is_reported_not_hidden(self):
        with tempfile.TemporaryDirectory() as folder:
            node = Path(folder) / "node"
            node.write_text(f"""#!{sys.executable}
import json,sys
if sys.argv[1]=='-p':
 print(json.dumps({{"runtime":"v24.24.0","provider":"synthetic"}}))
else:
 ids=[x['id'] for x in json.load(open(sys.argv[2]))['cases']]
 print(json.dumps({{"schema":"pst-report-v1","total":len(ids),"passed":len(ids)-1,"failed":1,"results":[{{"id":x,"pass":i!=0}} for i,x in enumerate(ids)]}}))
 sys.exit(1)
""")
            node.chmod(0o700)
            report = run_tests("crypto", "baseline", {"node": node})
            self.assertEqual((report.data["passed"], report.data["failed"], report.data["disagreements"]), (23, 1, 1))

    @unittest.skipUnless(os.name == "posix", "synthetic executable boundary test")
    def test_cancel_kills_runtime_child(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            node = root / "node"
            node.write_text(f"""#!{sys.executable}
import pathlib,sys,subprocess,time
subprocess.Popen([sys.executable,'-c', "import time,pathlib; time.sleep(1); pathlib.Path(" + repr({str(root/'survived')!r}) + ").touch()"])
pathlib.Path({str(root/'started')!r}).touch()
time.sleep(30)
""")
            node.chmod(0o700)
            job = Job("pqc")
            job.start(crypto={"suite": "all", "runtimes": {"node": node}})
            deadline = time.monotonic() + 5
            try:
                while not (root / "started").exists() and time.monotonic() < deadline:
                    self.assertIn(job.poll(), ACTIVE)
                    time.sleep(.02)
                self.assertTrue((root / "started").exists())
            finally:
                job.cancel()
            self.assertEqual(await_job(job), "cancelled")
            time.sleep(1.1)
            self.assertFalse((root / "survived").exists())
