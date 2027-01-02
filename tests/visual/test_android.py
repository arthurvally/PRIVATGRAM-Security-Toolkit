"""Synthetic APK / trusted test-tool fixtures; no real SDK implied by these tests."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import zipfile
from unittest.mock import patch

from visual_toolkit.android_sdk import SDK
from visual_toolkit.jobs import Job, ACTIVE
from visual_toolkit.reports import Report
from inspector.android import inspect, ScanError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_inspector import MANIFEST, SIGNING, PACKAGES
from test_backend import await_job


def make_fixture(root, *, mode="success"):
    """Create fake SDK layout for supervisor tests. These are never used in production."""
    apk = root / "Synthetic space.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"synthetic")
        z.writestr("classes.dex", b"synthetic")
    java = root / "JDK space" / "bin" / "java"
    analyzer = root / "SDK & space" / "cmdline-tools" / "latest" / "bin" / "apkanalyzer"
    signer = root / "SDK & space" / "build-tools" / "35.0.0" / "apksigner"
    for file in (java, analyzer, signer, analyzer.parent.parent / "lib" / "apkanalyzer-classpath.jar",
                 signer.parent / "lib" / "apksigner.jar"):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
    # Linux/macOS test executable: emulate only known SDK outputs.
    code = f"""#!{sys.executable}
import pathlib, sys, subprocess, time
args=sys.argv
if {mode!r} == "slow":
    child=subprocess.Popen([sys.executable, "-c", "import time,pathlib;time.sleep(1.0);pathlib.Path(" + repr({str(root / 'survived')!r}) + ").touch()"])
    pathlib.Path({str(root / 'sdk-started')!r}).touch()
    time.sleep(40)
if {mode!r} == "error":
    sys.exit(3)
if "verify" in args: print({SIGNING!r})
elif "manifest" in args: print({MANIFEST!r})
elif "dex" in args: print({PACKAGES!r})
else: sys.exit(3)
"""
    java.write_text(code, encoding="utf-8")
    java.chmod(0o700)
    return apk, SDK.checked(java, analyzer, signer)


@unittest.skipUnless(os.name == "posix", "synthetic POSIX SDK executable")
class AndroidAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_sdk_layout_and_command(self):
        _, sdk = make_fixture(self.root)
        self.assertEqual(sdk.command(sdk.signer, ["verify", "target.apk"])[-2:], ["verify", "target.apk"])
        self.assertIn("com.android.tools.apk.analyzer.ApkAnalyzerCli", sdk.command(sdk.analyzer, []))
        self.assertEqual(sdk.command(sdk.analyzer, [])[0], str(sdk.java))
        (sdk.signer.parent / "lib" / "apksigner.jar").unlink()
        with self.assertRaises(ScanError):
            SDK.checked(sdk.java, sdk.analyzer, sdk.signer)
        with self.assertRaises(ScanError):
            SDK.checked("java", sdk.analyzer, sdk.signer)

    def test_android_worker_parity(self):
        apk, sdk = make_fixture(self.root)
        job = Job("android"); job.start(apk, sdk)
        self.assertEqual(await_job(job), "completed")
        expected = inspect(apk, sdk.analyzer, sdk.signer, runner=sdk.run)
        self.assertEqual(job.result.data, expected)
        self.assertEqual(job.result.data["manifest"]["package"], "org.example.synthetic")
        self.assertEqual(job.result.data["signature"]["publisher_identity"], "not_verified")
        self.assertEqual(len(job.result.data["sdk_indicators"]), 2)
        exported = self.root / "report"
        job.result.export(exported)
        self.assertEqual(json.loads((exported / "report.json").read_bytes()), expected)

    def test_missing_sdk_and_sdk_failure(self):
        apk, sdk = make_fixture(self.root, mode="error")
        job = Job("android"); job.start(apk)
        self.assertEqual(job.status, "sdk_missing")
        job = Job("android"); job.start(apk, sdk)
        self.assertEqual(await_job(job), "failed")
        self.assertIsNone(job.result)

    def wait_for_child(self, job):
        deadline = time.monotonic() + 5
        while not (self.root / "sdk-started").exists() and time.monotonic() < deadline:
            self.assertIn(job.poll(), ACTIVE)
            time.sleep(.015)
        self.assertTrue((self.root / "sdk-started").exists())

    def test_cancel_terminates_sdk_tree(self):
        apk, sdk = make_fixture(self.root, mode="slow")
        job = Job("android"); job.start(apk, sdk)
        try:
            self.wait_for_child(job)
        finally:
            job.cancel()
        self.assertEqual(await_job(job), "cancelled")
        self.assertIsNone(job.result)
        time.sleep(1.1)
        self.assertFalse((self.root / "survived").exists())

    def test_timeout_terminates_sdk_tree(self):
        apk, sdk = make_fixture(self.root, mode="slow")
        job = Job("android", timeout=5); job.start(apk, sdk)
        self.wait_for_child(job)
        with patch("visual_toolkit.jobs.time.monotonic", return_value=job._deadline+1):
            job.poll()
        self.assertEqual(await_job(job), "timeout")
        self.assertIsNone(job.result)
        time.sleep(1.1)
        self.assertFalse((self.root / "survived").exists())

    def test_invalid_report_cannot_be_displayed(self):
        apk, sdk = make_fixture(self.root)
        report = inspect(apk, sdk.analyzer, sdk.signer, runner=sdk.run)
        report["signature"]["publisher_identity"] = "verified"
        with self.assertRaises(ValueError):
            Report("android", "local", json.dumps(report).encode(), b"example")
