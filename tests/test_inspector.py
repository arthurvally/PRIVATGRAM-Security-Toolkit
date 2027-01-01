"""Synthetic fixtures and mocked SDK boundaries. Real SDK smoke is separate."""
from pathlib import Path
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from inspector.android import (ScanError, bounded_process, inventory, inspect,
                               parse_manifest, parse_signers, snapshot, windows_command)
from inspector.cli import html_text, main, write_reports
from inspector.rules import sdk_indicators, evaluate

MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
 package="org.example.synthetic" android:versionCode="1" android:versionName="1.0">
 <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>
 <uses-permission android:name="android.permission.CAMERA"/>
 <uses-permission-sdk-23 android:name="android.permission.RECORD_AUDIO" android:maxSdkVersion="30"/>
 <uses-permission android:name="android.permission.INTERNET"/>
 <application android:debuggable="true" android:usesCleartextTraffic="true"/>
</manifest>"""
SIGNING = "Signer #1 certificate SHA-256 digest: " + "a" * 64 + "\n"
PACKAGES = ("P d 1 1 85 com.google.firebase.analytics\n"
            "C d 1 1 85 com.appsflyer.Example\n"
            "P r 0 1 85 com.adjust.sdk\n"
            "P d 1 1 85 com.facebook.appeventsFake\n")


class InspectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.apk = self.root / "test.apk"

    def make_apk(self, extra=(), dex=True, manifest=True):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.apk, "w") as z:
                if manifest:
                    z.writestr("AndroidManifest.xml", b"synthetic")
                if dex:
                    z.writestr("classes.dex", b"synthetic")
                for name, value in extra:
                    z.writestr(name, value)

    def fake(self, tool, args, work):
        self.assertTrue((work / "target.apk").is_file())
        if args[0] == "verify":
            return 0, SIGNING
        if args[0] == "manifest":
            return 0, MANIFEST
        if args[0] == "dex":
            return 0, PACKAGES
        self.fail("unexpected SDK command")

    def scan(self, runner=None):
        return inspect(self.apk, Path("/trusted/apkanalyzer"), Path("/trusted/apksigner"), runner=runner or self.fake)

    def test_complete_report(self):
        self.make_apk()
        r = self.scan()
        self.assertEqual(r["sha256"], hashlib.sha256(self.apk.read_bytes()).hexdigest())
        self.assertEqual(r["manifest"]["package"], "org.example.synthetic")
        self.assertEqual(r["signature"]["status"], "verified")
        self.assertEqual(r["signature"]["publisher_identity"], "not_verified")
        self.assertEqual(len(r["sdk_indicators"]), 2)
        self.assertEqual(len(r["observations"]), 6)
        self.assertEqual(r["schema"], "pst-android-inspection-v2")
        self.assertEqual(r["crypto_inventory"]["coverage"], "partial_or_unavailable")
        self.assertIn("actual_data_collection", r["not_assessed"])
        self.assertEqual(r, self.scan())

    def test_manifest_permissions_bounds(self):
        m = parse_manifest(MANIFEST)
        p = next(x for x in m["permissions"] if x["name"].endswith("RECORD_AUDIO"))
        self.assertEqual(p["max_sdk"], 30)
        self.assertEqual(p["kind"], "uses-permission-sdk-23")
        self.assertEqual(m["target_sdk"], 35)

    def test_manifest_unknown_flags(self):
        m = parse_manifest(MANIFEST.replace('android:debuggable="true"', 'android:debuggable="@bool/value"'))
        self.assertIsNone(m["debuggable_explicit"])

    def test_manifest_malformed(self):
        for text in ("<manifest>", "<!DOCTYPE foo><manifest/>", MANIFEST.replace('package="org.example.synthetic"', 'package="bad/name"'), MANIFEST.replace("<manifest ", '<manifest split="config.en" ')):
            with self.subTest(text=text[:30]), self.assertRaises(ScanError):
                parse_manifest(text)

    def test_invalid_signature_output(self):
        with self.assertRaises(ScanError):
            parse_signers("no fingerprints")

    def test_signer_failure_stops(self):
        self.make_apk()
        calls = []
        def fail(tool, args, work):
            calls.append(args[0])
            return 1, ""
        with self.assertRaises(ScanError):
            self.scan(fail)
        self.assertEqual(calls, ["verify"])

    def test_manifest_failure_stops(self):
        self.make_apk()
        def fail(tool, args, work):
            return (1, "") if args[0] == "manifest" else self.fake(tool, args, work)
        with self.assertRaises(ScanError):
            self.scan(fail)

    def test_dex_format_unrecognized(self):
        with self.assertRaises(ScanError):
            sdk_indicators("unrecognized output")

    def test_prefix_boundary_and_state(self):
        got = {x["label"] for x in sdk_indicators(PACKAGES)}
        self.assertEqual(got, {"Firebase Analytics", "AppsFlyer SDK"})

    def test_no_dex_not_assessed(self):
        self.make_apk(dex=False)
        r = self.scan()
        self.assertEqual(r["sdk_coverage"], "no_dex_entries")
        self.assertEqual(r["sdk_indicators"], [])
        self.assertEqual(r["crypto_inventory"]["coverage"], "no_dex_entries")

    def test_report_writes_and_no_clobber(self):
        self.make_apk()
        r = self.scan()
        dest = self.root / "report"
        write_reports(dest, r)
        self.assertEqual(json.loads((dest / "report.json").read_text()), r)
        with self.assertRaises(FileExistsError):
            write_reports(dest, r)
        with self.assertRaises(FileExistsError):
            write_reports(self.apk, r)

    def test_html_escape_and_csp(self):
        self.make_apk()
        r = self.scan()
        r["manifest"]["version_name"] = "<script>alert(1)</script>"
        result = html_text(r)
        self.assertNotIn("<script>", result)
        self.assertIn("&lt;script&gt;", result)
        self.assertIn("default-src 'none'", result)
        self.assertIn("Cryptographic identifiers", result)
        self.assertIn("PQC: not_established", result)

    def test_empty_findings_not_verdict(self):
        m = parse_manifest(MANIFEST.replace("android.permission.CAMERA", "android.permission.UNKNOWN").replace("android.permission.RECORD_AUDIO", "android.permission.UNKNOWN2").replace('="true"', '="false"'))
        self.assertEqual(evaluate(m, []), [])

    def test_bad_archive(self):
        self.apk.write_bytes(b"not a zip")
        with self.assertRaises(ScanError):
            inventory(self.apk)

    def test_missing_manifest(self):
        self.make_apk(manifest=False)
        with self.assertRaises(ScanError):
            inventory(self.apk)

    def test_path_traversal_and_duplicate(self):
        for name in ("../bad", "/abs", "a/../b", "AndroidManifest.xml", "a:stream"):
            with self.subTest(name=name):
                self.make_apk(extra=[(name, b"x")])
                with self.assertRaises(ScanError):
                    inventory(self.apk)

    def test_raw_backslash_entry(self):
        # zipfile normalizes backslashes when creating archives on Windows.
        # Construct the invalid local/central ZIP names identically on all OSes.
        self.make_apk(extra=[("a/b", b"x")])
        data = self.apk.read_bytes()
        self.assertEqual(data.count(b"a/b"), 2)
        self.apk.write_bytes(data.replace(b"a/b", b"a\\b"))
        with zipfile.ZipFile(self.apk) as archive:
            self.assertIn("a\\b", [entry.orig_filename for entry in archive.infolist()])
        with self.assertRaises(ScanError):
            inventory(self.apk)

    def test_symlink_entry(self):
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        self.make_apk(extra=[(info, b"target")])
        with self.assertRaises(ScanError):
            inventory(self.apk)

    def test_archive_limits(self):
        self.make_apk()
        with patch("inspector.android.MAX_ENTRIES", 1), self.assertRaises(ScanError):
            inventory(self.apk)
        with patch("inspector.android.MAX_EXPANDED", 1), self.assertRaises(ScanError):
            inventory(self.apk)

    def test_snapshot_limit(self):
        self.make_apk()
        with patch("inspector.android.MAX_APK", 1), self.assertRaises(ScanError):
            snapshot(self.apk, self.root / "copy")

    def test_windows_sdk_launch_is_direct_java(self):
        java_home = self.root / "JDK with spaces & punctuation"
        java = java_home / "bin" / "java.exe"
        java.parent.mkdir(parents=True)
        java.touch()
        sdk = self.root / "SDK with spaces & punctuation"
        analyzer = sdk / "bin" / "apkanalyzer.bat"
        analyzer.parent.mkdir(parents=True)
        analyzer.touch()
        jar = sdk / "lib" / "apkanalyzer-classpath.jar"
        jar.parent.mkdir()
        jar.touch()
        args = ["manifest", "print", "target.apk"]
        command = windows_command(analyzer, args, str(java_home))
        self.assertEqual(command[0], str(java))
        self.assertEqual(command[command.index("-cp") + 1], str(jar))
        self.assertEqual(command[-3:], args)
        signer = sdk / "apksigner.bat"
        signer.touch()
        (sdk / "lib" / "apksigner.jar").touch()
        self.assertEqual(windows_command(signer, ["verify", "target.apk"], str(java_home))[-4:],
                         ["-jar", str(sdk / "lib" / "apksigner.jar"), "verify", "target.apk"])
        jar.unlink()
        with self.assertRaises(ScanError):
            windows_command(analyzer, args, str(java_home))
        with self.assertRaises(ScanError):
            windows_command(signer, args, "")

    def test_bounded_process_output(self):
        command = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok'); sys.exit(7)"]
        self.assertEqual(bounded_process(command, self.root, os.environ.copy()), (7, "ok"))

    def test_bounded_process_rejects_both_output_streams(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream), patch("inspector.android.MAX_OUTPUT", 1024):
                command = [sys.executable, "-c", f"import sys; sys.{stream}.buffer.write(b'x'*2048)"]
                with self.assertRaisesRegex(ScanError, "output limit"):
                    bounded_process(command, self.root, os.environ.copy())

    def test_bounded_process_timeout(self):
        with self.assertRaisesRegex(ScanError, "time limit"):
            bounded_process([sys.executable, "-c", "import time; time.sleep(30)"],
                            self.root, os.environ.copy(), timeout=0.1)

    def test_bounded_process_invalid_utf8(self):
        with self.assertRaisesRegex(ScanError, "invalid text"):
            bounded_process([sys.executable, "-c", "import sys; sys.stdout.buffer.write(bytes([255]))"],
                            self.root, os.environ.copy())

    @unittest.skipUnless(os.name == "posix", "POSIX symlink")
    def test_input_symlink(self):
        self.make_apk()
        link = self.root / "link.apk"
        link.symlink_to(self.apk)
        with self.assertRaises(ScanError):
            snapshot(link, self.root / "copy")

    def test_cli_success_and_error(self):
        self.make_apk()
        r = self.scan()
        out = self.root / "output"
        args = [str(self.apk), "--apkanalyzer", "/trusted/apkanalyzer", "--apksigner", "/trusted/apksigner", "--output-dir", str(out)]
        with patch("inspector.cli.inspect", return_value=r):
            self.assertEqual(main(args), 0)
            self.assertEqual(main(args), 2)
        with patch("inspector.cli.inspect", side_effect=ScanError("verification failed")):
            args[-1] = str(self.root / "failed")
            self.assertEqual(main(args), 2)
            self.assertFalse(Path(args[-1]).exists())


if __name__ == "__main__":
    unittest.main()
