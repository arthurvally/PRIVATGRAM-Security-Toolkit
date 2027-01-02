"""Explicit CI-only integration using a freshly generated, disposable signed APK.

No emulator, user APK, private signing material, or network during analysis.
Only executes when invoked by the targeted preview job.
"""
import os
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from visual_toolkit.android_sdk import SDK
from visual_toolkit.jobs import Job, ACTIVE


def run(*args):
    subprocess.run([str(x) for x in args], check=True)


def wait(job):
    deadline = time.monotonic() + 245
    while job.status in ACTIVE and time.monotonic() < deadline:
        job.poll()
        time.sleep(.05)
    if job.status in ACTIVE:
        job.cancel()
        raise AssertionError("worker exceeded smoke deadline")
    return job.status


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture-dir", type=Path, help="new folder for public synthetic APKs only")
    args = parser.parse_args()
    windows = os.name == "nt"
    exe = ".exe" if windows else ""
    launcher = ".bat" if windows else ""
    java_home = Path(os.environ["JAVA_HOME"])
    android_home = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
    build = android_home / "build-tools" / "35.0.0"
    analyzer = Path(shutil.which("apkanalyzer") or android_home / "cmdline-tools" / "latest" / "bin" / ("apkanalyzer" + launcher))
    java = java_home / "bin" / ("java" + exe)
    sdk = SDK.checked(java, analyzer, build / ("apksigner" + launcher))
    android_jar = android_home / "platforms" / "android-35" / "android.jar"
    with tempfile.TemporaryDirectory(prefix="pst-real-sdk-") as folder:
        root = Path(folder)
        manifest = root / "AndroidManifest.xml"
        manifest.write_text("""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
 package="org.example.visualpreview" android:versionCode="1" android:versionName="1.0">
 <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>
 <uses-permission android:name="android.permission.CAMERA"/>
 <application android:label="Synthetic preview" android:debuggable="false"/>
 </manifest>""", encoding="utf-8")
        unsigned, signed = root / "unsigned.apk", root / "signed.apk"
        run(build / ("aapt2" + exe), "link", "-I", android_jar, "--manifest", manifest, "-o", unsigned)
        # This is a synthetic prefix marker, not the real Firebase SDK.
        source = root / "SyntheticMarker.java"
        source.write_text("package com.google.firebase.analytics; public class SyntheticMarker {}", encoding="utf-8")
        classes, dex = root / "classes", root / "dex"
        classes.mkdir(); dex.mkdir()
        run(java_home / "bin" / ("javac" + exe), "--release", "8", "-d", classes, source)
        run(java, "-cp", build / "lib" / "d8.jar", "com.android.tools.r8.D8", "--min-api", "26", "--lib", android_jar, "--output", dex,
            classes / "com" / "google" / "firebase" / "analytics" / "SyntheticMarker.class")
        with zipfile.ZipFile(unsigned, "a") as archive:
            archive.write(dex / "classes.dex", "classes.dex")
        key = root / "fixture.p12"
        run(java_home / "bin" / ("keytool" + exe), "-genkeypair", "-alias", "synthetic", "-keyalg", "RSA",
            "-keysize", "2048", "-validity", "1", "-storetype", "PKCS12", "-keystore", key,
            "-storepass", "synthetic-only", "-keypass", "synthetic-only", "-dname", "CN=Synthetic fixture")
        run(java, "-jar", build / "lib" / "apksigner.jar", "sign", "--ks", key, "--ks-pass", "pass:synthetic-only",
            "--ks-key-alias", "synthetic", "--out", signed, unsigned)
        job = Job("android"); job.start(signed, sdk)
        assert wait(job) == "completed", job.status
        data = job.result.data
        assert data["signature"]["status"] == "verified"
        assert data["signature"]["publisher_identity"] == "not_verified"
        assert data["manifest"]["package"] == "org.example.visualpreview"
        assert data["archive"]["dex_files"] == 1
        assert any(p["name"] == "android.permission.CAMERA" for p in data["manifest"]["permissions"])
        assert any(p["prefix"] == "com.google.firebase.analytics" for p in data["sdk_indicators"])
        job.result.export(root / "report")
        unsigned_job = Job("android"); unsigned_job.start(unsigned, sdk)
        assert wait(unsigned_job) == "failed" and unsigned_job.result is None
        if args.fixture_dir:
            args.fixture_dir.mkdir(parents=False, exist_ok=False)
            shutil.copyfile(signed, args.fixture_dir / "signed.apk")
            shutil.copyfile(unsigned, args.fixture_dir / "unsigned.apk")
        print("Real Android SDK smoke: signed synthetic APK accepted; unsigned APK declined; manifest, DEX prefix and export verified.")


if __name__ == "__main__":
    main()
