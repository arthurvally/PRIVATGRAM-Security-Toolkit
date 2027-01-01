"""Cross-platform real SDK smoke on the exact emulator-tested APK."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile



def main():
    version = Path("VERSION").read_text(encoding="utf-8").strip()
    apk = Path("tested-apk") / f"PST-Mobile-Android-v{version}-debug.apk"
    checksum = apk.with_name(apk.name + ".sha256").read_text(encoding="utf-8").split()[0]
    if hashlib.sha256(apk.read_bytes()).hexdigest() != checksum:
        raise SystemExit("APK checksum mismatch")
    sdk = Path(os.environ["ANDROID_HOME"])
    suffix = ".bat" if os.name == "nt" else ""
    # setup-android places its command-line tools on PATH.
    manager = shutil.which("sdkmanager" + suffix)
    if manager is None:
        raise SystemExit("SDK manager not found")
    analyzer = Path(manager).absolute().with_name("apkanalyzer" + suffix)
    signer = sdk / "build-tools" / "35.0.0" / ("apksigner" + suffix)
    report = Path("inspector-ci-report")
    command = [sys.executable, "-m", "inspector"]
    tools = ["--apkanalyzer", str(analyzer), "--apksigner", str(signer)]
    subprocess.run(command + [str(apk), *tools, "--output-dir", str(report)], check=True)
    subprocess.run([sys.executable, "tools/check_inspector_smoke.py", str(apk), str(report)], check=True)
    tampered = Path("tampered.apk")
    shutil.copyfile(apk, tampered)
    with zipfile.ZipFile(tampered, "a") as archive:
        archive.writestr("assets/pst-tampered.txt", b"synthetic tampering")
    failed = subprocess.run(command + [str(tampered), *tools, "--output-dir", "tampered-report"],
                            capture_output=True, text=True, encoding="utf-8")
    (report / "tamper-check.txt").write_text(failed.stderr, encoding="utf-8")
    if (failed.returncode != 2 or Path("tampered-report").exists()
            or "APK signature verification failed" not in failed.stderr):
        raise SystemExit("tampered APK was not rejected as expected")
    subprocess.run([sys.executable, "tools/check_crypto_fixture.py", str(apk), str(sdk),
                    str(analyzer), str(signer), str(report)], check=True)


if __name__ == "__main__":
    main()
