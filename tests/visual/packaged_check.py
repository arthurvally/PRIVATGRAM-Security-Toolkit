"""Run the actual installed frozen GUI in a disposable synthetic environment."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from test_desktop_inspector import pe_fixture, elf_fixture, mach_fixture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("executable", type=Path)
    parser.add_argument("fixture_dir", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    exe = ".exe" if os.name == "nt" else ""
    ext = ".bat" if os.name == "nt" else ""
    android = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
    java = Path(os.environ["JAVA_HOME"]) / "bin" / ("java" + exe)
    analyzer = Path(shutil.which("apkanalyzer") or android / "cmdline-tools" / "latest" / "bin" / ("apkanalyzer" + ext))
    signer = android / "build-tools/35.0.0" / ("apksigner" + ext)
    with tempfile.TemporaryDirectory(prefix="pst-package-inputs-") as temp:
        root = Path(temp)
        env = os.environ.copy()
        env.update({"QT_QPA_PLATFORM": "offscreen", "PST_CHECK_JAVA": str(java), "PST_CHECK_ANALYZER": str(analyzer),
                    "PST_CHECK_SIGNER": str(signer), "PST_CHECK_NODE": str(Path(shutil.which("node")).absolute()),
                    "PST_CHECK_APK": str((args.fixture_dir / "signed.apk").absolute())})
        if sys.platform == "darwin":
            env["PST_CHECK_SWIFT"] = str(Path(shutil.which("swiftc")).absolute())
        for name, payload in (("PE", pe_fixture()), ("ELF", elf_fixture()), ("MACHO", mach_fixture())):
            file = root / name
            file.write_bytes(payload)
            env["PST_CHECK_" + name] = str(file)
        run = subprocess.run([str(args.executable.absolute()), "--self-check", str(args.receipt.absolute())],
                             env=env, timeout=600, check=False)
    result = json.loads(args.receipt.read_text())
    print(json.dumps(result, indent=2))
    assert run.returncode == 0 and result["success"] is True and result["frozen"] is True, result
    assert set(result["checks"]) == {"brand_and_demos", "behavior", "desktop_pe", "desktop_elf", "desktop_macho",
                                     "classical", "pqc", "languages", "android", "export"}
    assert result["classical_executions"] == (1168 if sys.platform == "darwin" else 876)
    assert result["pqc_checks"] == 22


if __name__ == "__main__":
    main()
