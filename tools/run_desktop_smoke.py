"""Inspect genuine host binaries, never invoke the target files as a scan step."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


def main():
    expected = {"win32": {"PE"}, "linux": {"ELF"}, "darwin": {"Mach-O", "Mach-O universal"}}[sys.platform]
    # These are known files from the CI Python distribution, not third-party apps.
    spec = importlib.util.find_spec("_ssl")
    if spec is None or not spec.origin:
        raise SystemExit("native SSL extension unavailable")
    targets = [("host-python", Path(sys.executable).resolve()), ("host-ssl", Path(spec.origin).resolve())]
    root = Path("desktop-reports")
    root.mkdir(exist_ok=False)
    for label, target in targets:
        out = root / label
        subprocess.run([sys.executable, "-m", "inspector.desktop_cli", str(target), "--output-dir", str(out)], check=True)
        r = json.loads((out / "report.json").read_text(encoding="utf-8"))
        if (r["schema"] != "pst-desktop-inspection-v1" or r["binary"]["format"] not in expected
                or r["sha256"] != hashlib.sha256(target.read_bytes()).hexdigest() or r["size_bytes"] != target.stat().st_size
                or r["binary"]["signature"]["verified"] is not False or "actual_tracking" not in r["not_assessed"]
                or "not executed" not in (out / "report.html").read_text(encoding="utf-8")):
            raise SystemExit("desktop host smoke failed")
        print(f"Desktop host smoke: {label}, {r['binary']['format']}, digest, JSON/HTML and limitations verified")


if __name__ == "__main__":
    main()
