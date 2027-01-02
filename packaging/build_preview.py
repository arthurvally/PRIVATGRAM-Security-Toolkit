"""Build an onedir native candidate, including notices and existing brand.

Run only in a trusted checkout on the target OS with pinned requirements.
No release, signing credential, SDK, Java, Node or Swift distribution.
"""
from importlib import metadata
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from PIL import Image, ImageOps

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "build" / "preview-assets"


def prepare():
    ASSETS.mkdir(parents=True, exist_ok=True)
    notices = ASSETS / "package-notices"
    notices.mkdir(exist_ok=True)
    for path in ("LICENSE", "THIRD_PARTY_NOTICES.md", "fixtures/pqc/NIST-NOTICE.md", "third_party/wycheproof/LICENSE", "third_party/wycheproof/README.md"):
        name = path.replace("/", "-")
        shutil.copyfile(ROOT / path, notices / name)
    versions = {}
    for package in ("PySide6-Essentials", "shiboken6", "cryptography", "cffi", "pycparser", "PyInstaller", "pyinstaller-hooks-contrib"):
        try:
            dist = metadata.distribution(package)
        except metadata.PackageNotFoundError:
            continue
        versions[package] = dist.version
        dest = notices / package
        dest.mkdir(exist_ok=True)
        for part in dist.files or ():
            path = Path(str(part))
            if any(".dist-info" in k for k in path.parts) and any(k in path.name.lower() for k in ("license", "notice", "copying", "copyright", "authors")):
                source = dist.locate_file(part)
                if source.is_file():
                    shutil.copyfile(source, dest / ("-".join(path.parts[-3:])))

    for name in ("LICENSE.txt", "LICENSE"):
        candidate = Path(sys.base_prefix) / name
        if candidate.is_file():
            shutil.copyfile(candidate, notices / "CPython-LICENSE.txt")
            break
    (notices / "BUILD.json").write_text(json.dumps({"python": sys.version, "platform": platform.platform(),
        "architecture": platform.machine(), "packages": versions}, indent=2), encoding="utf-8")
    shutil.copyfile(ROOT / "packaging" / "PREVIEW-NOTICE.txt", notices / "PREVIEW-NOTICE.txt")
    icon = Image.open(ROOT / "docs/assets/pst-logo.png").convert("RGBA")
    icon = ImageOps.contain(icon, (1024, 1024), Image.Resampling.LANCZOS)
    square = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
    square.alpha_composite(icon, ((1024-icon.width)//2, (1024-icon.height)//2))
    if sys.platform == "win32":
        dest = ASSETS / "privatgram.ico"
        square.save(dest, sizes=[(16,16), (32,32), (48,48), (64,64), (128,128), (256,256)])
    else:
        dest = ASSETS / "privatgram.icns"
        square.save(dest, format="ICNS")
    return dest, notices


def main():
    if sys.platform not in {"win32", "darwin"}:
        raise SystemExit("Run on native Windows/macOS")
    icon, notices = prepare()
    data = [
        (ROOT/"visual_toolkit/locales.json", "visual_toolkit"),
        (ROOT/"docs/assets/pst-logo.png", "docs/assets"),
        (ROOT/"docs/assets/examples", "docs/assets/examples"),
        (ROOT/"fixtures", "fixtures"),
        (ROOT/"native", "native"),
        (ROOT/"verify.mjs", "."),
        (ROOT/"tools/pqc_vectors.mjs", "tools"),
        (ROOT/"tools/pqc_bridge.mjs", "tools"),
        (notices, "package-notices"),
    ]
    command = [sys.executable, "-m", "PyInstaller", "--clean", "--noconfirm",
               "--onedir", "--windowed", "--name", "PRIVATGRAM", "--paths", str(ROOT),
               "--icon", str(icon), "--distpath", str(ROOT/"dist"), "--workpath", str(ROOT/"build"/"pyinstaller"),
               "--specpath", str(ROOT/"build"/"preview-assets")]
    if sys.platform == "darwin":
        command += ["--osx-bundle-identifier", "org.privatgram.visualpreview"]
    for source, destination in data:
        command += ["--add-data", f"{source}:{destination}"]
    for name in ("cryptography", "PySide6-Essentials", "shiboken6"):
        command += ["--copy-metadata", name]
    command += [str(ROOT/"visual_launcher.py")]
    subprocess.run(command, check=True, cwd=ROOT)


if __name__ == "__main__":
    main()
