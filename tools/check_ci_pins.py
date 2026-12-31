"""Reject floating external Action references in first-party CI files."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
files = sorted((ROOT / ".github/workflows").glob("*.yml")) + [
    ROOT / "action.yml", ROOT / "examples/ci-workflow.yml"]
for file in files:
    for line in file.read_text().splitlines():
        match = re.search(r"\buses:\s*([^\s#]+)", line)
        if match:
            ref = match.group(1).strip("'\"")
            if ref.startswith("./") or ref.startswith("arthurvally/PRIVATGRAM-Security-Toolkit@"):
                continue
            if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref):
                raise SystemExit(f"Unpinned external Action: {file.relative_to(ROOT)}: {ref}")
print("All external Action references use full commit SHAs.")
