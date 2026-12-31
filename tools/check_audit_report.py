"""Fail if the dependency audit did not cover the pinned runtime dependency."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_report(report, expected_version):
    deps = report.get("dependencies")
    if not isinstance(deps, list) or not deps:
        raise ValueError("audit returned no dependency records")
    versions = {}
    for dep in deps:
        if dep.get("skip_reason") or not isinstance(dep.get("vulns"), list):
            raise ValueError(f"incomplete audit: {dep.get('name')}")
        if dep["vulns"]:
            raise ValueError(f"reported vulnerabilities: {dep.get('name')}")
        versions[dep["name"].lower()] = dep["version"]
    if versions.get("cryptography") != expected_version:
        raise ValueError("audit does not include the pinned cryptography version")


def main():
    try:
        version = (ROOT / "requirements.txt").read_text().strip().split("==", 1)[1]
        check_report(json.loads(Path(sys.argv[1]).read_text()), version)
    except (OSError, ValueError, TypeError, KeyError, IndexError) as error:
        raise SystemExit(f"Audit validation failed: {error}") from error
    print("Audit includes the pinned runtime dependency; no skipped or vulnerable packages.")


if __name__ == "__main__":
    main()
