#!/usr/bin/env python3
"""Run the shared validated fixture format against a native test backend."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from verify import load_suite

ROOT = Path(__file__).resolve().parent


def frames(cases):
    """Internal ASCII-only protocol: validated IDs and hex, never user commands."""
    lines = []
    for case in cases:
        fields = [case["id"], case["algorithm"], case["operation"]]
        if case["algorithm"] == "hkdf-sha256":
            fields.extend(case[k] for k in ("ikm", "salt", "info", "okm"))
        else:
            fields.extend(case[k] for k in ("key", "nonce", "aad", "ciphertext", "tag"))
            fields.append(case.get("plaintext", ""))
        lines.append("\t".join(fields))
    return "\n".join(lines) + "\n"


def native_report(path, backend):
    return run_backend(load_suite(path), backend)


def run_backend(cases, backend, executable=None):
    with tempfile.TemporaryDirectory(prefix="pst-native-") as tmp:
        if backend == "java":
            # Java 17+ source-file mode, no additional libraries.
            cmd = [str(executable or "java"), str(ROOT / "native/Verify.java")]
        elif backend == "swift":
            cmd = [str(Path(tmp) / "verify-swift")]
            compile_result = subprocess.run(
                [str(executable or "swiftc"), str(ROOT / "native/Verify.swift"), "-o", cmd[0]],
                capture_output=True, text=True, timeout=120)
            if compile_result.returncode:
                raise RuntimeError("Swift compiler failed: " + compile_result.stderr[:2000])
        else:
            raise ValueError("unsupported native backend")
        proc = subprocess.run(cmd, input=frames(cases), capture_output=True, text=True,
                              encoding="utf-8", timeout=120)
        if proc.returncode:
            raise RuntimeError(f"{backend} backend exited {proc.returncode}")
        lines = proc.stdout.splitlines()
    if len(lines) != len(cases):
        raise RuntimeError("backend returned wrong result count")
    results = []
    for case, line in zip(cases, lines):
        fields = line.split("\t")
        if len(fields) != 2 or fields[0] != case["id"] or fields[1] not in ("PASS", "FAIL"):
            raise RuntimeError("backend returned invalid result frame")
        results.append({"id": case["id"], "pass": fields[1] == "PASS"})
    passed = sum(r["pass"] for r in results)
    return {"schema": "pst-report-v1", "total": len(results), "passed": passed,
            "failed": len(results) - passed, "results": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["java", "swift"])
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        cases = load_suite(args.fixture)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        print(f"Invalid fixture: {error}", file=sys.stderr)
        return 2
    try:
        report = run_backend(cases, args.backend)
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Backend error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, separators=(",", ":")))
    else:
        for r in report["results"]:
            print(f"{'PASS' if r['pass'] else 'FAIL'} {r['id']}")
        print(f"{report['passed']}/{report['total']} cases passed")
    return int(report["failed"] > 0)


if __name__ == "__main__":
    sys.exit(main())
